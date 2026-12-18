#!/usr/bin/env bash
# CodeGuardian AI - repeatable Azure deployment (Phase 1 + Phase 12).
#
# Run in Azure Cloud Shell (bash) or Git Bash / WSL, from the repository root:
#     az login
#     bash infra/deploy.sh
#
# It creates (or reuses) everything in one resource group and deploys the 9 containers to Azure Container Apps:
#   ACR, Log Analytics + Application Insights, Container Apps environment, AI Search, Cosmos DB (serverless),
#   Storage (reports), Key Vault, a user-assigned managed identity with least-privilege roles.
# Azure OpenAI: by default your EXISTING Foundry / Azure OpenAI resource is used (set AOAI_* below).
# Only the orchestrator gets external ingress; all agents and MCP servers are internal.
set -euo pipefail

# ------------------------------------------------------------------ settings (edit or export before running)
RG=${RG:-rg-codeguardian-dev}
LOC=${LOC:-swedencentral}                       # same region as your Foundry resource keeps latency low
SUF=${SUF:-$(printf '%05d' $((RANDOM)))}          # name suffix; set SUF to re-run against the same resources
TAG=${TAG:-$(git rev-parse --short HEAD 2>/dev/null || date +%Y%m%d%H%M)}   # image tag = git commit id

AOAI_RG=${AOAI_RG:-Clahan}                        # resource group of your existing Azure OpenAI / Foundry resource
AOAI_NAME=${AOAI_NAME:-samradhi-foundary}         # its name
CHAT_DEPLOYMENT=${CHAT_DEPLOYMENT:-gpt-6-luna}
EMBED_DEPLOYMENT=${EMBED_DEPLOYMENT:-}            # e.g. text-embedding-3-small (leave empty if you have no quota)
AOAI_API_VERSION=${AOAI_API_VERSION:-2025-04-01-preview}
SEARCH_SKU=${SEARCH_SKU:-basic}                   # basic is the cheapest tier with vector search for this project
FOUNDRY_PROJECT_ENDPOINT=${FOUNDRY_PROJECT_ENDPOINT:-}   # optional: https://<resource>.services.ai.azure.com/api/projects/<project>
FOUNDRY_AGENT_NAME=${FOUNDRY_AGENT_NAME:-report-validator}
GITHUB_TOKEN_VALUE=${GITHUB_TOKEN:-}              # or GitHub App values below
GITHUB_APP_ID=${GITHUB_APP_ID:-}
GITHUB_PRIVATE_KEY_FILE=${GITHUB_PRIVATE_KEY_FILE:-}

ACR=acrcodeguard$SUF; LAW=law-codeguardian; APPI=appi-codeguardian; CAE=cae-codeguardian
SRCH=srch-codeguard$SUF; COSMOS=cosmos-codeguard$SUF; ST=stcodeguard$SUF; KV=kv-codeguard$SUF; ID=id-codeguard
echo "==> Using suffix $SUF (re-run with SUF=$SUF to update the same deployment), image tag $TAG"

az extension add -n containerapp --upgrade -y >/dev/null
az extension add -n application-insights --upgrade -y >/dev/null
az provider register -n Microsoft.App --wait >/dev/null
az provider register -n Microsoft.OperationalInsights --wait >/dev/null

# ------------------------------------------------------------------ Phase 1: foundation
az group create -n $RG -l $LOC -o none
az acr create -g $RG -n $ACR --sku Basic -o none
LAW_ID=$(az monitor log-analytics workspace create -g $RG -n $LAW -l $LOC --query id -o tsv)
LAW_CID=$(az monitor log-analytics workspace show -g $RG -n $LAW --query customerId -o tsv)
LAW_KEY=$(az monitor log-analytics workspace get-shared-keys -g $RG -n $LAW --query primarySharedKey -o tsv)
APPI_CONN=$(az monitor app-insights component create -g $RG -a $APPI -l $LOC --workspace $LAW_ID --query connectionString -o tsv)
az containerapp env create -g $RG -n $CAE -l $LOC --logs-workspace-id $LAW_CID --logs-workspace-key $LAW_KEY -o none

az search service create -g $RG -n $SRCH --sku $SEARCH_SKU -l $LOC --auth-options aadOrApiKey \
   --aad-auth-failure-mode http401WithBearerChallenge -o none
az cosmosdb create -g $RG -n $COSMOS --capabilities EnableServerless --locations regionName=$LOC -o none
az storage account create -g $RG -n $ST -l $LOC --sku Standard_LRS --allow-blob-public-access false -o none
az keyvault create -g $RG -n $KV -l $LOC --enable-rbac-authorization true -o none

ID_JSON=$(az identity create -g $RG -n $ID -o json)
ID_RES=$(echo "$ID_JSON" | python3 -c "import sys,json;print(json.load(sys.stdin)['id'])")
ID_PID=$(echo "$ID_JSON" | python3 -c "import sys,json;print(json.load(sys.stdin)['principalId'])")
ID_CID=$(echo "$ID_JSON" | python3 -c "import sys,json;print(json.load(sys.stdin)['clientId'])")

# ------------------------------------------------------------------ least-privilege roles for the managed identity
role() { az role assignment create --assignee-object-id $ID_PID --assignee-principal-type ServicePrincipal --role "$1" --scope "$2" -o none || true; }
AOAI_ID=$(az cognitiveservices account show -g $AOAI_RG -n $AOAI_NAME --query id -o tsv)
AOAI_ENDPOINT=$(az cognitiveservices account show -g $AOAI_RG -n $AOAI_NAME --query properties.endpoint -o tsv)
role "Cognitive Services OpenAI User" $AOAI_ID
role "Azure AI User" $AOAI_ID                                          # Foundry Agent Service calls
role "AcrPull" $(az acr show -n $ACR --query id -o tsv)
role "Search Index Data Contributor" $(az search service show -g $RG -n $SRCH --query id -o tsv)
role "Search Service Contributor" $(az search service show -g $RG -n $SRCH --query id -o tsv)
role "Storage Blob Data Contributor" $(az storage account show -g $RG -n $ST --query id -o tsv)
role "Key Vault Secrets User" $(az keyvault show -g $RG -n $KV --query id -o tsv)
az cosmosdb sql role assignment create -a $COSMOS -g $RG --principal-id $ID_PID --scope "/" \
   --role-definition-id 00000000-0000-0000-0000-000000000002 -o none || true   # Cosmos DB Built-in Data Contributor
ME=$(az ad signed-in-user show --query id -o tsv)
az role assignment create --assignee $ME --role "Key Vault Secrets Officer" --scope $(az keyvault show -g $RG -n $KV --query id -o tsv) -o none || true
echo "==> waiting 60s for role assignments to propagate"; sleep 60

# ------------------------------------------------------------------ secrets in Key Vault (never in images or code)
KV_URI=$(az keyvault show -g $RG -n $KV --query properties.vaultUri -o tsv)
WEBHOOK_SECRET=${WEBHOOK_SECRET:-$(openssl rand -hex 24)}
INTERNAL_TOKEN=$(openssl rand -hex 24)
API_KEY=${API_KEY:-$(openssl rand -hex 16)}
az keyvault secret set --vault-name $KV -n webhook-secret --value "$WEBHOOK_SECRET" -o none
az keyvault secret set --vault-name $KV -n internal-token --value "$INTERNAL_TOKEN" -o none
az keyvault secret set --vault-name $KV -n api-key --value "$API_KEY" -o none
az keyvault secret set --vault-name $KV -n github-token --value "${GITHUB_TOKEN_VALUE:-none}" -o none
if [ -n "$GITHUB_PRIVATE_KEY_FILE" ]; then az keyvault secret set --vault-name $KV -n github-private-key --file "$GITHUB_PRIVATE_KEY_FILE" -o none; fi
az keyvault secret set --vault-name $KV -n appinsights --value "$APPI_CONN" -o none

# ------------------------------------------------------------------ Phase 12: images (ACR Tasks builds in the cloud, no local Docker needed)
build() { az acr build -r $ACR -t codeguardian/$1:$TAG -f $2 . --no-logs -o none; echo "   built $1:$TAG"; }
build repo-mcp mcp_servers/repo_mcp/Dockerfile
build analysis-mcp mcp_servers/analysis_mcp/Dockerfile
build github-mcp mcp_servers/github_mcp/Dockerfile
build scanner-agent services/scanner_agent/Dockerfile
build validator-agent services/validator_agent/Dockerfile
build report-agent services/report_agent/Dockerfile
build report-validator-agent services/report_validator_agent/Dockerfile
build pr-gate-agent services/pr_gate_agent/Dockerfile
build orchestrator services/orchestrator/Dockerfile

# ------------------------------------------------------------------ container apps
SEARCH_ENDPOINT="https://$SRCH.search.windows.net"
COSMOS_ENDPOINT=$(az cosmosdb show -g $RG -n $COSMOS --query documentEndpoint -o tsv)
BLOB_URL="https://$ST.blob.core.windows.net"
SECRETS="internal-token=keyvaultref:${KV_URI}secrets/internal-token,identityref:$ID_RES \
 webhook-secret=keyvaultref:${KV_URI}secrets/webhook-secret,identityref:$ID_RES \
 api-key=keyvaultref:${KV_URI}secrets/api-key,identityref:$ID_RES \
 github-token=keyvaultref:${KV_URI}secrets/github-token,identityref:$ID_RES \
 appinsights=keyvaultref:${KV_URI}secrets/appinsights,identityref:$ID_RES"
COMMON_ENV="AZURE_CLIENT_ID=$ID_CID USE_MANAGED_IDENTITY=true AOAI_ENDPOINT=$AOAI_ENDPOINT CHAT_DEPLOYMENT=$CHAT_DEPLOYMENT \
 EMBED_DEPLOYMENT=$EMBED_DEPLOYMENT AOAI_API_VERSION=$AOAI_API_VERSION SEARCH_ENDPOINT=$SEARCH_ENDPOINT \
 COSMOS_ENDPOINT=$COSMOS_ENDPOINT BLOB_ACCOUNT_URL=$BLOB_URL INTERNAL_TOKEN=secretref:internal-token \
 APPLICATIONINSIGHTS_CONNECTION_STRING=secretref:appinsights GITHUB_TOKEN=secretref:github-token GITHUB_APP_ID=$GITHUB_APP_ID \
 FOUNDRY_PROJECT_ENDPOINT=$FOUNDRY_PROJECT_ENDPOINT FOUNDRY_AGENT_NAME=$FOUNDRY_AGENT_NAME \
 REPO_MCP_URL=http://repo-mcp ANALYSIS_MCP_URL=http://analysis-mcp GITHUB_MCP_URL=http://github-mcp \
 SCANNER_A2A_URL=http://scanner-agent VALIDATOR_A2A_URL=http://validator-agent REPORT_A2A_URL=http://report-agent \
 REPORT_VALIDATOR_A2A_URL=http://report-validator-agent PRGATE_A2A_URL=http://pr-gate-agent"
if [ -n "$GITHUB_PRIVATE_KEY_FILE" ]; then
  SECRETS="$SECRETS github-key=keyvaultref:${KV_URI}secrets/github-private-key,identityref:$ID_RES"
  COMMON_ENV="$COMMON_ENV GITHUB_PRIVATE_KEY=secretref:github-key"
fi

deploy() { # name image port ingress extra-env
  local name=$1 image=$2 port=$3 ingress=$4; shift 4
  if az containerapp show -g $RG -n $name -o none 2>/dev/null; then
    az containerapp secret set -g $RG -n $name --secrets $SECRETS -o none
    az containerapp update -g $RG -n $name --image $ACR.azurecr.io/codeguardian/$image:$TAG \
       --set-env-vars $COMMON_ENV PORT=$port PUBLIC_URL=http://$name/ "$@" -o none
  else
    az containerapp create -g $RG -n $name --environment $CAE --image $ACR.azurecr.io/codeguardian/$image:$TAG \
       --registry-server $ACR.azurecr.io --registry-identity $ID_RES --user-assigned $ID_RES \
       --target-port $port --ingress $ingress --min-replicas 1 --max-replicas 5 --scale-rule-name http \
       --scale-rule-type http --scale-rule-http-concurrency 20 --cpu 0.5 --memory 1.0Gi \
       --secrets $SECRETS --env-vars $COMMON_ENV PORT=$port PUBLIC_URL=http://$name/ "$@" -o none
  fi
  echo "   deployed $name ($ingress)"
}
deploy repo-mcp repo-mcp 8101 internal
deploy analysis-mcp analysis-mcp 8102 internal
deploy github-mcp github-mcp 8103 internal
deploy scanner-agent scanner-agent 8201 internal
deploy validator-agent validator-agent 8202 internal
deploy report-agent report-agent 8203 internal
deploy report-validator-agent report-validator-agent 8204 internal
deploy pr-gate-agent pr-gate-agent 8205 internal
deploy orchestrator orchestrator 8000 external WEBHOOK_SECRET=secretref:webhook-secret API_KEY=secretref:api-key

FQDN=$(az containerapp show -g $RG -n orchestrator --query properties.configuration.ingress.fqdn -o tsv)
az containerapp update -g $RG -n orchestrator --set-env-vars PUBLIC_BASE_URL=https://$FQDN -o none

cat <<EOF

==================================================================================
 CodeGuardian AI is deployed.
   App / API:        https://$FQDN
   GitHub webhook:   https://$FQDN/webhooks/github   (content type: application/json)
   Webhook secret:   stored in Key Vault $KV as 'webhook-secret'
                     read it with: az keyvault secret show --vault-name $KV -n webhook-secret --query value -o tsv
   API key (for the web screen / POST requests): az keyvault secret show --vault-name $KV -n api-key --query value -o tsv
 Next steps:
   1. Fill the knowledge index once:  set SEARCH_ENDPOINT=$SEARCH_ENDPOINT in .env, then  python -m rag.ingest
   2. (optional) Foundry agent:       python infra/foundry_create_agent.py, then re-run with FOUNDRY_PROJECT_ENDPOINT set
   3. Add the webhook to your GitHub test repository and enable branch protection requiring "CodeGuardian AI".
   4. Cost control: create a budget alert on $RG (Portal > Cost Management > Budgets). Stop apps after the demo:
        for a in \$(az containerapp list -g $RG --query [].name -o tsv); do az containerapp update -g $RG -n \$a --min-replicas 0 -o none; done
 Re-deploy after code changes:  SUF=$SUF bash infra/deploy.sh
==================================================================================
EOF
