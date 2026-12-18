#!/bin/sh
# One-off setup for the ELK stack (runs in the elk-setup container, then exits):
#  1. Elasticsearch: 14-day retention policy + index template (field types for CodeGuardian logs)
#  2. Kibana: data view "CodeGuardian logs" + 4 dashboards "CodeGuardian 1. Overview" ... "CodeGuardian 4. PR Gate, Quality and Safety"
set -e
ES=http://elasticsearch:9200
KB=http://kibana:5601

echo "waiting for Elasticsearch..."
until curl -s "$ES/_cluster/health" | grep -qE '"status":"(green|yellow)"'; do sleep 5; done
curl -sf -X PUT "$ES/_ilm/policy/codeguardian-logs" -H 'Content-Type: application/json' --data-binary @/setup/elasticsearch/ilm-policy.json >/dev/null
curl -sf -X PUT "$ES/_index_template/codeguardian-logs" -H 'Content-Type: application/json' --data-binary @/setup/elasticsearch/index-template.json >/dev/null
echo "Elasticsearch ready: retention policy and index template installed"

echo "waiting for Kibana (first start takes 1-2 minutes)..."
until curl -s "$KB/api/status" | grep -q '"level":"available"'; do sleep 5; done
curl -sf -X POST "$KB/api/data_views/data_view" -H 'kbn-xsrf: true' -H 'Content-Type: application/json' \
  -d '{"override": true, "data_view": {"id": "codeguardian-logs", "title": "codeguardian-logs-*", "name": "CodeGuardian logs", "timeFieldName": "@timestamp"}}' >/dev/null
curl -s -X POST "$KB/api/kibana/settings" -H 'kbn-xsrf: true' -H 'Content-Type: application/json' \
  -d '{"changes": {"defaultIndex": "codeguardian-logs"}}' >/dev/null || true
echo "Kibana data view created"
RESULT=$(curl -s -X POST "$KB/api/saved_objects/_import?overwrite=true" -H 'kbn-xsrf: true' --form file=@/setup/kibana/codeguardian.ndjson)
echo "dashboard import: $RESULT" | cut -c1-600
echo "$RESULT" | grep -q '"success":true' || echo "WARNING: dashboard import reported problems (Discover still works with the data view)"
echo "ELK setup done: Kibana http://localhost:5601  ->  Dashboards -> search "CodeGuardian" (4 dashboards)"
