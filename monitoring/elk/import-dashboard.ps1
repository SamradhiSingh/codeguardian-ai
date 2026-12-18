# Re-import the 4 Kibana dashboards (and the Elasticsearch field types) without restarting ELK.
# Run from the codeguardian-ai folder:  powershell -ExecutionPolicy Bypass -File monitoring\elk\import-dashboard.ps1
$tpl = "monitoring/elk/elasticsearch/index-template.json"
$t = curl.exe -s -X PUT "http://localhost:9200/_index_template/codeguardian-logs" -H "Content-Type: application/json" --data-binary "@$tpl"
if ($t -match '"acknowledged":true') { "Index template updated" } else { "Index template: $t" }

# Add the field types to today's (already created) index too, one field at a time, so every chart
# finds its fields even before that kind of event has happened. Fields that already exist are skipped.
$props = (Get-Content $tpl -Raw | ConvertFrom-Json).template.mappings.properties
$added = 0
foreach ($p in $props.PSObject.Properties) {
    $body = @{ properties = @{ $p.Name = $p.Value } } | ConvertTo-Json -Depth 5 -Compress
    $tmp = New-TemporaryFile
    Set-Content -Path $tmp -Value $body -Encoding ascii
    $r = curl.exe -s -X PUT "http://localhost:9200/codeguardian-logs-*/_mapping" -H "Content-Type: application/json" --data-binary "@$tmp"
    Remove-Item $tmp
    if ($r -match '"acknowledged":true') { $added++ }
}
"Field types checked on existing indices ($added ok)"

$r = curl.exe -s -X POST "http://localhost:5601/api/saved_objects/_import?overwrite=true" -H "kbn-xsrf: true" --form "file=@monitoring/elk/kibana/codeguardian.ndjson"
$r.Substring(0, [Math]::Min(600, $r.Length))
if ($r -match '"success":true') {
    # remove the dashboards and charts of earlier versions (they are no longer in codeguardian.ndjson)
    $removed = 0
    foreach ($line in Get-Content "monitoring/elk/kibana/retired-objects.txt") {
        if (-not $line.Trim()) { continue }
        $type, $id = $line.Trim().Split(" ")
        $d = curl.exe -s -o NUL -w "%{http_code}" -X DELETE "http://localhost:5601/api/saved_objects/$type/$id" -H "kbn-xsrf: true"
        if ($d -eq "200") { $removed++ }
    }
    "Old dashboards and charts removed: $removed"
    "OK - open Kibana -> Dashboards -> search 'CodeGuardian' (4 dashboards)"
} else { "Import failed - send the text above" }
