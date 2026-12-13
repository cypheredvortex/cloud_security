"""Generates the Wazuh dashboard (OpenSearch Dashboards) and Grafana JSON."""
import json, pathlib
here = pathlib.Path(__file__).parent
IDX = "pfa-wazuh-alerts"
def vis(i, title, kind, aggs, query="rule.groups:pfa"):
    a = [{"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}}] + aggs
    src = {"query": {"query": query, "language": "kuery"}, "filter": [], "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"}
    return {"type": "visualization", "id": i, "attributes": {"title": title, "uiStateJSON": "{}",
            "visState": json.dumps({"title": title, "type": kind, "params": {}, "aggs": a}),
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(src)}},
            "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": IDX}]}
def terms(field, schema="bucket", i="2"):
    return {"id": i, "enabled": True, "type": "terms", "schema": schema, "params": {"field": field, "size": 10, "order": "desc", "orderBy": "1"}}
def timeline():
    return {"id": "2", "enabled": True, "type": "date_histogram", "schema": "segment", "params": {"field": "timestamp", "interval": "auto"}}
def dash(i, title, items):
    panels, refs = [], []
    for n, v in enumerate(items):
        panels.append({"version": "2.19.0", "panelIndex": str(n), "panelRefName": f"panel_{n}", "embeddableConfig": {},
                       "gridData": {"x": 24*(n % 2), "y": 15*(n//2), "w": 24, "h": 15, "i": str(n)}})
        refs.append({"name": f"panel_{n}", "type": "visualization", "id": v["id"]})
    return {"type": "dashboard", "id": i, "references": refs, "attributes": {"title": title, "panelsJSON": json.dumps(panels),
            "optionsJSON": "{}", "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}}}
det = [vis("pfa-total", "PFA - Total alerts", "metric", []),
       vis("pfa-time", "PFA - Alerts over time", "histogram", [timeline()]),
       vis("pfa-mitre", "PFA - ATT&CK techniques", "pie", [terms("rule.mitre.id", "segment")]),
       vis("pfa-rules", "PFA - Top rules", "table", [terms("rule.description")]),
       vis("pfa-ips", "PFA - Source IPs", "table", [terms("data.aws.sourceIPAddress")]),
       vis("pfa-levels", "PFA - Severity", "pie", [terms("rule.level", "segment")])]
inv = [vis("pfa-agents", "PFA - Alerts per agent", "table", [terms("agent.name")], ""),
       vis("pfa-services", "PFA - AWS services used", "table", [terms("data.aws.eventSource")], "data.aws.source:cloudtrail"),
       vis("pfa-idents", "PFA - Active identities", "table", [terms("data.aws.userIdentity.arn")], "data.aws.source:cloudtrail"),
       vis("pfa-ingest", "PFA - Indexed alerts over time", "histogram", [timeline()], ""),
       vis("pfa-flows", "PFA - VPC traffic decisions", "table", [terms("data.aws.action")], "data.aws.source:vpc"),
       vis("pfa-sources", "PFA - Alert sources", "table", [terms("location")], "")]
index_pattern = {"type": "index-pattern", "id": IDX,
                 "attributes": {"title": "wazuh-alerts-*", "timeFieldName": "timestamp"}, "references": []}
objs = [index_pattern] + det + inv + [dash("pfa-detection", "PFA - Détection", det), dash("pfa-inventory", "PFA - Inventaire et santé", inv)]
(here/"wazuh_dashboards.ndjson").write_text("\n".join(json.dumps(o) for o in objs) + "\n", encoding="utf-8", newline="\n")
def panel(i, title, expr, unit):
    return {"id": i, "title": title, "type": "timeseries", "datasource": {"type": "prometheus", "uid": "pfaprom"},
            "gridPos": {"x": 12*((i-1) % 2), "y": 8*((i-1)//2), "w": 12, "h": 8},
            "targets": [{"expr": expr, "refId": "A", "legendFormat": "{{instance}}"}], "fieldConfig": {"defaults": {"unit": unit}, "overrides": []}}
g = {"title": "PFA - Santé infrastructure", "uid": "pfahealth", "time": {"from": "now-1h", "to": "now"}, "panels": [
    panel(1, "Disponibilité", "up", "short"),
    panel(2, "CPU", '100 - avg by(instance)(rate(node_cpu_seconds_total{mode="idle"}[5m]))*100', "percent"),
    panel(3, "Mémoire utilisée", "(1 - node_memory_MemAvailable_bytes/node_memory_MemTotal_bytes)*100", "percent"),
    panel(4, "Trafic sortant", 'rate(node_network_transmit_bytes_total{device!="lo"}[5m])', "Bps")]}
(here/"grafana_health.json").write_text(json.dumps(g, indent=2), encoding="utf-8", newline="\n")
