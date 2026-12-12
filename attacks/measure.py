"""Compute real detection delays. Usage: python measure.py results.csv alerts.json"""
import csv, json, sys
from datetime import datetime
def ts(s): return datetime.fromisoformat(s.replace("Z", "+00:00").replace("+0000", "+00:00"))
alerts = [json.loads(l) for l in open(sys.argv[2]) if l.strip()]
rows = list(csv.DictReader(open(sys.argv[1])))
found = 0
print("| Scénario | Technique | Règle | Détecté | Délai (s) |\n|---|---|---|---|---|")
for r in rows:
    start = ts(r["start_utc"])
    hits = sorted(ts(a["timestamp"]) for a in alerts if a["rule"]["id"] == r["expected_rule"] and 0 <= (ts(a["timestamp"])-start).total_seconds() <= 1200)
    found += bool(hits)
    d = int((hits[0]-start).total_seconds()) if hits else "-"
    print(f"| {r['scenario']} | {r['technique']} | {r['expected_rule']} | {'oui' if hits else 'non'} | {d} |")
print(f"\nTaux de détection : {found}/{len(rows)}")
