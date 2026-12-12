"""Unsupervised anomaly scoring of CloudTrail activity. pip install scikit-learn
Usage: python isolation_forest.py alerts.json"""
import json, sys, collections
from datetime import datetime
from sklearn.ensemble import IsolationForest

def features(alerts):
    w = collections.defaultdict(lambda: {"n": 0, "names": set(), "err": 0, "hour": 0})
    for a in alerts:
        aws = a.get("data", {}).get("aws", {})
        if not aws.get("eventName"):
            continue
        t = datetime.strptime(a["timestamp"][:19], "%Y-%m-%dT%H:%M:%S")
        k = (aws.get("sourceIPAddress"), t.strftime("%Y-%m-%d %H:") + f"{t.minute//5*5:02d}")
        w[k]["n"] += 1; w[k]["names"].add(aws["eventName"]); w[k]["err"] += bool(aws.get("errorCode")); w[k]["hour"] = t.hour
    keys = list(w)
    return keys, [[w[k]["n"], len(w[k]["names"]), w[k]["err"], w[k]["hour"]] for k in keys]

if __name__ == "__main__":
    keys, X = features([json.loads(l) for l in open(sys.argv[1]) if l.strip()])
    if len(X) < 20:
        sys.exit(f"Only {len(X)} windows: collect more normal activity first.")
    m = IsolationForest(contamination=0.05, random_state=0).fit(X)
    for score, k, x in sorted(zip(m.decision_function(X), keys, X))[:10]:
        print(f"{score:+.3f} ip={k[0]} window={k[1]} [events, distinct, errors, hour]={x}")
