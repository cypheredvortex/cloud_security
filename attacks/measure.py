"""Report detection and false positives from exported, authorized telemetry."""
import argparse
import csv
import json
from collections import Counter
from datetime import datetime
from pathlib import Path
from statistics import mean


def timestamp(value):
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.utcoffset() is None:
        raise ValueError(f"Timestamp must include a timezone: {value}")
    return result


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def read_alerts(path):
    alerts = {}
    with path.open(encoding="utf-8-sig") as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                alert = json.loads(line)
                alerts[str(alert["id"])] = alert
            except (ValueError, KeyError, TypeError) as error:
                raise ValueError(f"{path}:{line_number}: invalid Wazuh alert: {error}") from error
    return sorted(alerts.values(), key=lambda alert: timestamp(alert["timestamp"]))


def matches(alert, row):
    if str(alert["rule"]["id"]) != row["expected_rule"]:
        return False
    if row.get("alert_id") and str(alert["id"]) != row["alert_id"]:
        return False
    if row.get("event_id") and str(alert.get("data", {}).get("aws", {}).get("eventID")) != row["event_id"]:
        return False
    return not row.get("agent_name") or alert.get("agent", {}).get("name") == row["agent_name"]


def detections(rows, alerts, window_seconds):
    if not rows:
        raise ValueError("The scenario CSV contains no observations")
    observations = []
    claims = Counter()
    for row in rows:
        start = timestamp(row["start_utc"])
        candidates = []
        for alert in alerts:
            delay = (timestamp(alert["timestamp"]) - start).total_seconds()
            if 0 <= delay <= window_seconds and matches(alert, row):
                candidates.append((alert, delay))
        confirmed = bool(row.get("alert_id") or row.get("event_id"))
        if confirmed and len(candidates) == 1:
            claims[str(candidates[0][0]["id"])] += 1
        observations.append((row, candidates, confirmed))
    for row, candidates, confirmed in observations:
        if not candidates:
            yield row, "absente", None
        elif len(candidates) != 1 or claims[str(candidates[0][0]["id"])] > int(confirmed):
            yield row, "ambiguë", None
        else:
            _, delay = candidates[0]
            status = "confirmée" if confirmed else "candidate"
            yield row, status, delay


def baseline(alerts, start, end, labels):
    if end <= start:
        raise ValueError("The baseline end must come after its start")
    if any(row["verdict"] not in {"fp", "tp"} for row in labels):
        raise ValueError("Baseline verdicts must be fp or tp")
    verdicts = {row["alert_id"]: row["verdict"] for row in labels}
    if len(verdicts) != len(labels):
        raise ValueError("Duplicate alert ID in baseline labels")
    counts = {"tp": 0, "fp": 0, "unreviewed": 0}
    for alert in alerts:
        if "pfa" in alert["rule"].get("groups", []) and alert["rule"]["level"] >= 10:
            if start <= timestamp(alert["timestamp"]) < end:
                counts[verdicts.get(str(alert["id"]), "unreviewed")] += 1
    hours = (end - start).total_seconds() / 3600
    print(f"\nActivité normale sur {hours:g} h · {counts['tp']} vrais positifs · "
          f"{counts['fp']} faux positifs · {counts['unreviewed']} non qualifiées")
    if counts["unreviewed"] == 0:
        print(f"Faux positifs / jour d’observation · {24 * counts['fp'] / hours:.2f}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenarios", type=Path)
    parser.add_argument("alerts", type=Path)
    parser.add_argument("--window-seconds", type=int, default=1200)
    parser.add_argument("--baseline-start", type=timestamp)
    parser.add_argument("--baseline-end", type=timestamp)
    parser.add_argument("--baseline-labels", type=Path)
    args = parser.parse_args()
    if args.window_seconds <= 0:
        parser.error("--window-seconds must be positive")
    if bool(args.baseline_start) != bool(args.baseline_end) or (args.baseline_labels and not args.baseline_start):
        parser.error("Baseline reporting requires both --baseline-start and --baseline-end")
    try:
        rows = read_csv(args.scenarios)
        alerts = read_alerts(args.alerts)
        results = list(detections(rows, alerts, args.window_seconds))
        print("| Scénario | Technique | Règle | Alerte | Délai (s) |")
        print("|---|---|---|---|---|")
        for row, status, delay in results:
            scenario = row["scenario"].replace("|", "\\|")
            seconds = f"{delay:.3f}" if delay is not None else "—"
            print(f"| {scenario} | {row['technique']} | {row['expected_rule']} | {status} | {seconds} |")
        confirmed = [delay for _, status, delay in results if status == "confirmée"]
        unverified = sum(status in {"candidate", "ambiguë"} for _, status, _ in results)
        print(f"\nDétections confirmées · {len(confirmed)}/{len(results)} ({len(confirmed) / len(results):.1%})")
        if unverified:
            print(f"Correspondances à qualifier · {unverified}")
        if confirmed:
            print(f"Délai moyen des détections confirmées · {mean(confirmed):.3f} s")
        if args.baseline_start:
            labels = read_csv(args.baseline_labels) if args.baseline_labels else []
            baseline(alerts, args.baseline_start, args.baseline_end, labels)
    except (KeyError, ValueError, OSError) as error:
        parser.exit(2, f"{error}\n")


if __name__ == "__main__":
    main()
