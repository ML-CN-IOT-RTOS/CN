import argparse
import csv
import json
import os
import statistics
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VICTIM_IP = "10.0.0.100"


def get_json(url, timeout=2.0):
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--run-id", required=True, help="e.g. run01 .. run05")
    ap.add_argument("--duration", type=int, default=60, help="Run duration in seconds")
    ap.add_argument("--scenario", default="mixed_normal", help="Traffic label (e.g. mixed_normal)")
    ap.add_argument("--controller-url", default=os.environ.get("RYU_CTRL_URL", "http://127.0.0.1:8080"))
    args = ap.parse_args()

    base = args.controller_url.rstrip("/")
    before = get_json(f"{base}/attack")
    if not before.get("detection_enabled"):
        raise SystemExit("ERROR: detection_enabled is False. Enable detection via POST /config first.")

    rounds_start = int(before["stats"]["rounds"])
    alarms_start = int(before["stats"]["alarm_rounds"])
    print(f"[{args.run_id}] Started ({args.duration}s) | baseline stats: rounds={rounds_start}, alarms={alarms_start}")

    pps_samples = []
    flow_samples = []
    end_t = time.monotonic() + args.duration

    while time.monotonic() < end_t:
        time.sleep(min(5.0, max(0.0, end_t - time.monotonic())))
        try:
            feats = get_json(f"{base}/features").get(VICTIM_IP, {})
            atk = get_json(f"{base}/attack")
            if feats.get("status") == "Active":
                pps_samples.append(float(feats.get("packet_rate", 0.0)))
                flow_samples.append(float(feats.get("flow_count", 0.0)))
            print(
                f"  remaining={max(0, int(end_t - time.monotonic())):2d}s | "
                f"pps={feats.get('packet_rate', 0)} | flows={feats.get('flow_count', 0)} | "
                f"paired={feats.get('paired_flow_ratio', 0)} | alarm={atk['attack']['active']}"
            )
        except Exception as exc:
            print(f"  poll warning: {exc}")

    after = get_json(f"{base}/attack")
    rounds_end = int(after["stats"]["rounds"])
    alarms_end = int(after["stats"]["alarm_rounds"])
    delta_rounds = rounds_end - rounds_start
    delta_alarms = alarms_end - alarms_start
    fpr = (delta_alarms / delta_rounds) if delta_rounds > 0 else 0.0
    blocked = ";".join(after.get("blocked_sources", []))

    out_path = ROOT / "results" / "false_positive_rate.csv"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fields = [
        "timestamp_utc", "run_id", "scenario", "duration_sec",
        "delta_rounds", "delta_alarms", "fpr", "fpr_percent",
        "avg_active_pps", "avg_active_flows", "blocked_sources",
    ]
    write_header = not out_path.exists() or out_path.stat().st_size == 0

    row = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "run_id": args.run_id,
        "scenario": args.scenario,
        "duration_sec": args.duration,
        "delta_rounds": delta_rounds,
        "delta_alarms": delta_alarms,
        "fpr": round(fpr, 6),
        "fpr_percent": round(fpr * 100.0, 2),
        "avg_active_pps": round(statistics.mean(pps_samples), 2) if pps_samples else 0.0,
        "avg_active_flows": round(statistics.mean(flow_samples), 2) if flow_samples else 0.0,
        "blocked_sources": blocked,
    }

    with out_path.open("a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        if write_header:
            writer.writeheader()
        writer.writerow(row)

    print(f"\nSaved {args.run_id} -> {out_path}")
    print(f"  delta_rounds={delta_rounds}, delta_alarms={delta_alarms}, FPR={row['fpr_percent']}%")
    if row["avg_active_pps"] == 0.0:
        print("  WARNING: avg_active_pps is 0! Make sure normal traffic was running in Mininet.")

    # Print running Mean +/- SD across all recorded runs
    with out_path.open("r", newline="", encoding="utf-8") as f:
        all_rows = list(csv.DictReader(f))
    fprs = [float(r["fpr_percent"]) for r in all_rows]
    mean_fpr = statistics.mean(fprs)
    sd_fpr = statistics.stdev(fprs) if len(fprs) > 1 else 0.0
    print(f"Summary across {len(fprs)} run(s): FPR = {mean_fpr:.2f}% ± {sd_fpr:.2f}%")


if __name__ == "__main__":
    main()
