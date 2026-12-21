import argparse
import csv
import json
import statistics
import time
import urllib.request
from pathlib import Path

BASE_URL = "http://127.0.0.1:8080"
CSV_PATH = Path("results/c4_monitoring.csv")
FIELDS = ["target_mbps", "run", "iperf3_mbps", "controller_util", "controller_mbps", "error_pct"]


def get_json(path):
    with urllib.request.urlopen(f"{BASE_URL}{path}", timeout=3) as r:
        return json.loads(r.read().decode("utf-8"))


def sample_steady_utilization(warmup_sec=6.0, rounds=2):
    print(f"Waiting {warmup_sec:.0f}s for steady-state traffic...")
    time.sleep(warmup_sec)

    last_round = get_json("/round")["round"]
    samples = []
    while len(samples) < rounds:
        time.sleep(0.5)
        cur = get_json("/round")["round"]
        if cur == last_round:
            continue
        last_round = cur
        links = get_json("/links")
        utils = [float(l["utilization"]) for l in links]
        max_u = max(utils) if utils else 0.0
        # Average the active links along the h1->h6 path (>= 50% of peak link)
        active = [u for u in utils if u > 0.01 and u >= 0.5 * max_u]
        if active:
            u_avg = statistics.mean(active)
            samples.append(u_avg)
            print(f"  [round {cur}] active link util = {u_avg:.4f} ({u_avg * 100:.2f} Mbps)")
        else:
            print(f"  [round {cur}] no active traffic detected yet...")

    return statistics.mean(samples)


def print_summary():
    if not CSV_PATH.exists():
        print(f"No file found at {CSV_PATH}")
        return
    with CSV_PATH.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        print("CSV is empty.")
        return

    by_target = {}
    for r in rows:
        by_target.setdefault(float(r["target_mbps"]), []).append(r)

    print("\n=== C4 Monitoring Accuracy Summary (Mean ± SD) ===")
    print(f"{'Target (Mbps)':>14} {'Runs':>5} {'iperf3 (Mbps)':>18} {'Controller (Mbps)':>20} {'Error (%)':>16}")
    print("-" * 78)
    for target in sorted(by_target):
        grp = by_target[target]
        ip_vals = [float(x["iperf3_mbps"]) for x in grp]
        ct_vals = [float(x["controller_mbps"]) for x in grp]
        er_vals = [float(x["error_pct"]) for x in grp]

        def fmt(vals):
            m = statistics.mean(vals)
            s = statistics.stdev(vals) if len(vals) > 1 else 0.0
            return f"{m:.2f} ± {s:.2f}"

        print(f"{target:>14.1f} {len(grp):>5d} {fmt(ip_vals):>18} {fmt(ct_vals):>20} {fmt(er_vals):>16}")


def main():
    ap = argparse.ArgumentParser(description="Log C4 monitoring validation runs and compute Mean ± SD.")
    ap.add_argument("--target", type=float, help="Target iperf3 bitrate in Mbps (e.g. 20, 50, 80)")
    ap.add_argument("--run", type=int, help="Run number (1..5)")
    ap.add_argument("--iperf3", type=float, default=None, help="Actual iperf3 bitrate (optional; prompts if omitted)")
    ap.add_argument("--summary", action="store_true", help="Only print Mean ± SD summary from CSV")
    args = ap.parse_args()

    if args.summary:
        print_summary()
        return

    if args.target is None or args.run is None:
        ap.error("Provide --target and --run (or use --summary).")

    util = sample_steady_utilization(warmup_sec=6.0, rounds=2)
    ctrl_mbps = util * 100.0

    if args.iperf3 is not None:
        iperf_mbps = args.iperf3
    else:
        raw = input(f"Enter actual iperf3 bitrate in Mbps [default {args.target}]: ").strip()
        iperf_mbps = float(raw) if raw else float(args.target)

    err_pct = abs(ctrl_mbps - iperf_mbps) / iperf_mbps * 100.0

    CSV_PATH.parent.mkdir(parents=True, exist_ok=True)
    write_header = not CSV_PATH.exists() or CSV_PATH.stat().st_size == 0
    with CSV_PATH.open("a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        if write_header:
            w.writeheader()
        w.writerow({
            "target_mbps": args.target,
            "run": args.run,
            "iperf3_mbps": round(iperf_mbps, 3),
            "controller_util": round(util, 4),
            "controller_mbps": round(ctrl_mbps, 3),
            "error_pct": round(err_pct, 3),
        })

    print(f"\nSaved run {args.run}: controller={ctrl_mbps:.2f} Mbps vs iperf3={iperf_mbps:.2f} Mbps -> error={err_pct:.2f}%")
    print_summary()


if __name__ == "__main__":
    main()
