import argparse
import csv
import re
import statistics
from pathlib import Path

PATTERN = re.compile(r'DDoS DETECTED toward .*?epoch=([0-9]+(?:\.[0-9]+)?)')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--markers', required=True, help='CSV containing run_id,scenario_start_epoch')
    ap.add_argument('--log', default='logs/ryu_server.log')
    ap.add_argument('--out', default='results/detection_time.csv')
    ap.add_argument('--summary-out', default='results/detection_time_summary.csv')
    args = ap.parse_args()

    detections = []
    for line in Path(args.log).read_text(errors='replace').splitlines():
        match = PATTERN.search(line)
        if match:
            detections.append(float(match.group(1)))

    with open(args.markers, newline='', encoding='utf-8') as f:
        markers = list(csv.DictReader(f))

    rows = []
    delays = []
    for item in markers:
        start = float(item['scenario_start_epoch'])
        later = [stamp for stamp in detections if stamp >= start]
        if later:
            det_epoch = min(later)
            delay = round(det_epoch - start, 4)
            delays.append(delay)
        else:
            det_epoch = ''
            delay = ''
        rows.append({
            'run_id': item['run_id'],
            'scenario_start_epoch': start,
            'detection_epoch': det_epoch,
            'detection_delay_seconds': delay,
        })

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = ['run_id', 'scenario_start_epoch', 'detection_epoch', 'detection_delay_seconds']
    with out.open('w', newline='', encoding='utf-8') as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    print(f'Wrote {len(rows)} detection timing rows to {out}')

    if not delays:
        print('No valid detection delays found; summary file not written.')
        return

    mean_s = round(statistics.mean(delays), 4)
    std_s = round(statistics.stdev(delays), 4) if len(delays) > 1 else 0.0
    min_s = round(min(delays), 4)
    max_s = round(max(delays), 4)

    summary_out = Path(args.summary_out)
    summary_out.parent.mkdir(parents=True, exist_ok=True)
    with summary_out.open('w', newline='', encoding='utf-8') as handle:
        writer = csv.writer(handle)
        writer.writerow(['runs', 'mean_seconds', 'std_seconds', 'min_seconds', 'max_seconds'])
        writer.writerow([len(delays), mean_s, std_s, min_s, max_s])

    print(f'Wrote summary to {summary_out}')
    print(f'Valid runs: {len(delays)} | Mean: {mean_s:.3f} s | Std: {std_s:.3f} s | Min: {min_s:.3f} s | Max: {max_s:.3f} s')


if __name__ == '__main__':
    main()
