"""Calculate detection delay from manually timestamped lab run markers and Ryu logs.

Input CSV columns: run_id, scenario_start_epoch. The script only analyses logs;
it does not create or replay traffic.
"""
import argparse, csv, re
from pathlib import Path

PATTERN = re.compile(r'DDoS DETECTED toward .*?epoch=([0-9]+(?:\.[0-9]+)?)')

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--markers', required=True, help='CSV containing run_id,scenario_start_epoch')
    ap.add_argument('--log', default='logs/ryu_server.log')
    ap.add_argument('--out', default='results/detection_time.csv')
    args = ap.parse_args()
    detections = []
    for line in Path(args.log).read_text(errors='replace').splitlines():
        match = PATTERN.search(line)
        if match: detections.append(float(match.group(1)))
    markers = list(csv.DictReader(open(args.markers, newline='', encoding='utf-8')))
    rows=[]
    for item in markers:
        start=float(item['scenario_start_epoch'])
        later=[stamp for stamp in detections if stamp >= start]
        rows.append({'run_id':item['run_id'], 'scenario_start_epoch':start,
                     'detection_epoch':min(later) if later else '',
                     'detection_delay_seconds':round(min(later)-start, 4) if later else ''})
    out=Path(args.out); out.parent.mkdir(parents=True, exist_ok=True)
    with out.open('w', newline='', encoding='utf-8') as handle:
        writer=csv.DictWriter(handle, fieldnames=list(rows[0]) if rows else
            ['run_id','scenario_start_epoch','detection_epoch','detection_delay_seconds'])
        writer.writeheader(); writer.writerows(rows)
    print(f'Wrote {len(rows)} detection timing rows to {out}')

if __name__ == '__main__': main()
