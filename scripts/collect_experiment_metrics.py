"""Collect passive controller and local CPU measurements; generates no traffic."""
import argparse, csv, json, os, time, urllib.request
from datetime import datetime, timezone
from pathlib import Path
try:
    import psutil
except ImportError:
    psutil = None

ROOT = Path(__file__).resolve().parents[1]

def get_json(url, timeout=1.5):
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return json.loads(response.read().decode('utf-8'))

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--phase', choices=['baseline', 'mitigated'], required=True)
    ap.add_argument('--run-id', required=True)
    ap.add_argument('--duration', type=int, default=60)
    ap.add_argument('--controller-url', default=os.environ.get('RYU_CTRL_URL', 'http://127.0.0.1:8080'))
    ap.add_argument('--interval', type=float, default=5.0)
    args = ap.parse_args()
    if args.duration < 5 or args.interval <= 0:
        ap.error('duration must be >=5 and interval must be positive')
    out = ROOT / 'results'; out.mkdir(exist_ok=True)
    path = out / 'controller_metrics.csv'
    fields = ['timestamp_utc','run_id','phase','round_no','attack_active','victim_packet_rate_pps',
              'victim_bit_rate_bps','flow_count','src_ip_entropy','controller_cpu_percent']
    write_header = not path.exists() or path.stat().st_size == 0
    def find_controller_process():
        if not psutil:
            return None
        for candidate in psutil.process_iter(['pid', 'name', 'cmdline']):
            try:
                command = ' '.join(candidate.info.get('cmdline') or []).lower()
                if 'ryu-manager' in command or 'controller/track2_controller.py' in command:
                    return psutil.Process(candidate.info['pid'])
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return None
    proc = find_controller_process()
    if proc:
        proc.cpu_percent(interval=None)
    end = time.monotonic() + args.duration
    with path.open('a', newline='', encoding='utf-8') as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        if write_header: writer.writeheader()
        while time.monotonic() < end:
            stamp = datetime.now(timezone.utc).isoformat()
            row = {k: '' for k in fields}
            row.update(timestamp_utc=stamp, run_id=args.run_id, phase=args.phase)
            try:
                round_data = get_json(args.controller_url.rstrip('/') + '/round')
                attack_data = get_json(args.controller_url.rstrip('/') + '/attack')
                feature_data = get_json(args.controller_url.rstrip('/') + '/features')
                victim = feature_data.get('10.0.0.100', {}) if isinstance(feature_data, dict) else {}
                row.update(round_no=round_data.get('round', ''),
                    attack_active=attack_data.get('attack', {}).get('active', ''),
                    victim_packet_rate_pps=victim.get('packet_rate', ''),
                    victim_bit_rate_bps=victim.get('byte_rate', ''),
                    flow_count=victim.get('flow_count', ''),
                    src_ip_entropy=victim.get('src_ip_entropy', ''),
                    controller_cpu_percent=proc.cpu_percent(interval=None) if proc else '')
            except Exception as exc:
                row['controller_cpu_percent'] = f'collection_error:{type(exc).__name__}'
            writer.writerow(row); handle.flush()
            time.sleep(min(args.interval, max(0, end-time.monotonic())))
    print(f'Appended passive measurements to {path}')
    if not psutil: print('Note: install psutil to collect Ryu process CPU utilization.')
    elif proc is None: print('Note: Ryu process was not found; controller_cpu_percent is blank.')

if __name__ == '__main__': main()
