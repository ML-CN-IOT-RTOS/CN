import argparse, csv, json, re, subprocess, sys, threading, time, urllib.request
from pathlib import Path
import psutil

CTRL = 'http://127.0.0.1:8080'

def api_post(path, payload):
    req = urllib.request.Request(
        f'{CTRL}{path}',
        data=json.dumps(payload).encode('utf-8'),
        headers={'Content-Type': 'application/json'},
        method='POST',
    )
    with urllib.request.urlopen(req, timeout=3) as r:
        return json.loads(r.read().decode('utf-8'))

def find_pid(needle):
    for p in psutil.process_iter(['pid', 'cmdline']):
        try:
            cmd = ' '.join(p.info.get('cmdline') or [])
            if needle in cmd:
                return p.info['pid']
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return None

def measure_throughput(c1_pid, target='10.0.0.100', bitrate='50M', duration=10):
    try:
        proc = subprocess.run(
            ['mnexec', '-a', str(c1_pid), 'iperf3', '-c', target, '-b', bitrate, '-t', str(duration), '--forceflush'],
            capture_output=True, text=True, timeout=120
        )
        out = proc.stdout + '\n' + proc.stderr
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout.decode(errors='ignore') if isinstance(exc.stdout, bytes) else (exc.stdout or '')) + '\n' + (exc.stderr.decode(errors='ignore') if isinstance(exc.stderr, bytes) else (exc.stderr or ''))
    scale = {'': 1e-6, 'K': 1e-3, 'M': 1.0, 'G': 1e3}
    m = re.search(r'([\d.]+)\s+([KMG]?)bits/sec[^\n]*sender', out)
    if m:
        return round(float(m.group(1)) * scale[m.group(2)], 2), ''
    vals = [float(v) * scale[u] for v, u in re.findall(r'([\d.]+)\s+([KMG]?)bits/sec', out)]
    if vals:
        return round(sum(vals) / len(vals), 2), 'partial/congested'
    return 0.0, 'timeout/congested'

def measure_http_ms(c1_pid, url='http://10.0.0.100:8000/', n=10, timeout=5.0):
    code = (
        "import time,urllib.request,json;"
        f"ts=[];to=0;"
        f"\nfor _ in range({n}):\n"
        " t0=time.perf_counter()\n"
        f" try: urllib.request.urlopen('{url}',timeout={timeout}).read(); ts.append((time.perf_counter()-t0)*1000)\n"
        f" except Exception: to+=1; ts.append({timeout*1000})\n"
        "print(json.dumps({'avg_ms':round(sum(ts)/len(ts),2),'timeouts':to}))"
    )
    proc = subprocess.run(
        ['mnexec', '-a', str(c1_pid), 'python3', '-c', code],
        capture_output=True, text=True, timeout=int(n * timeout) + 15
    )
    data = json.loads(proc.stdout.strip().splitlines()[-1])
    note = f"{data['timeouts']}/{n} http timeouts" if data['timeouts'] else ''
    return data['avg_ms'], note

def parse_args():
    # Support --run01 .. --run99 as well as --run run01
    argv = []
    run_from_flag = None
    for a in sys.argv[1:]:
        m = re.fullmatch(r'--run(\d+)', a)
        if m:
            run_from_flag = f'run{int(m.group(1)):02d}'
        else:
            argv.append(a)
    ap = argparse.ArgumentParser()
    grp = ap.add_mutually_exclusive_group(required=True)
    grp.add_argument('--normal', action='store_true')
    grp.add_argument('--baseline', action='store_true')
    grp.add_argument('--mitigated', '--metigated', dest='mitigated', action='store_true')
    ap.add_argument('--run', default=run_from_flag)
    ap.add_argument('--out', default='results/e4_e5_results.csv')
    args = ap.parse_args(argv)
    if not args.run:
        ap.error('Specify run number, e.g. --run01')
    phase = 'normal' if args.normal else ('baseline' if args.baseline else 'mitigated')
    return phase, args.run, args.out

def main():
    phase, run_id, out_path = parse_args()
    c1_pid = find_pid('mininet:c1')
    if not c1_pid:
        raise SystemExit('ERROR: Mininet host c1 not found. Start topo.track_topo in Terminal 2 first.')

    mit_on = (phase != 'baseline')
    mode = 'drop' if mit_on else 'off'
    api_post('/config', {'detection_enabled': True, 'mitigation_enabled': mit_on, 'rate_limit_pps': 0})

    ryu_pid = find_pid('ryu-manager')
    ryu_proc = psutil.Process(ryu_pid) if ryu_pid else None
    cpu_samples, stop_evt = [], threading.Event()
    if ryu_proc:
        ryu_proc.cpu_percent(interval=None)  # prime first reading
        def poll_cpu():
            while not stop_evt.is_set():
                time.sleep(2.0)
                cpu_samples.append(ryu_proc.cpu_percent(interval=None))
        t = threading.Thread(target=poll_cpu, daemon=True)
        t.start()

    print(f'Running {phase.upper()} {run_id} (mitigation={mode})...')
    mbps, n1 = measure_throughput(c1_pid)
    avg_ms, n2 = measure_http_ms(c1_pid)
    stop_evt.set()

    avg_cpu = round(sum(cpu_samples) / len(cpu_samples), 2) if cpu_samples else ''
    notes = '; '.join(x for x in (n1, n2) if x) or 'ok'

    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    write_header = not path.exists() or path.stat().st_size == 0
    with path.open('a', newline='', encoding='utf-8') as f:
        w = csv.writer(f)
        if write_header:
            w.writerow(['run_id', 'phase', 'victim_throughput_mbps', 'response_time_ms', 'avg_ryu_cpu_percent', 'mitigation_mode', 'notes'])
        w.writerow([run_id, phase, mbps, avg_ms, avg_cpu, mode, notes])

    print(f'SAVED -> {run_id} | {phase} | {mbps} Mbps | {avg_ms} ms | CPU {avg_cpu}% | {notes}')

if __name__ == '__main__':
    main()
