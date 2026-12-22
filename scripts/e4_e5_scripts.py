import argparse, csv, json, re, subprocess, sys, threading, time, urllib.request
from pathlib import Path
import psutil

CTRL = 'http://127.0.0.1:8080'
VICTIM_IP = '10.0.0.100'


def api_get(path):
    with urllib.request.urlopen(f'{CTRL}{path}', timeout=3) as r:
        return json.loads(r.read().decode('utf-8'))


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


def ensure_v1_services(v1_pid):
    """Ensure HTTP (:8000), iperf3 servers (:5201-5204), and ICMP rule exist on v1."""
    ss = subprocess.run(
        ['mnexec', '-a', str(v1_pid), 'ss', '-tln'],
        capture_output=True, text=True
    ).stdout

    if ':8000' not in ss:
        subprocess.Popen(
            ['mnexec', '-a', str(v1_pid), 'python3', '-m', 'http.server', '8000'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True
        )
        time.sleep(0.5)

    for port in (5201, 5202, 5203, 5204):
        if f':{port}' not in ss:
            subprocess.run(
                ['mnexec', '-a', str(v1_pid), 'iperf3', '-s', '-p', str(port), '-D'],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )

    # Keep UDP load strictly one-way (no ICMP port-unreachable replies)
    chk = subprocess.run(
        ['mnexec', '-a', str(v1_pid), 'iptables', '-C', 'OUTPUT', '-p', 'icmp',
         '--icmp-type', 'destination-unreachable', '-j', 'DROP'],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    if chk.returncode != 0:
        subprocess.run(
            ['mnexec', '-a', str(v1_pid), 'iptables', '-A', 'OUTPUT', '-p', 'icmp',
             '--icmp-type', 'destination-unreachable', '-j', 'DROP'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )


def start_udp_load(attacker_pids):
    """Start 3 x 40 Mbps = 120 Mbps isolated UDP streams from a1..a3 to v1."""
    procs = []
    for pid, port in zip(attacker_pids, (5202, 5203, 5204)):
        p = subprocess.Popen(
            ['mnexec', '-a', str(pid), 'iperf3', '-c', VICTIM_IP, '-u', '-p', str(port), '-b', '40M', '-t', '60'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        procs.append(p)
    return procs


def stop_procs(procs):
    for p in procs:
        try:
            p.terminate()
            p.wait(timeout=2)
        except Exception:
            try:
                p.kill()
            except Exception:
                pass


def measure_throughput(c1_pid, target=VICTIM_IP, bitrate='50M', duration=10):
    try:
        proc = subprocess.run(
            ['mnexec', '-a', str(c1_pid), 'iperf3', '-c', target, '-p', '5201', '-b', bitrate, '-t', str(duration), '--forceflush'],
            capture_output=True, text=True, timeout=60
        )
        out = proc.stdout + '\n' + proc.stderr
    except subprocess.TimeoutExpired as exc:
        out = (
            (exc.stdout.decode(errors='ignore') if isinstance(exc.stdout, bytes) else (exc.stdout or ''))
            + '\n'
            + (exc.stderr.decode(errors='ignore') if isinstance(exc.stderr, bytes) else (exc.stderr or ''))
        )
    scale = {'': 1e-6, 'K': 1e-3, 'M': 1.0, 'G': 1e3}
    m = re.search(r'([\d.]+)\s+([KMG]?)bits/sec[^\n]*sender', out)
    if m:
        return round(float(m.group(1)) * scale[m.group(2)], 2), ''
    vals = [float(v) * scale[u] for v, u in re.findall(r'([\d.]+)\s+([KMG]?)bits/sec', out)]
    if vals:
        return round(sum(vals) / len(vals), 2), 'partial/congested'
    return 0.0, 'timeout/congested'


def measure_http_ms(c1_pid, url=f'http://{VICTIM_IP}:8000/', n=10, timeout=5.0):
    code = (
        "import time,urllib.request,json;"
        "ts=[];to=0;"
        f"\nfor _ in range({n}):\n"
        " t0=time.perf_counter()\n"
        f" try: urllib.request.urlopen('{url}',timeout={timeout}).read(); ts.append((time.perf_counter()-t0)*1000)\n"
        f" except Exception: to+=1; ts.append({timeout*1000})\n"
        "print(json.dumps({'avg_ms':round(sum(ts)/len(ts),2),'timeouts':to}))"
    )
    try:
        proc = subprocess.run(
            ['mnexec', '-a', str(c1_pid), 'python3', '-c', code],
            capture_output=True, text=True, timeout=int(n * timeout) + 15
        )
        lines = proc.stdout.strip().splitlines()
        if not lines:
            return round(timeout * 1000, 2), f'{n}/{n} http failed'
        data = json.loads(lines[-1])
        note = f"{data['timeouts']}/{n} http timeouts" if data['timeouts'] else ''
        return data['avg_ms'], note
    except subprocess.TimeoutExpired:
        return round(timeout * 1000, 2), f'{n}/{n} http timeout'


def parse_args():
    argv, run_from_flag = [], None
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
    pids = {h: find_pid(f'mininet:{h}') for h in ('v1', 'c1', 'a1', 'a2', 'a3')}
    missing = [h for h, p in pids.items() if not p]
    if missing:
        raise SystemExit(f'ERROR: Mininet hosts not found: {missing}. Start topo.track_topo in Terminal 2 first.')

    ensure_v1_services(pids['v1'])

    mit_on = (phase != 'baseline')
    mode = 'drop' if mit_on else 'off'
    api_post('/config', {'detection_enabled': True, 'mitigation_enabled': mit_on, 'rate_limit_pps': 0})

    load_procs = []
    try:
        if phase in ('baseline', 'mitigated'):
            print(f'Starting 120 Mbps UDP load from a1..a3 -> {VICTIM_IP}...')
            load_procs = start_udp_load([pids['a1'], pids['a2'], pids['a3']])
            if phase == 'baseline':
                time.sleep(5.0)
            else:
                print('Waiting for Ryu to detect and block attackers...')
                for _ in range(30):
                    blocked = api_get('/attack').get('blocked_sources') or []
                    if blocked:
                        print(f'Attackers blocked: {blocked}')
                        time.sleep(2.0)  # let link queue drain
                        break
                    time.sleep(1.0)

        ryu_pid = find_pid('ryu-manager')
        ryu_proc = psutil.Process(ryu_pid) if ryu_pid else None
        cpu_samples, stop_evt = [], threading.Event()
        if ryu_proc:
            ryu_proc.cpu_percent(interval=None)
            def poll_cpu():
                while not stop_evt.is_set():
                    time.sleep(2.0)
                    cpu_samples.append(ryu_proc.cpu_percent(interval=None))
            threading.Thread(target=poll_cpu, daemon=True).start()

        print(f'Measuring {phase.upper()} {run_id} (mitigation={mode})...')
        mbps, n1 = measure_throughput(pids['c1'])
        avg_ms, n2 = measure_http_ms(pids['c1'])
        stop_evt.set()
    finally:
        stop_procs(load_procs)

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
