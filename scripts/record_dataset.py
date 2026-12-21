import argparse
import csv
import os
import time
import urllib.request
import json

BASE_URL = 'http://127.0.0.1:8080'
VICTIM_IP = '10.0.0.100'
FEATURE_NAMES = [
    'packet_rate', 'byte_rate', 'flow_count',
    'packets_per_flow', 'src_ip_entropy', 'paired_flow_ratio'
]


def get_json(path):
    with urllib.request.urlopen(f'{BASE_URL}{path}', timeout=3) as resp:
        return json.loads(resp.read().decode())


def main():
    parser = argparse.ArgumentParser(description='Record Track 2 feature dataset from Ryu REST API')
    parser.add_argument('--label', type=int, required=True, choices=[0, 1],
                        help='0 = normal, 1 = attack')
    parser.add_argument('--attack-type', type=str, default='normal',
                        help='normal, syn, udp, or icmp')
    parser.add_argument('--rounds', type=int, default=30,
                        help='Number of controller rounds to record (each round = 5s)')
    parser.add_argument('--out', type=str, default='data/dataset.csv',
                        help='Output CSV path')
    args = parser.parse_args()

    os.makedirs(os.path.dirname(args.out) or '.', exist_ok=True)
    write_header = not os.path.exists(args.out)

    last_round = get_json('/round')['round']
    recorded = 0
    print(f"Recording {args.rounds} rounds | label={args.label} ({args.attack_type}) -> {args.out}")

    with open(args.out, 'a', newline='') as f:
        writer = csv.writer(f)
        if write_header:
            writer.writerow(FEATURE_NAMES + ['label', 'attack_type'])

        while recorded < args.rounds:
            time.sleep(1.0)
            info = get_json('/round')
            if info['round'] == last_round:
                continue
            last_round = info['round']

            feats = get_json('/features').get(VICTIM_IP)
            if not feats or feats.get('status') != 'Active':
                print(f"[round {last_round}] No active traffic toward {VICTIM_IP}, skipping...")
                continue

            row = [feats[name] for name in FEATURE_NAMES] + [args.label, args.attack_type]
            writer.writerow(row)
            f.flush()
            recorded += 1
            print(f"[{recorded}/{args.rounds}] pps={feats['packet_rate']} | "
                  f"bps={feats['byte_rate']} | flows={feats['flow_count']} | "
                  f"H={feats['src_ip_entropy']} | paired={feats['paired_flow_ratio']}")

    print(f"Done! Saved {recorded} rows to {args.out}")


if __name__ == '__main__':
    main()
