"""Summarize repeated baseline/mitigated measurement runs without fabricating data."""
from pathlib import Path
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
ROOT = Path(__file__).resolve().parents[1]
source = ROOT / 'results/controller_metrics.csv'
if not source.exists():
    raise SystemExit('No results/controller_metrics.csv yet. Run the passive collector first.')
df = pd.read_csv(source)
for col in ['victim_packet_rate_pps','victim_bit_rate_bps','controller_cpu_percent']:
    df[col] = pd.to_numeric(df[col], errors='coerce')
numeric_columns = df.select_dtypes(include="number").columns
summary = df.groupby("phase")[numeric_columns].agg(
    ["mean", "std"]
)
summary.to_csv(ROOT / 'results/controller_metrics_summary.csv')
for metric, label in [('victim_packet_rate_pps','Victim packet rate (pps)'),
                      ('victim_bit_rate_bps','Victim bit rate (bps)'),
                      ('controller_cpu_percent','Collector process CPU (%)')]:
    ax = df.boxplot(column=metric, by='phase')
    ax.set_title(label); ax.set_xlabel('Condition'); ax.set_ylabel(label)
    plt.suptitle(''); plt.tight_layout()
    plt.savefig(ROOT / f'results/{metric}.png', dpi=160); plt.close()
print(summary)
print('Saved summary and plots. Add independent service throughput/latency measurements separately.')
