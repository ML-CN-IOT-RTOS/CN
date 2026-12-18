# Demo Checklist

- [ ] Record Ubuntu, kernel, Mininet, OVS, Ryu and Python versions.
- [ ] Confirm the lab is isolated and uses benign demonstration traffic only.
- [ ] Start Ryu with `--observe-links`; confirm switches connect on TCP 6653.
- [ ] Launch Mininet and verify every expected host and switch exists.
- [ ] Run `pingall`; record packet loss and explain any first-packet ARP delay.
- [ ] Confirm `/topology` lists every switch and learned host.
- [ ] Confirm `/links` lists discovered links before utilization samples are available.
- [ ] Confirm `/flows` and `/features` units and timestamps are consistent.
- [ ] Confirm the selected model and scaler load without warnings.
- [ ] Confirm mitigation rules and any meters are acknowledged by OVS; inspect Ryu OpenFlow error logs.
- [ ] Start Flask with `RYU_CTRL_URL=http://127.0.0.1:8080`; open the dashboard.
- [ ] Capture screenshots and raw CSVs for every experiment.
- [ ] Repeat baseline and mitigated measurements at least five times; calculate mean and standard deviation.
- [ ] Do not present uncollected measurements as results.
