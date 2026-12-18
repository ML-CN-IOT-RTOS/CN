# Project Demonstration Outline (10 minutes)

1. **Architecture (1 min):** Explain data plane, OpenFlow 1.3 control plane, REST interface, Flask proxy and dashboard.
2. **Topology (2 min):** Start Ryu with LLDP discovery, launch Track2Topo, show the four switches and learned hosts. Explain the separate six-switch LabTopo.
3. **Connectivity (1 min):** Demonstrate benign host reachability and explain proxy ARP cold-start behavior.
4. **Monitoring (2 min):** Show live `/topology`, `/links`, `/flows`, `/features` data; explain polling interval, ingress-only counters, packet-weighted entropy and units.
5. **ML (2 min):** Show dataset provenance, feature order, model comparison CSV, confusion matrices and the limitations of row-wise CV.
6. **Mitigation configuration (1 min):** Show configuration modes and explain that meter support is verified on the actual OVS datapath before claiming rate limiting.
7. **Evidence and limitations (1 min):** Present measured experiment results only, list tests not run, and explain next steps.
