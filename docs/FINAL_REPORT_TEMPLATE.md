# NETGUARD Technical Report — Results Pending

## System implementation
Describe the Mininet topology, OpenFlow 1.3 control plane, Ryu REST API, six runtime features, classifier, mitigation configuration, and Flask dashboard. Cite exact software versions from the actual test environment.

## Dataset provenance
Record source, collection date, capture/session IDs, label rules, class counts, feature units, and train/validation split. Do not treat row-wise CV on correlated observations as an independent test.

## Model evaluation
Insert the generated `results/model_comparison.csv` and confusion matrices. Report accuracy, precision, recall, F1, false-positive rate (FP/(FP+TN)), and inference latency. Clearly label repeated stratified CV estimates.

## SDN monitoring validation
Compare controller packet/bit rates against an independent benign traffic measurement and report relative error. State the measurement interval and any counter reset or flow expiration.

## Mitigation evaluation
Populate baseline and mitigated victim throughput and response time from independent probes. Include controller CPU, detection latency, and at least five repeated runs with mean ± standard deviation. No measurements are pre-filled.

## Limitations
Document meter support verified on the actual OVS datapath, topology-specific victim IP, spoofed-source limitations, dataset/session leakage risk, and tests not executed.

## Conclusion
Write only after the live Ubuntu/Mininet experiments have been completed.
