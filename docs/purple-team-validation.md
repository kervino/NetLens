# NetLens: offline detection validation and alert triage

## Objective

NetLens is a Python/Scapy network traffic analysis project. This milestone extends the original PCAP analyser into a purple-team-inspired offline lab: generate labelled synthetic traffic, detect suspicious network patterns, investigate detection limitations, and preserve structured alert evidence for review.

The lab uses synthetic packets and documentation-only IP addresses. It does not transmit attack traffic, scan real systems, or connect to target services.

## Reproduce the experiment

From the repository root, create a Python virtual environment and install the pinned dependencies from `requirements.txt`. For Windows Command Prompt:

```cmd
py -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
```

Run the automated tests and both offline labs:

```cmd
python -m unittest discover -s tests -v
python -m lab.run_validation
python -m lab.run_triage_validation
python src\analyze.py data\netlens_triage_simulated_scan.pcap
```

On macOS or Linux, activate the virtual environment using `source .venv/bin/activate` and use forward slashes in the final command.

Generated PCAP files are stored in `data/`. JSON and text results are written to `reports/`; these generated artifacts are excluded from version control by the existing Git ignore rules.

## Architecture

```text
Synthetic traffic or existing PCAP
                 |
                 v
          Scapy packet parsing
                 |
                 v
         SYN scan detection
                 |
                 v
       TCP handshake enrichment
                 |
                 v
       Structured security alerts
                 |
                 v
         Text and JSON reports
```

| Component | Responsibility |
|---|---|
| `src/analyze.py` | PCAP analysis, command-line output, and report generation |
| `src/detections.py` | Rule-based SYN scan findings |
| `src/triage.py` | Correlates observed TCP handshake evidence |
| `src/alerts.py` | Creates repeatable alert identifiers, supporting evidence and investigation guidance |
| `lab/run_validation.py` | Generates six labelled synthetic scenarios and computes detection metrics |
| `lab/run_triage_validation.py` | Adds a complete-handshake scenario and validates evidence enrichment |
| `tests/` | Unit and end-to-end tests for analysis, detection, triage and alert compatibility |

## Baseline validation results

The detector identifies potential scan patterns by counting distinct destination ports associated with initial TCP SYN packets for a source/destination pair within fixed time intervals.

Observed local run, 19 December 2026:

| Synthetic scenario | Intended label | Detected | Outcome |
|---|---|---|---|
| Normal web access | Benign | No | TN |
| Repeated access to one service | Benign | No | TN |
| SYN-ACK replies | Benign | No | TN |
| Simulated scan | Suspicious | Yes | TP |
| Threshold scan | Suspicious | Yes | TP |
| Simulated benign multi-service check | Benign | Yes | FP |

| Metric | Result |
|---|---:|
| True positives | 2 |
| True negatives | 3 |
| False positives | 1 |
| False negatives | 0 |
| Accuracy | 83.3% |
| Precision | 66.7% |
| Recall | 100.0% |
| False positive rate | 25.0% |

These are results from six hand-designed, labelled synthetic scenarios, not a representative real-world dataset. In particular, the 25% false positive rate refers to one of four designated benign scenarios, not one quarter of network traffic.

## Investigation and triage

The benign multi-service check demonstrates why a network pattern alone cannot establish malicious intent. The original synthetic case contains only initial SYN packets; the capture therefore does not supply connection-completion evidence.

Rather than suppress that finding, the triage layer correlates matching SYN, SYN-ACK and ACK observations. It keeps the original alert and adds the number of observed attempts, completed handshakes, completed ports and an evidence-based review recommendation.

The seventh scenario adds a benign service check with complete synthetic TCP handshakes.

| Scenario | Raw alerts | Observed completed handshakes in alerts | Review classification |
|---|---:|---:|---|
| Normal web access | 0 | 0 | No alert |
| Repeated service | 0 | 0 | No alert |
| SYN-ACK replies | 0 | 0 | No alert |
| Simulated scan | 1 | 0 | Review |
| Threshold scan | 1 | 0 | Review |
| Benign service check, without completion evidence | 1 | 0 | Review |
| Completed service check | 1 | 5 | Context review |

No baseline alert is removed by triage. This milestone improves the evidence available to an analyst, not the measured baseline false positive rate.

## Structured alerts

The normal CLI now produces an additive `alerts` array in its versioned JSON report while retaining `scan_findings` for existing consumers. Each alert provides:

- A repeatable per-capture alert ID and rule identifier.
- Source and destination, observation window in UTC and affected destination ports.
- Observed SYN attempts and completed handshakes.
- Review classification, assessment, recommended investigation and limitations.

The same review evidence is available in the generated text report.

## Verification and limitations

All 18 automated tests passed locally on 19 December 2026, including the CLI compatibility test. Both offline lab commands completed successfully, and the CLI generated a structured alert for the simulated scan.

Important boundaries:

- A completed handshake does not prove benign intent.
- Missing handshake evidence may be caused by incomplete packet capture.
- The handshake logic is an offline heuristic, not a complete TCP state machine.
- Fixed time windows have boundary effects.
- Only the TCP SYN scan rule is evaluated here; the project is not a general-purpose IDS or SIEM.
- Real packet capture data may contain sensitive information. Only analyse captures you are authorised to use.

## Next steps

Extend the labelled dataset, add separate detection rules and regression tests, and build a review-oriented dashboard over the versioned JSON reports.
