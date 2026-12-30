# ARPShield — Testing, Evaluation & DoS-Like Impact Analysis Report (Person 3)

## 1. Testing Methodology & Environment
- **Environment:** Windows, Python 3.13.17 (`pytest 9.1.1`), isolated SQLite test databases (`tempfile.TemporaryDirectory`) for integration tests, and controlled synthetic ARP packet scenarios (433 total packets across 10 scenarios).
- **Detection Engine:** Person 2's rule-based `ARPSpoofDetector` (`detection/arp-detection/detection_engine/detector.py`) running all 7 rules (`gateway_impersonation`, `ip_mac_conflict`, `baseline_violation`, `duplicate_mac_claim`, `mac_change`, `gratuitous_arp` / `suspicious_arp_reply`, `rate_threshold_*`).
- **Mitigation Mode:** `DRY_RUN` (`prevention/mitigation.py` `MitigationController(dry_run=True)` and `run_final.py` `ISOLATE_DEVICE (DRY_RUN)`). No live network interfaces or OS firewall rules were modified.

## 2. False-Positive Root Cause & Fix
In the prior baseline, `normal_arp` failed with 20 false-positive events on 60 packets (`TP=5, FP=1, FN=0, TN=0`, Precision 83.33%). Investigation identified two distinct root causes:
1. **Trusted Baseline Mismatch:** `detection/arp-detection/config/trusted_baseline.json` mapped `192.168.1.10` to `11:22:33:44:55:66`, whereas `testing/scenarios/base.py` (`NORMAL_HOSTS`) mapped `192.168.1.10` to `00:11:22:33:44:10`, triggering `baseline_violation`.
   - **Fix:** Aligned `NORMAL_HOSTS["192.168.1.10"]` in `testing/scenarios/base.py` to `11:22:33:44:55:66`.
2. **Gratuitous ARP Replies in Normal Scenario:** `testing/scenarios/normal_arp.py` generated unsolicited gratuitous ARP replies (`sender_ip == target_ip`, `target_mac == ff:ff:ff:ff:ff:ff`), which `suspicious_reply_rule.py` intentionally flags as `gratuitous_arp`.
   - **Fix:** Updated `NormalARPScenario` to generate standard request/unicast-reply exchanges while preserving `suspicious_reply_rule.py` intact and verifying gratuitous ARP detection directly in `tests/test_detection_rules.py`.

## 3. Unit & Integration Test Results
- **Command:** `py -3.13 -m pytest tests -q`
- **Result:** **107 passed, 89 subtests passed** (0 failed).
  - Preserved all 98 existing unit tests.
  - Added `tests/test_detection_rules.py`: direct positive, negative, and boundary tests for all 7 detection rules (including rate thresholds at 50/51/201/501 packets) and FPR `None` handling when no negative samples exist.
  - Added `tests/test_integration_pipeline.py`: end-to-end workflow using Flask `app.test_client()` and an isolated temporary SQLite DB (`ARPSpoofDetector` → `/api/alerts/` → `/api/incidents/` → `/api/mitigation/` approve & execute `DRY_RUN` → `/api/recovery/` → `/api/impact/` → all 8 dashboard HTML routes returning HTTP 200).

## 4. Scenario Evaluation Results (`py -3.13 run_final.py`)

| Scenario | Expected Detection | Actual Detected | Outcome | Events | Packets | Latency (ms) |
|---|---|---|---|---:|---:|---:|
| `normal_arp` | False | False | PASS (TN) | 0 | 60 | — |
| `legitimate_new_host` | False | False | PASS (TN) | 0 | 24 | — |
| `ip_mac_conflict` | True | True | PASS (TP) | 32 | 35 | 0.39 |
| `gateway_spoofing` | True | True | PASS (TP) | 46 | 25 | 0.20 |
| `duplicate_ip` | True | True | PASS (TP) | 10 | 11 | 0.17 |
| `suspicious_replies` | True | True | PASS (TP) | 17 | 27 | 0.17 |
| `high_arp_rate` | True | True | PASS (TP) | 70 | 130 | 1.74 |
| `unexpected_mac_change` | True | True | PASS (TP) | 11 | 18 | 0.15 |
| `repeated_attack` | True | True | PASS (TP) | 163 | 73 | 0.12 |
| `post_attack_recovery` | False | False | PASS (TN) | 0 | 30 | — |

### Performance Metrics (Controlled Synthetic Evaluation)
- **Confusion Matrix:** `TP = 7`, `TN = 3`, `FP = 0`, `FN = 0`
- **Accuracy:** `1.0000` (100.00%)
- **Precision:** `1.0000` (100.00%)
- **Recall (Detection Rate):** `1.0000` (100.00%)
- **F1-Score:** `1.0000` (100.00%)
- **False Positive Rate:** `0.0000` (0.00%)
- **Time-to-First-Detection Latency:** Average `0.42 ms` (Min `0.12 ms`, Max `1.74 ms`, Median `0.17 ms`)

## 5. DoS-Like Network Disruption Analysis
ARP spoofing is a Layer-2 cache poisoning attack rather than a conventional volumetric DDoS attack, but it causes DoS-like availability disruption (traffic blackholing, MITM interception, and ARP flooding). Across the controlled synthetic evaluation:

| Indicator | Normal Phase | Attack Phase | Post-Mitigation (`DRY_RUN`) |
|---|---:|---:|---:|
| ARP Packet Rate (pps) | 0.63 | 12.70 | 0.56 |
| Suspicious Packets | 0 | 248 | 0 |
| Unique Source MACs | 8 | 17 | 7 |
| IP-MAC Conflicts | 0 | 5 | 0 |
| Disruption Score (0–1) | 0.1219 | 0.6931 | 0.1067 |

- ARP rate increased **20.2×** (+1915.87%) during attack conditions; post-mitigation (`DRY_RUN`) disruption dropped by **84.61%** (from `0.6931` to `0.1067`).

## 6. Generated Charts & Artifacts (`final_evaluation/`)
- `chart_arp_rate_comparison.png`
- `chart_events_by_scenario.png`
- `chart_detection_latency.png`
- `chart_mitigation_comparison.png`
- `chart_confusion_matrix.png`
- `chart_metrics_summary.png`
- `latest_report.json` (plus timestamped JSON, CSV, TXT, and MD reports)

## 7. Known Limitations
1. **Synthetic Traffic Only:** Evaluation uses deterministic synthetic packet generators rather than live Scapy captures on a physical LAN.
2. **Wall-Clock Timestamping in Two Rules:** `rate_threshold_rule.py` and `ARPTable.mac_changed()` use `time.time()` instead of packet timestamps; synthetic flood tests rely on fast batch execution to trigger rate thresholds.
3. **`DRY_RUN` Mitigation Only:** `MitigationController` simulates containment in memory; live firewall isolation and real-world packet-loss/RTT measurements are outside current scope.
4. **SQLAlchemy `utcnow()` Deprecation Warnings:** 8 `DeprecationWarning`s appear in existing `backend/routes/` and SQLAlchemy schema defaults during integration tests.
