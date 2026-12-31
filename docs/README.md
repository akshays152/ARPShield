## Detection Assumptions

## Baseline
- Gateway: 192.168.1.1 / aa:bb:cc:dd:ee:01
- Trusted devices: 192.168.1.1, .10, .20, .30
- Unknown IPs are NOT flagged as baseline violations.
  They may be benign new devices.

## Thresholds
- Rate window: 1.0 s
- MAC change window: 60 s
- Alert cooldown: 10 s
- Rate thresholds: low/medium/high/critical as in severity.py

## False-positive fix
- Benign device 192.168.1.30 added to trusted baseline.
- baseline_rule only flags known-IP MAC mismatch.
- Regression test: test_benign_trusted_device_no_false_positive
