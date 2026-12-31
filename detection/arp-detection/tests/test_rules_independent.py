import time
from detection_engine.detector import ARPSpoofDetector


def pkt(**overrides):
    base = {
        "timestamp": time.time(),
        "src_mac": "11:22:33:44:55:66",
        "src_ip": "192.168.1.10",
        "dst_mac": "ff:ff:ff:ff:ff:ff",
        "dst_ip": "192.168.1.1",
        "op": "reply",
        "packet_id": 1,
    }
    base.update(overrides)
    return base


def test_gateway_spoof():
    d = ARPSpoofDetector("config/trusted_baseline.json")
    events = d.process(pkt(src_mac="de:ad:be:ef:00:01", src_ip="192.168.1.1"))
    assert any(e.rule == "gateway_impersonation" for e in events)


def test_ip_mac_conflict():
    d = ARPSpoofDetector("config/trusted_baseline.json")
    d.process(pkt(src_ip="192.168.1.10", src_mac="11:22:33:44:55:66"))
    events = d.process(pkt(src_ip="192.168.1.10", src_mac="99:99:99:99:99:99"))
    assert any(e.rule == "ip_mac_conflict" for e in events)


def test_baseline_violation():
    d = ARPSpoofDetector("config/trusted_baseline.json")
    events = d.process(pkt(src_ip="192.168.1.10", src_mac="99:99:99:99:99:99"))
    assert any(e.rule == "baseline_violation" for e in events)


def test_duplicate_ip_claim():
    d = ARPSpoofDetector("config/trusted_baseline.json")
    d.process(pkt(src_ip="192.168.1.10", src_mac="11:22:33:44:55:66"))
    events = d.process(pkt(src_ip="192.168.1.11", src_mac="11:22:33:44:55:66"))
    assert any(e.rule == "duplicate_mac_claim" for e in events)


def test_mac_change():
    d = ARPSpoofDetector("config/trusted_baseline.json")
    d.process(pkt(src_ip="192.168.1.40", src_mac="aa:aa:aa:aa:aa:01"))
    events = d.process(pkt(src_ip="192.168.1.40", src_mac="aa:aa:aa:aa:aa:02"))
    assert any(e.rule == "mac_change" for e in events)


def test_suspicious_reply():
    d = ARPSpoofDetector("config/trusted_baseline.json")
    events = d.process(pkt(src_ip="192.168.1.50", dst_ip="192.168.1.1",
                       src_mac="77:88:99:aa:bb:cc", op="reply"))
    assert any(e.rule == "suspicious_arp_reply" for e in events)


def test_high_rate():
    d = ARPSpoofDetector("config/trusted_baseline.json")
    events = []
    now = time.time()
    for i in range(60):
        events.extend(d.process(pkt(timestamp=now + i * 0.01,
                                    src_ip="192.168.1.60",
                                    src_mac="aa:aa:aa:aa:aa:10")))
    assert any("rate" in e.rule for e in events)


def test_benign_trusted_device_no_false_positive():
    d = ARPSpoofDetector("config/trusted_baseline.json")
    events = d.process(pkt(src_ip="192.168.1.30",
                       src_mac="aa:bb:cc:dd:ee:30",
                       op="request"))
    assert events == []