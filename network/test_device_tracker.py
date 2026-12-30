import tempfile
import unittest
from pathlib import Path
from network.device_tracker import DeviceTracker


class TestDeviceTracker(unittest.TestCase):
    def test_trusted_device_observation(self):
        tracker = DeviceTracker(trusted_devices={"192.168.1.1": "AA:BB:CC:DD:EE:01"})
        record = tracker.observe_packet({
            "timestamp": "2026-12-30T10:00:00.000+00:00",
            "interface": "Wi-Fi",
            "sender_ip": "192.168.1.1",
            "sender_mac": "aa:bb:cc:dd:ee:01",
            "operation": "reply",
        })

        self.assertEqual(record["status"], "trusted")
        self.assertEqual(record["packet_count"], 1)

    def test_unknown_device_is_classified_not_trusted(self):
        tracker = DeviceTracker(trusted_devices={"192.168.1.1": "aa:bb:cc:dd:ee:01"})
        record = tracker.observe_packet({
            "timestamp": "2026-12-30T10:00:01.000+00:00",
            "interface": "Wi-Fi",
            "sender_ip": "192.168.1.50",
            "sender_mac": "11:22:33:44:55:66",
            "operation": "request",
        })

        self.assertEqual(record["status"], "unknown")
        self.assertEqual(len(tracker.get_device_table()), 1)

    def test_conflict_detected_on_different_mac_for_trusted_ip(self):
        tracker = DeviceTracker(trusted_devices={"192.168.1.1": "aa:bb:cc:dd:ee:01"})
        record = tracker.observe_packet({
            "timestamp": "2026-12-30T10:00:02.000+00:00",
            "interface": "Wi-Fi",
            "sender_ip": "192.168.1.1",
            "sender_mac": "de:ad:be:ef:00:01",
            "operation": "reply",
        })

        self.assertEqual(record["status"], "conflict")

    def test_unspecified_ip_is_ignored(self):
        tracker = DeviceTracker()
        record = tracker.observe_packet({
            "timestamp": "2026-12-30T10:00:03.000+00:00",
            "interface": "Wi-Fi",
            "sender_ip": "0.0.0.0",
            "sender_mac": "11:22:33:44:55:66",
            "operation": "request",
        })

        self.assertIsNone(record)
        self.assertEqual(tracker.get_device_table(), [])

    def test_enroll_and_export_baseline(self):
        tracker = DeviceTracker()
        tracker.enroll_trusted_device("192.168.1.10", "8C:88:2B:40:07:BE")

        with tempfile.TemporaryDirectory() as tmp_dir:
            baseline_path = Path(tmp_dir) / "trusted_baseline.json"
            tracker.export_trusted_baseline(baseline_path)

            loaded = DeviceTracker.from_baseline_file(baseline_path)
            self.assertEqual(loaded.trusted_devices["192.168.1.10"], "8c:88:2b:40:07:be")


if __name__ == "__main__":
    unittest.main()