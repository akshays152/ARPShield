import json
from pathlib import Path


class DeviceTracker:
    """
    Tracks observed IP-MAC mappings from standardized ARP packet events
    and classifies devices against an optional trusted baseline.
    """

    def __init__(self, trusted_devices=None):
        self.trusted_devices = {}
        if trusted_devices:
            for ip_address, mac_address in trusted_devices.items():
                self.trusted_devices[str(ip_address).strip()] = str(mac_address).strip().lower()

        self.observed_devices = {}

    @classmethod
    def from_baseline_file(cls, filepath):
        path = Path(filepath)
        if not path.exists():
            return cls()

        with path.open("r", encoding="utf-8") as file:
            raw_data = json.load(file)

        # Supports either {"ip": "mac"} or {"trusted_devices": {"ip": "mac"}}
        if isinstance(raw_data, dict) and "trusted_devices" in raw_data:
            mapping = raw_data["trusted_devices"]
        elif isinstance(raw_data, dict):
            mapping = raw_data
        else:
            mapping = {}

        return cls(trusted_devices=mapping)

    def enroll_trusted_device(self, ip_address, mac_address):
        clean_ip = str(ip_address).strip()
        clean_mac = str(mac_address).strip().lower()
        self.trusted_devices[clean_ip] = clean_mac

        if clean_ip in self.observed_devices:
            current_mac = self.observed_devices[clean_ip]["mac"]
            self.observed_devices[clean_ip]["status"] = (
                "trusted" if current_mac == clean_mac else "conflict"
            )

    def observe_packet(self, packet_event):
        if not packet_event:
            return None

        sender_ip = str(packet_event.get("sender_ip", "")).strip()
        sender_mac = str(packet_event.get("sender_mac", "")).strip().lower()
        timestamp = packet_event.get("timestamp", "")
        interface = packet_event.get("interface", "unknown")

        # Skip unspecified ARP probe IP (0.0.0.0) so it does not pollute the device table
        if not sender_ip or sender_ip == "0.0.0.0" or not sender_mac:
            return None

        trusted_mac = self.trusted_devices.get(sender_ip)

        if sender_ip not in self.observed_devices:
            if trusted_mac is None:
                status = "unknown"
            elif trusted_mac == sender_mac:
                status = "trusted"
            else:
                status = "conflict"

            self.observed_devices[sender_ip] = {
                "ip": sender_ip,
                "mac": sender_mac,
                "observed_macs": [sender_mac],
                "trusted_mac": trusted_mac,
                "status": status,
                "interface": interface,
                "first_seen": timestamp,
                "last_seen": timestamp,
                "packet_count": 1,
            }
        else:
            record = self.observed_devices[sender_ip]
            record["last_seen"] = timestamp
            record["interface"] = interface
            record["packet_count"] += 1

            if sender_mac not in record["observed_macs"]:
                record["observed_macs"].append(sender_mac)

            if trusted_mac is not None:
                record["trusted_mac"] = trusted_mac
                record["status"] = "trusted" if sender_mac == trusted_mac else "conflict"
            elif len(record["observed_macs"]) > 1:
                record["status"] = "conflict"
            else:
                record["status"] = "unknown"

        return self.observed_devices[sender_ip]

    def get_device_table(self):
        return list(self.observed_devices.values())

    def export_trusted_baseline(self, filepath):
        path = Path(filepath)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"trusted_devices": self.trusted_devices}
        with path.open("w", encoding="utf-8") as file:
            json.dump(payload, file, indent=2)