import json
from pathlib import Path


class BaselineManager:
    """Loads and provides access to trusted ARP baseline mappings."""

    def __init__(self, path="config/trusted_baseline.json", baseline_path=None):
        requested_path = Path(baseline_path or path)

        if requested_path.exists():
            self.baseline_path = requested_path
        else:
            package_root = Path(__file__).resolve().parents[1]
            self.baseline_path = package_root / requested_path

        self.path = self.baseline_path
        self.gateway_ip = None
        self.gateway_mac = None
        self.trusted = {}

        self.load()

    def load(self):
        if not self.baseline_path.exists():
            raise FileNotFoundError(
                f"Trusted baseline not found: {self.baseline_path}"
            )

        with self.baseline_path.open("r", encoding="utf-8") as file:
            data = json.load(file)

        self.gateway_ip = data.get("gateway_ip")
        self.gateway_mac = (
            data.get("gateway_mac") or ""
        ).strip().lower() or None

        self.trusted = {
            str(ip).strip(): str(mac).strip().lower()
            for ip, mac in data.get("trusted_devices", {}).items()
        }

    def is_trusted(self, ip, mac):
        return self.get_trusted_mac(ip) == str(mac).strip().lower()

    def get_trusted_mac(self, ip_address):
        return self.trusted.get(str(ip_address).strip())

    def is_gateway_ip(self, ip_address):
        return str(ip_address).strip() == self.gateway_ip

    def is_gateway_mac(self, mac_address):
        return str(mac_address).strip().lower() == self.gateway_mac