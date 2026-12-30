from datetime import datetime, timezone
from scapy.layers.l2 import ARP

PACKET_EVENT_FIELDS = [
    "timestamp",
    "timestamp_epoch",
    "interface",
    "sender_ip",
    "sender_mac",
    "target_ip",
    "target_mac",
    "operation",
    "packet_size",
]


def normalize_operation(opcode):
    if opcode == 1:
        return "request"
    if opcode == 2:
        return "reply"
    return "unknown"


def process_arp_packet(pkt, default_interface="unknown"):
    """
    Parse a Scapy packet into the frozen ARPShield packet-event schema.
    Returns None if the packet does not contain an ARP layer.
    """
    if pkt is None or not pkt.haslayer(ARP):
        return None

    arp_layer = pkt[ARP]
    epoch_time = float(getattr(pkt, "time", datetime.now(timezone.utc).timestamp()))
    iso_timestamp = datetime.fromtimestamp(epoch_time, tz=timezone.utc).isoformat(timespec="milliseconds")

    interface_name = getattr(pkt, "sniffed_on", None)
    interface = str(interface_name) if interface_name else default_interface

    sender_mac = str(arp_layer.hwsrc).strip().lower() if arp_layer.hwsrc else ""
    target_mac = str(arp_layer.hwdst).strip().lower() if arp_layer.hwdst else ""

    return {
        "timestamp": iso_timestamp,
        "timestamp_epoch": epoch_time,
        "interface": interface,
        "sender_ip": str(arp_layer.psrc).strip(),
        "sender_mac": sender_mac,
        "target_ip": str(arp_layer.pdst).strip(),
        "target_mac": target_mac,
        "operation": normalize_operation(arp_layer.op),
        "packet_size": len(pkt),
    }