import json


def load_packets_from_jsonl(path):
    packets = []
    with open(path, "r") as f:
        for line in f:
            line = line.strip()
            if line:
                packets.append(json.loads(line))
    return packets


def normalize_monitor_record(record):
    """
    Adapter for Oveiya's monitoring output.
    Expected keys: timestamp, src_mac, src_ip, dst_mac, dst_ip, op, packet_id
    """
    return {
        "timestamp": record["timestamp"],
        "src_mac": record["src_mac"].lower(),
        "src_ip": record["src_ip"],
        "dst_mac": record["dst_mac"].lower(),
        "dst_ip": record["dst_ip"],
        "op": str(record["op"]).lower(),
        "packet_id": record.get("packet_id", -1),
    }