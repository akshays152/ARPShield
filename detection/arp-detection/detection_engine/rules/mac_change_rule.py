from detection_engine.alert_generator import make_alert
from detection_engine.severity import severity_for


def check(packet, ctx):
    ip = packet["src_ip"]
    if ctx.arp_table.mac_changed(ip, now=packet.get("timestamp")):
        return make_alert(
            rule="mac_change",
            event_type="mac_change",
            severity=severity_for("mac_change"),
            attacker_mac=packet["src_mac"],
            attacker_ip=ip,
            victim_ip=ip,
            affected_ip=ip,
            affected_mac=packet["src_mac"],
            reason=f"MAC for IP {ip} changed recently",
            evidence={},
            recommended_action="verify_device",
        )
    return None
