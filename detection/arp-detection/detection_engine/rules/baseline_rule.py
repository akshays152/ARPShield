from detection_engine.alert_generator import make_alert
from detection_engine.severity import severity_for


def check(packet, ctx):
    ip = packet["src_ip"]
    mac = packet["src_mac"].lower()

    trusted_mac = ctx.baseline.get_trusted_mac(ip)

    # Unknown IP is not a baseline violation. It may be a benign new device.
    if not trusted_mac:
        return None

    if mac != trusted_mac:
        return make_alert(
            rule="baseline_violation",
            event_type="baseline_violation",
            severity=severity_for("baseline_violation"),
            attacker_mac=mac,
            attacker_ip=ip,
            victim_ip=ip,
            affected_ip=ip,
            affected_mac=mac,
            reason=f"IP {ip} claimed by MAC {mac}, expected trusted MAC {trusted_mac}",
            evidence={"expected_mac": trusted_mac, "observed_mac": mac},
            recommended_action="Verify device and review ARP cache",
        )
    return None
