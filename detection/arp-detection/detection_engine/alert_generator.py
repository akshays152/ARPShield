import uuid
import time

def make_alert(rule, severity, event_type=None, attacker_mac=None, attacker_ip=None,
               victim_ip=None, affected_ip=None, affected_mac=None,
               reason="", evidence=None, recommended_action=None):
    return {
        "alert_id": str(uuid.uuid4()),
        "timestamp": time.time(),
        "event_type": event_type or rule,
        "rule": rule,
        "severity": severity.label(),
        "attacker_mac": attacker_mac,
        "attacker_ip": attacker_ip,
        "victim_ip": victim_ip,
        "affected_ip": affected_ip or victim_ip or attacker_ip,
        "affected_mac": affected_mac or attacker_mac,
        "reason": reason,
        "evidence": evidence or {},
        "recommended_action": recommended_action,
    }
