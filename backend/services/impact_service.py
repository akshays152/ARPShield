"""Persist controlled synthetic evaluation impact metrics."""

import json
import math

from database.database import db
from backend.models.network_impact import NetworkImpactMetric


ARP_FLOOD_THRESHOLD_PPS = 50.0


def save_evaluation_impact(report):
    """Save one controlled evaluation snapshot to SQLite."""

    impact_report = report.get("ddos_impact", report)

    comparison = impact_report.get("traffic_comparison", {})
    suspicious_profile = comparison.get("abnormal", {})
    impact = impact_report.get("ddos_impact_analysis", {})

    if not suspicious_profile or not impact:
        raise ValueError("Incomplete DDoS impact evaluation report.")

    arp_rate = float(impact.get("suspicious_arp_rate", 0) or 0)
    ratio = suspicious_profile.get("request_reply_ratio", 0)

    ratio_is_unbounded = (
        not isinstance(ratio, (int, float))
        or not math.isfinite(ratio)
    )

    if ratio_is_unbounded:
        ratio = 0.0

    affected_macs = impact.get("affected_macs", [])

    details = {
        "data_source": "controlled synthetic evaluation",
        "suspicious_events": impact.get("suspicious_events", 0),
        "affected_ips": impact.get("affected_ips", []),
        "affected_macs": affected_macs,
        "conflicting_mappings": impact.get("conflicting_mappings", 0),
        "pre_mitigation_disruption": impact.get(
            "pre_mitigation_disruption"
        ),
        "post_mitigation_disruption": impact.get(
            "post_mitigation_disruption"
        ),
        "improvement_percent": impact.get("improvement_percent"),
        "request_reply_ratio_unbounded": ratio_is_unbounded,
        "flood_threshold_pps": ARP_FLOOD_THRESHOLD_PPS,
        "note": "Evaluation data, not live network telemetry."
    }

    metric = NetworkImpactMetric(
        arp_rate_per_sec=arp_rate,
        request_reply_ratio=float(ratio),
        unique_mac_count=len(affected_macs),
        flood_detected=arp_rate >= ARP_FLOOD_THRESHOLD_PPS,
        affected_hosts_count=int(impact.get("affected_hosts", 0)),
        details=json.dumps(details)
    )

    try:
        db.session.add(metric)
        db.session.commit()
    except Exception:
        db.session.rollback()
        raise

    return metric.to_dict()