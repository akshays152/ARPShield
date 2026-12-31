"""Run controlled evaluation and persist its impact snapshot."""

from backend.app import app
from testing.run_evaluation import run_evaluation
from backend.services.impact_service import save_evaluation_impact


def main():
    print("Running controlled ARPShield evaluation...")

    report = run_evaluation()

    with app.app_context():
        metric = save_evaluation_impact(report)

    print("\nEvaluation snapshot saved successfully.")
    print("Database metric ID:", metric["id"])
    print("ARP rate:", metric["arp_rate_per_sec"])
    print("Unique MACs:", metric["unique_mac_count"])
    print("Affected hosts:", metric["affected_hosts_count"])
    print("Flood detected:", metric["flood_detected"])
    print("Data source: controlled synthetic evaluation")


if __name__ == "__main__":
    main()