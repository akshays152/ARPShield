import argparse
import csv
import json
import logging
from datetime import datetime, timezone
from pathlib import Path

import requests
from scapy.all import sniff

from network.device_tracker import DeviceTracker
from network.live_arp_formatter import PACKET_EVENT_FIELDS, process_arp_packet

try:
    from backend.services.detection_service import DetectionService
except ImportError:
    DetectionService = None


def configure_logging(log_file):
    log_path = Path(log_file)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[
            logging.FileHandler(log_path, encoding="utf-8"),
            logging.StreamHandler(),
        ],
    )


def send_to_backend(packets, backend_url):
    if not packets or not backend_url:
        return

    try:
        response = requests.post(
            backend_url,
            json={"packets": packets},
            timeout=5,
        )
        if response.status_code == 201:
            result = response.json()
            logging.info(
                "Backend received=%s, logged=%s",
                result.get("received", 0),
                result.get("logged", 0),
            )
        else:
            logging.warning(
                "Backend error: HTTP %s - %s",
                response.status_code,
                response.text,
            )
    except requests.RequestException as error:
        logging.warning("Backend connection failed (capture continues): %s", error)


def save_capture_outputs(captured_events, device_tracker, output_csv, device_table_json):
    csv_path = Path(output_csv)
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=PACKET_EVENT_FIELDS)
        writer.writeheader()
        writer.writerows(captured_events)

    device_path = Path(device_table_json)
    device_path.parent.mkdir(parents=True, exist_ok=True)
    with device_path.open("w", encoding="utf-8") as file:
        json.dump({"devices": device_tracker.get_device_table()}, file, indent=2)


def run_capture(
    packet_count=200,
    interface=None,
    output_csv="network/capture_output.csv",
    device_table_json="network/observed_devices.json",
    baseline_file="config/trusted_baseline.json",
    backend_url="http://127.0.0.1:5000/api/arp/packets",
    gateway_ips=None,
    batch_size=50,
    log_file="network/capture.log",
):
    configure_logging(log_file)
    device_tracker = DeviceTracker.from_baseline_file(baseline_file)
    captured_events = []

    detection_service = None
    if DetectionService is not None:
        detection_service = DetectionService(gateway_ips=gateway_ips or [])

    default_interface = interface if interface else "unknown"

    def handle_packet(packet):
        record = process_arp_packet(packet, default_interface=default_interface)
        if record is None:
            return

        captured_events.append(record)
        device_status = device_tracker.observe_packet(record)

        if device_status and device_status["status"] == "conflict":
            logging.warning(
                "IP-MAC conflict observed: ip=%s mac=%s trusted_mac=%s",
                device_status["ip"],
                device_status["mac"],
                device_status["trusted_mac"],
            )

        if detection_service is not None:
            try:
                detections = detection_service.process_packet(
                    timestamp=datetime.fromtimestamp(record["timestamp_epoch"], tz=timezone.utc),
                    source_ip=record["sender_ip"],
                    source_mac=record["sender_mac"],
                    target_ip=record["target_ip"],
                    target_mac=record["target_mac"],
                    operation=record["operation"],
                    interface=record["interface"],
                    packet_size=record["packet_size"],
                )
                if detections:
                    logging.warning("DETECTION: %d rule(s) triggered", len(detections))
                    for detection in detections:
                        logging.warning(
                            "  [%s] %s",
                            detection.severity.value,
                            detection.event_type.value,
                        )
            except Exception as error:
                logging.error("Detection error: %s", error)

        if len(captured_events) % batch_size == 0:
            logging.info("Captured %d ARP packets...", len(captured_events))
            send_to_backend(captured_events[-batch_size:], backend_url)

    logging.info("Starting ARP capture (target=%d, interface=%s)", packet_count, default_interface)
    sniff_kwargs = {
        "filter": "arp",
        "prn": handle_packet,
        "store": False,
        "count": packet_count,
    }
    if interface:
        sniff_kwargs["iface"] = interface

    sniff(**sniff_kwargs)

    remaining_count = len(captured_events) % batch_size
    if remaining_count:
        send_to_backend(captured_events[-remaining_count:], backend_url)

    save_capture_outputs(captured_events, device_tracker, output_csv, device_table_json)
    logging.info(
        "Capture complete: %d packets saved to %s; %d devices saved to %s",
        len(captured_events),
        output_csv,
        len(device_tracker.get_device_table()),
        device_table_json,
    )


def parse_arguments():
    parser = argparse.ArgumentParser(description="ARPShield Network Monitoring Capture")
    parser.add_argument("--count", type=int, default=200, help="Number of ARP packets to capture")
    parser.add_argument("--iface", type=str, default=None, help="Network interface name")
    parser.add_argument("--output", type=str, default="network/capture_output.csv", help="Output CSV path")
    parser.add_argument("--devices", type=str, default="network/observed_devices.json", help="Observed device table JSON path")
    parser.add_argument("--baseline", type=str, default="config/trusted_baseline.json", help="Trusted baseline JSON path")
    parser.add_argument("--backend-url", type=str, default="http://127.0.0.1:5000/api/arp/packets", help="Backend ingest URL")
    parser.add_argument("--gateway-ip", action="append", default=[], help="Gateway IP (repeatable)")
    parser.add_argument("--batch-size", type=int, default=50, help="Packets per backend batch")
    parser.add_argument("--log-file", type=str, default="network/capture.log", help="Capture log file path")
    return parser.parse_args()


if __name__ == "__main__":
    arguments = parse_arguments()
    run_capture(
        packet_count=arguments.count,
        interface=arguments.iface,
        output_csv=arguments.output,
        device_table_json=arguments.devices,
        baseline_file=arguments.baseline,
        backend_url=arguments.backend_url,
        gateway_ips=arguments.gateway_ip,
        batch_size=arguments.batch_size,
        log_file=arguments.log_file,
    )