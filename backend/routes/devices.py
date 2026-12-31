from flask import Blueprint, request, jsonify

from database.database import db
from backend.models.device import Device
from backend.models.ip_mac_mapping import IpMacMapping


devices_bp = Blueprint(
    "devices",
    __name__,
    url_prefix="/api/devices"
)


@devices_bp.route("/", methods=["POST"])
def add_device():

    data = request.get_json()

    device = Device(
        ip_address=data["ip_address"],
        mac_address=data["mac_address"],
        hostname=data.get("hostname"),
        device_type=data.get("device_type"),
        status=data.get("status", "unknown"),
        trusted=data.get("trusted", False)
    )

    db.session.add(device)
    db.session.commit()

    return jsonify({
        "message": "Device added successfully",
        "device_id": device.id
    }), 201


@devices_bp.route("/", methods=["GET"])
def get_devices():

    devices = (
        Device.query
        .order_by(Device.last_seen.desc())
        .all()
    )

    mappings = {
        mapping.ip_address: mapping
        for mapping in IpMacMapping.query.all()
    }

    device_data = []

    for device in devices:
        item = device.to_dict()

        mapping = mappings.get(device.ip_address)

        item["mapping_conflict"] = (
            mapping.conflict_detected if mapping else False
        )

        device_data.append(item)

    return jsonify({
        "status": "ok",
        "count": len(device_data),
        "devices": device_data
    })