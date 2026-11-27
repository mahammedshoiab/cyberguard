
from pathlib import Path
import json

from flask import Flask, request, jsonify, send_from_directory

from threat_detector import detect_threat, save_threat_log
from database import get_connection
from network_monitor import get_network_activity

app = Flask(__name__)

# Stores the previous network snapshot for traffic-delta analysis
previous_network_snapshot = None

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"


@app.route("/")
def home():
    return jsonify({
        "message": "CyberGuard Threat Detection API is running",
        "dashboard": "/dashboard"
    })


@app.route("/dashboard")
def dashboard():
    return send_from_directory(FRONTEND_DIR, "index.html")


@app.route("/<path:filename>")
def frontend_files(filename):
    return send_from_directory(FRONTEND_DIR, filename)


@app.route("/api/analyze", methods=["POST"])
def analyze_activity():
    data = request.get_json(silent=True)

    if not data:
        return jsonify({
            "error": "JSON data is required"
        }), 400

    required_fields = [
        "source_ip",
        "connection_count",
        "failed_logins",
        "bytes_sent",
    ]

    for field in required_fields:
        if field not in data:
            return jsonify({
                "error": f"Missing required field: {field}"
            }), 400

    try:
        result = detect_threat(data)
        save_threat_log(result)

        return jsonify({
            "success": True,
            "analysis": result
        })

    except Exception:
        app.logger.exception("Threat analysis failed")

        return jsonify({
            "success": False,
            "error": "Could not analyze activity"
        }), 500


@app.route("/api/analyze-live", methods=["GET", "POST"])
def analyze_live_network():
    """
    Analyze the change in total bytes sent by this computer
    since the previous request.

    This is system-wide traffic, not traffic from a specific IP.
    The first request only establishes a baseline.
    """

    global previous_network_snapshot

    try:
        current_activity = get_network_activity()

        current_bytes_sent = current_activity["bytes_sent"]

        # First request: save a baseline
        if previous_network_snapshot is None:
            previous_network_snapshot = current_activity

            return jsonify({
                "success": True,
                "message": (
                    "Baseline captured. Call this endpoint again "
                    "to analyze traffic changes."
                ),
                "baseline": True,
                "network": current_activity
            })

        previous_bytes_sent = previous_network_snapshot["bytes_sent"]

        # Calculate bytes sent since the previous snapshot
        bytes_sent_delta = (
            current_bytes_sent - previous_bytes_sent
        )

        # Handle network counter reset or restart
        if bytes_sent_delta < 0:
            bytes_sent_delta = current_bytes_sent

        # Update snapshot for the next request
        previous_network_snapshot = current_activity

        # Analyze traffic delta only.
        # This does not identify a specific IP or failed logins.
        analysis_data = {
            "source_ip": "LOCAL_SYSTEM",
            "connection_count": 0,
            "failed_logins": 0,
            "bytes_sent": bytes_sent_delta
        }

        result = detect_threat(analysis_data)
        save_threat_log(result)

        return jsonify({
            "success": True,
            "baseline": False,
            "bytes_sent_since_last_check": bytes_sent_delta,
            "network": current_activity,
            "analysis": result
        })

    except Exception:
        app.logger.exception("Live network analysis failed")

        return jsonify({
            "success": False,
            "error": "Could not analyze live network activity"
        }), 500


@app.route("/api/history", methods=["GET"])
def get_activity_history():
    connection = get_connection()

    try:
        rows = connection.execute(
            """
            SELECT
                id,
                timestamp,
                source_ip,
                status,
                threats,
                connection_count,
                failed_logins,
                bytes_sent
            FROM threat_records
            ORDER BY id DESC
            LIMIT 100
            """
        ).fetchall()

        history = []

        for row in rows:
            record = dict(row)

            try:
                record["threats"] = json.loads(
                    record["threats"] or "[]"
                )
            except (TypeError, json.JSONDecodeError):
                record["threats"] = []

            history.append(record)

        return jsonify({
            "count": len(history),
            "history": history
        })

    finally:
        connection.close()


@app.route("/api/network", methods=["GET"])
def get_live_network():
    """
    Return current network statistics from this computer.
    This endpoint only reads local system statistics.
    """

    try:
        activity = get_network_activity()

        return jsonify({
            "success": True,
            "network": activity
        })

    except Exception:
        app.logger.exception(
            "Network statistics collection failed"
        )

        return jsonify({
            "success": False,
            "error": "Could not collect network statistics"
        }), 500


if __name__ == "__main__":
    app.run(debug=True)
