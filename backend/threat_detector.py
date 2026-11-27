
import sys
import json
from datetime import datetime
from pathlib import Path

# Project paths
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from backend.database import get_connection
from ml.anomaly_detector import detect_anomaly


LOG_FILE = PROJECT_ROOT / "logs" / "threat_log.json"


def detect_threat(network_activity):
    """
    Analyze network activity using rule-based detection
    and machine-learning anomaly detection.
    """

    threats = []

    connection_count = int(
        network_activity.get("connection_count", 0)
    )

    failed_logins = int(
        network_activity.get("failed_logins", 0)
    )

    bytes_sent = int(
        network_activity.get("bytes_sent", 0)
    )

    # Rule-based detection

    # Port scan detection
    if connection_count >= 100:
        threats.append("Possible port scanning activity")

    # Brute-force detection
    if failed_logins >= 5:
        threats.append("Possible brute-force attempt")

    # High outbound traffic detection
    if bytes_sent >= 1_000_000:
        threats.append("Unusually high outbound traffic")

    # Machine-learning detection
    ml_result = detect_anomaly(network_activity)

    if ml_result["anomaly"]:
        threats.append(ml_result["message"])

    # Determine activity status
    status = "SUSPICIOUS" if threats else "NORMAL"

    result = {
        "timestamp": datetime.now().isoformat(
            timespec="seconds"
        ),
        "status": status,
        "threats": threats,
        "ml_anomaly": ml_result["anomaly"],
        "ml_message": ml_result["message"],
        "activity": network_activity
    }

    return result


def save_threat_log(result):
    """
    Save detected activity to JSON and SQLite database.
    """

    # Save to JSON log
    LOG_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    if LOG_FILE.exists():
        try:
            with open(
                LOG_FILE,
                "r",
                encoding="utf-8"
            ) as file:
                logs = json.load(file)

            if not isinstance(logs, list):
                logs = []

        except (json.JSONDecodeError, OSError):
            logs = []
    else:
        logs = []

    logs.append(result)

    with open(
        LOG_FILE,
        "w",
        encoding="utf-8"
    ) as file:
        json.dump(logs, file, indent=4)

    # Save to SQLite database
    connection = get_connection()

    try:
        activity = result["activity"]

        connection.execute(
            """
            INSERT INTO threat_records
            (
                timestamp,
                source_ip,
                status,
                threats,
                connection_count,
                failed_logins,
                bytes_sent
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                result["timestamp"],
                activity["source_ip"],
                result["status"],
                json.dumps(result["threats"]),
                activity["connection_count"],
                activity["failed_logins"],
                activity["bytes_sent"]
            )
        )

        connection.commit()

    finally:
        connection.close()


def run_tests():
    """
    Run simulated network activity tests.
    """

    test_cases = [
        {
            "name": "Normal Activity",
            "activity": {
                "source_ip": "192.168.1.20",
                "connection_count": 20,
                "failed_logins": 1,
                "bytes_sent": 50000
            }
        },
        {
            "name": "Brute Force Test",
            "activity": {
                "source_ip": "192.168.1.30",
                "connection_count": 30,
                "failed_logins": 10,
                "bytes_sent": 100000
            }
        },
        {
            "name": "Port Scan Test",
            "activity": {
                "source_ip": "192.168.1.40",
                "connection_count": 250,
                "failed_logins": 1,
                "bytes_sent": 200000
            }
        },
        {
            "name": "High Traffic Test",
            "activity": {
                "source_ip": "192.168.1.50",
                "connection_count": 250,
                "failed_logins": 10,
                "bytes_sent": 5000000
            }
        }
    ]

    for test in test_cases:
        print("\nRunning:", test["name"])

        result = detect_threat(test["activity"])

        save_threat_log(result)

        print("Status:", result["status"])
        print("Threats:", result["threats"])
        print("ML Anomaly:", result["ml_anomaly"])
        print("ML Message:", result["ml_message"])


if __name__ == "__main__":
    run_tests()
