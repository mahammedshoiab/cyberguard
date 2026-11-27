
import time
import psutil
from datetime import datetime


def get_network_activity():
    """
    Collect basic network connection information
    from this Windows computer.
    """

    connections = psutil.net_connections(kind="inet")

    connection_count = len(connections)

    # Count connections with a remote endpoint
    active_connections = [
        connection for connection in connections
        if connection.raddr
    ]

    # Get network traffic counters
    network_stats = psutil.net_io_counters()

    activity = {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "connection_count": connection_count,
        "active_connections": len(active_connections),
        "bytes_sent": network_stats.bytes_sent,
        "bytes_received": network_stats.bytes_recv
    }

    return activity


if __name__ == "__main__":
    print("CyberGuard Network Monitor")
    print("Monitoring your own computer. Press Ctrl+C to stop.\n")

    try:
        while True:
            activity = get_network_activity()

            print("-" * 50)
            print("Timestamp:", activity["timestamp"])
            print("Total connections:", activity["connection_count"])
            print("Connections with remote endpoint:",
                  activity["active_connections"])
            print("Total bytes sent:", activity["bytes_sent"])
            print("Total bytes received:", activity["bytes_received"])

            time.sleep(5)

    except KeyboardInterrupt:
        print("\nNetwork monitoring stopped.")
