INPUT_FILE = "data/network_logs.csv"
OUTPUT_FILE = "data/alerts.csv"

REQUIRED_COLUMNS = [
    "timestamp",
    "source_ip",
    "destination_ip",
    "source_port",
    "destination_port",
    "protocol",
    "bytes",
    "packets",
    "country",
    "connection_status",
]

TIME_WINDOW_MINUTES = 5

PORT_SCAN_UNIQUE_PORTS_THRESHOLD = 6
CONNECTION_FLOOD_THRESHOLD = 8
TRAFFIC_SPIKE_BYTES_THRESHOLD = 400000
FAILED_CONNECTIONS_THRESHOLD = 5

RISK_POINTS = {
    "PORT_SCANNING": 55,
    "CONNECTION_FLOOD": 45,
    "TRAFFIC_SPIKE": 50,
    "REPEATED_FAILED_CONNECTIONS": 40,
}

EXTRA_POINTS_PER_EVENT = 3
EXTRA_POINTS_PER_PORT = 4
EXTRA_POINTS_PER_100K_BYTES = 5

SEVERITY_THRESHOLDS = {
    "HIGH": 80,
    "MEDIUM": 50,
}

LOG_LEVEL = "INFO"
LOG_FORMAT = "%(asctime)s | %(levelname)s | %(message)s"