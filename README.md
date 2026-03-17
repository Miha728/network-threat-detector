# Network Threat Detector

## About the Project

This project analyzes network traffic logs and detects suspicious behavior using rule-based logic.

It simulates a simplified network security monitoring system capable of identifying abnormal patterns such as port scanning, traffic spikes, and repeated failed connections.

The system processes structured data, applies detection rules within a time window, assigns a risk score, and generates alerts with severity levels.

---

## What This Project Detects

The system identifies multiple types of suspicious activity:

- **Port Scanning**  
  A single source IP connects to many different destination ports in a short period.

- **Connection Flood**  
  A source IP generates a high number of connections within a short time window.

- **Traffic Spike**  
  A source IP transfers an unusually large volume of data.

- **Repeated Failed Connections**  
  Multiple failed connection attempts from the same source IP.

---

## How It Works

1. Loads network traffic data from a CSV file  
2. Validates and processes the data  
3. Groups events by source IP  
4. Applies detection rules within a time window  
5. Calculates a risk score for each alert  
6. Assigns severity (`LOW`, `MEDIUM`, `HIGH`)  
7. Saves alerts to a structured output file  

---

## Example Output

[HIGH] PORT_SCANNING | SOURCE_IP=203.0.113.50 | score=100
[HIGH] TRAFFIC_SPIKE | SOURCE_IP=198.51.100.23 | score=95


---

## Project Structure
network-threat-detector/
│
├── data/
│ └── network_logs.csv
│
├── src/
│ ├── config.py
│ ├── data_loader.py
│ ├── detectors.py
│ └── main.py
│
├── README.md
└── requirements.txt


---

## Configuration

Detection thresholds and scoring logic are configurable in `config.py`.

Example:
```python
TIME_WINDOW_MINUTES = 5
PORT_SCAN_UNIQUE_PORTS_THRESHOLD = 6
CONNECTION_FLOOD_THRESHOLD = 8
