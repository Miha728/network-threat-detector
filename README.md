# 🛡️ Network Threat Detector

A modular network traffic monitoring system that detects suspicious behavior using rule-based logic.

## 📋 About

This project simulates a simplified network security monitoring system capable of identifying abnormal patterns in traffic logs.

The data used is **simulated** (synthetically generated in CSV format), structured by source IP, timestamp and connection metadata.

## 🔍 What It Detects

| Threat Type | Trigger Condition |
|---|---|
| **Port Scanning** | >6 unique ports accessed from the same IP within 5 minutes |
| **Connection Flood** | >8 connections from the same IP within 5 minutes |
| **Traffic Spike** | Unusually large data volume from a single source IP |
| **Failed Connections** | Repeated failed connection attempts from the same IP |

## ⚙️ How It Works

1. Loads network traffic data from a CSV file
2. Validates and processes the data
3. Groups events by source IP
4. Applies detection rules within a time window
5. Calculates a risk score for each alert
6. Assigns severity: `LOW` / `MEDIUM` / `HIGH`
7. Saves alerts to a structured output file

## 📤 Example Output

[HIGH]   PORT_SCANNING      | SOURCE_IP=203.0.113.50  | score=100
[HIGH]   TRAFFIC_SPIKE      | SOURCE_IP=198.51.100.23 | score=95
[MEDIUM] FAILED_CONNECTIONS | SOURCE_IP=192.168.1.10  | score=60

## 🔧 Configuration

Detection thresholds are configurable in config.py:

TIME_WINDOW_MINUTES = 5
PORT_SCAN_UNIQUE_PORTS_THRESHOLD = 6
CONNECTION_FLOOD_THRESHOLD = 8

## 🛠️ Tech Stack

- Python · Pandas · Rule-based detection with time windows

## ▶️ Run Locally

pip install -r requirements.txt
python src/main.py

## 📁 Project Structure

network-threat-detector/
├── data/
│   └── network_logs.csv
├── src/
│   ├── config.py
│   ├── data_loader.py
│   ├── detectors.py
│   └── main.py
├── requirements.txt
└── README.md
