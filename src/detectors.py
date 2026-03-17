import pandas as pd
import config


def calculate_severity(score):
    if score >= config.SEVERITY_THRESHOLDS["HIGH"]:
        return "HIGH"
    if score >= config.SEVERITY_THRESHOLDS["MEDIUM"]:
        return "MEDIUM"
    return "LOW"


def get_best_window(group_df, window_minutes):
    best_window = None
    best_count = 0

    group_df = group_df.sort_values("timestamp").reset_index(drop=True)

    for i in range(len(group_df)):
        start_time = group_df.iloc[i]["timestamp"]
        end_time = start_time + pd.Timedelta(minutes=window_minutes)

        window = group_df[
            (group_df["timestamp"] >= start_time)
            & (group_df["timestamp"] <= end_time)
        ]

        if len(window) > best_count:
            best_count = len(window)
            best_window = window.copy()

    return best_window, best_count


def build_score(rule_name, event_count=0, unique_ports=0, total_bytes=0):
    score = config.RISK_POINTS[rule_name]
    score += max(0, event_count - 1) * config.EXTRA_POINTS_PER_EVENT
    score += unique_ports * config.EXTRA_POINTS_PER_PORT
    score += (total_bytes // 100000) * config.EXTRA_POINTS_PER_100K_BYTES
    return min(int(score), 100)


def detect_port_scanning(df):
    alerts = []

    for source_ip, group in df.groupby("source_ip"):
        best_window, _ = get_best_window(group, config.TIME_WINDOW_MINUTES)

        if best_window is None:
            continue

        unique_ports = best_window["destination_port"].nunique()

        if unique_ports >= config.PORT_SCAN_UNIQUE_PORTS_THRESHOLD:
            score = build_score(
                "PORT_SCANNING",
                event_count=len(best_window),
                unique_ports=unique_ports
            )

            alerts.append({
                "rule_name": "PORT_SCANNING",
                "entity_type": "SOURCE_IP",
                "entity_value": source_ip,
                "window_start": best_window["timestamp"].min(),
                "window_end": best_window["timestamp"].max(),
                "event_count": len(best_window),
                "unique_ports": unique_ports,
                "total_bytes": int(best_window["bytes"].sum()),
                "country": best_window["country"].mode().iloc[0],
                "destination_ip": best_window["destination_ip"].mode().iloc[0],
                "risk_score": score,
                "severity": calculate_severity(score),
                "reason": f"Source IP {source_ip} connected to {unique_ports} different destination ports within {config.TIME_WINDOW_MINUTES} minutes."
            })

    return alerts


def detect_connection_flood(df):
    alerts = []

    for source_ip, group in df.groupby("source_ip"):
        best_window, event_count = get_best_window(group, config.TIME_WINDOW_MINUTES)

        if best_window is None:
            continue

        if event_count >= config.CONNECTION_FLOOD_THRESHOLD:
            score = build_score(
                "CONNECTION_FLOOD",
                event_count=event_count
            )

            alerts.append({
                "rule_name": "CONNECTION_FLOOD",
                "entity_type": "SOURCE_IP",
                "entity_value": source_ip,
                "window_start": best_window["timestamp"].min(),
                "window_end": best_window["timestamp"].max(),
                "event_count": event_count,
                "unique_ports": best_window["destination_port"].nunique(),
                "total_bytes": int(best_window["bytes"].sum()),
                "country": best_window["country"].mode().iloc[0],
                "destination_ip": best_window["destination_ip"].mode().iloc[0],
                "risk_score": score,
                "severity": calculate_severity(score),
                "reason": f"Source IP {source_ip} generated {event_count} connections within {config.TIME_WINDOW_MINUTES} minutes."
            })

    return alerts


def detect_traffic_spike(df):
    alerts = []

    for source_ip, group in df.groupby("source_ip"):
        best_window, _ = get_best_window(group, config.TIME_WINDOW_MINUTES)

        if best_window is None:
            continue

        total_bytes = int(best_window["bytes"].sum())

        if total_bytes >= config.TRAFFIC_SPIKE_BYTES_THRESHOLD:
            score = build_score(
                "TRAFFIC_SPIKE",
                event_count=len(best_window),
                total_bytes=total_bytes
            )

            alerts.append({
                "rule_name": "TRAFFIC_SPIKE",
                "entity_type": "SOURCE_IP",
                "entity_value": source_ip,
                "window_start": best_window["timestamp"].min(),
                "window_end": best_window["timestamp"].max(),
                "event_count": len(best_window),
                "unique_ports": best_window["destination_port"].nunique(),
                "total_bytes": total_bytes,
                "country": best_window["country"].mode().iloc[0],
                "destination_ip": best_window["destination_ip"].mode().iloc[0],
                "risk_score": score,
                "severity": calculate_severity(score),
                "reason": f"Source IP {source_ip} transferred {total_bytes} bytes within {config.TIME_WINDOW_MINUTES} minutes."
            })

    return alerts


def detect_repeated_failed_connections(df):
    alerts = []

    failed_df = df[df["connection_status"] == "FAILED"].copy()

    for source_ip, group in failed_df.groupby("source_ip"):
        best_window, event_count = get_best_window(group, config.TIME_WINDOW_MINUTES)

        if best_window is None:
            continue

        if event_count >= config.FAILED_CONNECTIONS_THRESHOLD:
            score = build_score(
                "REPEATED_FAILED_CONNECTIONS",
                event_count=event_count
            )

            alerts.append({
                "rule_name": "REPEATED_FAILED_CONNECTIONS",
                "entity_type": "SOURCE_IP",
                "entity_value": source_ip,
                "window_start": best_window["timestamp"].min(),
                "window_end": best_window["timestamp"].max(),
                "event_count": event_count,
                "unique_ports": best_window["destination_port"].nunique(),
                "total_bytes": int(best_window["bytes"].sum()),
                "country": best_window["country"].mode().iloc[0],
                "destination_ip": best_window["destination_ip"].mode().iloc[0],
                "risk_score": score,
                "severity": calculate_severity(score),
                "reason": f"Source IP {source_ip} generated {event_count} failed connections within {config.TIME_WINDOW_MINUTES} minutes."
            })

    return alerts


def detect_all_alerts(df):
    alerts = []
    alerts.extend(detect_port_scanning(df))
    alerts.extend(detect_connection_flood(df))
    alerts.extend(detect_traffic_spike(df))
    alerts.extend(detect_repeated_failed_connections(df))
    return alerts