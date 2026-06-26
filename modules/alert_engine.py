def detect_alerts(df):

    alerts = []

    

    failed = df[df["event"] == "login_failed"]

    # Brute Force Detection
    if len(failed) >= 3:
        alerts.append({
            "alert": "Possible Brute Force Attack",
            "severity": "HIGH"
        })

    # Excessive Failed Logins
    if len(failed) >= 5:
        alerts.append({
            "alert": "Excessive Failed Logins",
            "severity": "MEDIUM"
        })

    # Suspicious Single IP Activity
    failed_ips = failed["ip"]

    if not failed_ips.empty:
        top_ip = failed_ips.value_counts().idxmax()

        if failed_ips.value_counts().max() >= 3:
            alerts.append({
                "alert": f"Suspicious Activity from {top_ip}",
                "severity": "HIGH"
            })

    # PORT SCAN DETECTION
    if "port" in df.columns:

        for ip in df["ip"].unique():

            ip_logs = df[df["ip"] == ip]

            unique_ports = ip_logs["port"].nunique()

            if unique_ports >= 5:
                alerts.append({
                    "alert": f"Port Scan Detected from {ip}",
                    "severity": "HIGH"
                })

    return alerts