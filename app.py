from modules.database import (
    create_table,
    save_alert,
    get_alerts
)
import time
import plotly.express as px
from modules.database import resolve_alert
from modules.log_generator import generate_log
import streamlit as st
import pandas as pd
from modules.log_analyzer import load_logs
from modules.alert_engine import detect_alerts

# Page Title
st.title("SOC Monitoring Dashboard")

# Upload CSV File
uploaded_file = st.file_uploader(
    "Upload Security Log File",
    type=["csv"]
)

if uploaded_file is not None:
    logs = pd.read_csv(uploaded_file)
else:
    logs = load_logs()

if st.button("Generate New Log"):

    new_log = generate_log()

    logs.loc[len(logs)] = new_log

    logs.to_csv("logs/sample_logs.csv", index=False)

    st.success("New Log Generated")

create_table()

st.success("Logs Loaded Successfully")
# Statistics
total_logs = len(logs)

failed_logins = len(
    logs[logs["event"] == "login_failed"]
)

success_logins = len(
    logs[logs["event"] == "login_success"]
)

failed_ips = logs[
    logs["event"] == "login_failed"
]["ip"]

top_attacker = failed_ips.value_counts().idxmax()

# Dashboard Cards
col1, col2 = st.columns(2)

with col1:
    st.metric("Total Logs", total_logs)

with col2:
    st.metric("Failed Logins", failed_logins)

    st.metric(
        "Top Attacker IP",
        top_attacker
    )

# Detect Alerts
alerts = detect_alerts(logs)

total_alerts = len(alerts)

risk_level = "LOW"

if total_alerts >= 2:
    risk_level = "HIGH"
elif total_alerts == 1:
    risk_level = "MEDIUM"

# SOC Summary
st.subheader("SOC Summary")

col1, col2, col3 = st.columns(3)

col1.metric("Total Alerts", total_alerts)
col2.metric("Risk Level", risk_level)
col3.metric("Top Attacker", top_attacker)

threat_score = 0

for alert in alerts:

    if alert["severity"] == "HIGH":
        threat_score += 40

    elif alert["severity"] == "MEDIUM":
        threat_score += 20

    else:
        threat_score += 10

if threat_score > 100:
    threat_score = 100

st.subheader("Threat Score")

st.metric(
    "Current Threat Score",
    f"{threat_score}/100"
)

st.subheader("Login Statistics")
chart_data = pd.DataFrame(
    {
        "Count": [success_logins, failed_logins]
    },
    index=["Success", "Failed"]
)

st.bar_chart(chart_data)
st.subheader("Attack Timeline")

failed_logs = logs[
    logs["event"] == "login_failed"
]

timeline_data = (
    failed_logs
    .groupby("timestamp")
    .size()
)

st.line_chart(timeline_data)
# Log Table
st.subheader("Security Logs")

search_ip = st.text_input(
    "Search by IP Address"
)

if search_ip:

    filtered_logs = logs[
        logs["ip"].str.contains(
            search_ip,
            case=False
        )
    ]

else:

    filtered_logs = logs

st.dataframe(filtered_logs)
# Detect Alerts

if total_alerts >= 2:
    risk_level = "HIGH"
elif total_alerts == 1:
    risk_level = "MEDIUM"

# Alert Section
st.subheader("Security Alerts")

if alerts:

    for alert in alerts:
        save_alert(
              alert["alert"],
              alert["severity"]
            )
           
        if alert["severity"] == "HIGH":
          
         
            st.error(
                f"{alert['alert']} | Severity: {alert['severity']}"
            )

        elif alert["severity"] == "MEDIUM":

            st.warning(
                f"{alert['alert']} | Severity: {alert['severity']}"
            )

        else:

            st.info(
                f"{alert['alert']} | Severity: {alert['severity']}"
            )

else:

    st.success("No threats detected")
    st.subheader("Stored Alerts")

stored_alerts = get_alerts()

alerts_df = pd.DataFrame(
    stored_alerts,
    columns=[
        "ID",
        "Alert",
        "Severity",
        "Timestamp"
    ]
)

stored_alerts = get_alerts()

col1, col2, col3 = st.columns(3)

with col1:
    st.metric("Total Alerts", len(stored_alerts))

with col2:
    st.metric(
        "Open Alerts",
        len(stored_alerts[stored_alerts["status"] == "OPEN"])
    )

with col3:
    st.metric(
        "Resolved Alerts",
        len(stored_alerts[stored_alerts["status"] == "RESOLVED"])
    )

st.subheader("Alert Severity Distribution")

st.subheader("Alert Severity Distribution")

severity_counts = (
    stored_alerts["severity"]
    .value_counts()
    .reset_index()
)

severity_counts.columns = ["Severity", "Count"]

st.bar_chart(
    severity_counts.set_index("Severity")
)
severity_counts = stored_alerts["severity"].value_counts()

fig = px.pie(
    values=severity_counts.values,
    names=severity_counts.index,
    title="Alert Severity Distribution"
)

st.plotly_chart(fig)
  
st.write(stored_alerts.columns)

st.subheader("Recommended Actions")

for alert in alerts:

    if "Brute Force" in alert["alert"]:
        st.info(
            "Lock the account and investigate failed login attempts."
        )

    elif "Port Scan" in alert["alert"]:
        st.info(
            "Block source IP and review firewall logs."
        )

    elif "Suspicious Activity" in alert["alert"]:
        st.info(
            "Investigate user activity and check endpoint logs."
        )

    elif "Failed Logins" in alert["alert"]:
        st.info(
            "Review authentication logs and verify credentials."
        )

csv = alerts_df.to_csv(
    index=False
).encode("utf-8")

st.download_button(
    label="📥 Download Alerts CSV",
    data=csv,
    file_name="soc_alerts.csv",
    mime="text/csv"
)

st.table(stored_alerts)


for _, row in stored_alerts.iterrows():

  if row["status"] == "OPEN":

    col1, col2 = st.columns([4,1])

    with col1:
        st.write(
            f"🚨 {row['alert']} | "
            f"{row['severity']} | "
            f"{row['status']}"
        )

    with col2:
        if st.button(
            "Resolve",
            key=f"resolve_{row['id']}"
        ):
            resolve_alert(row["id"])
            st.rerun()

severity_filter = st.selectbox(
    "Filter Severity",
    ["ALL", "HIGH", "MEDIUM", "LOW"]
)

if severity_filter != "ALL":
    stored_alerts = stored_alerts[
        stored_alerts["severity"] == severity_filter
    ]

search = st.text_input("Search Alert")

if search:
    stored_alerts = stored_alerts[
        stored_alerts["alert"].str.contains(
            search,
            case=False
        )
    ]

st.button("Refresh Dashboard")

if st.button("Refresh Dashboard"):
    st.rerun()

note = st.text_area(
    f"Response Note {row['id']}"
)
username = st.text_input("Username")
password = st.text_input(
    "Password",
    type="password"
)

alerts_per_day = stored_alerts.groupby(
    stored_alerts["timestamp"].str[:10]
).size()

st.line_chart(alerts_per_day)