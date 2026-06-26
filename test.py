from modules.log_analyzer import load_logs
from modules.alert_engine import detect_alerts

logs = load_logs()

print(logs)

alerts = detect_alerts(logs)

print(alerts)