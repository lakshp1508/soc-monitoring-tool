import sqlite3
import pandas as pd
def create_table():

    conn = sqlite3.connect("database/alerts.db")

    cursor = conn.cursor()

    cursor.execute("""
     CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,
    alert TEXT,
    severity TEXT,
    timestamp TEXT,
    status TEXT DEFAULT 'OPEN'
)
""")

    conn.commit()
    conn.close()


from datetime import datetime

def save_alert(alert, severity):

    conn = sqlite3.connect("database/alerts.db")
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT *
        FROM alerts
        WHERE alert = ?
        ORDER BY id DESC
        LIMIT 1
        """,
        (alert,)
    )

    existing = cursor.fetchone()

    if existing is None:

        current_time = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        cursor.execute(
            """
           INSERT INTO alerts(alert,severity,timestamp,status)
           VALUES(?,?,?,?)
            """,
            (alert, severity, current_time, "OPEN")
        )

    conn.commit()
    conn.close()

def get_alerts():

    conn = sqlite3.connect("database/alerts.db")

    query = """
SELECT id, alert, severity, timestamp, status
FROM alerts
"""

    df = pd.read_sql_query(query, conn)

    conn.close()

    return df
def resolve_alert(alert_id):
    conn = sqlite3.connect("database/alerts.db")
    cursor = conn.cursor()

    cursor.execute(
        "UPDATE alerts SET status='RESOLVED' WHERE id=?",
        (alert_id,)
    )

    conn.commit()
    conn.close()