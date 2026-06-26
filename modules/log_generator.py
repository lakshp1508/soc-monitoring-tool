import random
import pandas as pd
from datetime import datetime

def generate_log():

    ips = [
        "192.168.1.10",
        "192.168.1.11",
        "192.168.1.50",
        "10.0.0.5"
    ]

    events = [
        "login_success",
        "login_failed"
    ]

    return {
        "timestamp": datetime.now(),
        "ip": random.choice(ips),
        "port": random.choice([22,80,443,8080]),
        "event": random.choice(events)
    }