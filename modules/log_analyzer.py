import pandas as pd

def load_logs():
    df = pd.read_csv("logs/sample_logs.csv")
    return df