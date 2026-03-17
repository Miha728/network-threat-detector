import pandas as pd
import config
import logging


def load_data(file_path):
    logging.info("Loading data...")

    df = pd.read_csv(file_path)

    
    missing_columns = [
        col for col in config.REQUIRED_COLUMNS if col not in df.columns
    ]

    if missing_columns:
        raise ValueError(f"Missing columns: {missing_columns}")

   
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["bytes"] = pd.to_numeric(df["bytes"])
    df["packets"] = pd.to_numeric(df["packets"])

    logging.info(f"Loaded {len(df)} records")

    return df