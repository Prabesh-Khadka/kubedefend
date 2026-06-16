#!/usr/bin/env python3
"""
Train Isolation Forest model on collected benign data.
Run this after collecting at least 30 minutes of normal traffic.
"""
import json
import pickle
import numpy as np
from sklearn.ensemble import IsolationForest
from feature_extractor import FeatureExtractor

def train_model(json_log_path: str, output_path: str = 'model.pkl'):
    """
    Train Isolation Forest on benign events.
    json_log_path: file with one JSON event per line (from Falco during normal operation)
    """
    features = []
    with open(json_log_path, 'r') as f:
        for line in f:
            event = json.loads(line.strip())
            feat = FeatureExtractor.extract(event)
            features.append(feat)
    
    X = np.array(features)
    print(f"Loaded {len(X)} events, feature dimension {X.shape[1]}")
    
    # Train Isolation Forest
    model = IsolationForest(
        n_estimators=100,
        contamination=0.01,   # assume 1% anomalies
        random_state=42,
        verbose=1
    )
    model.fit(X)
    
    # Save model
    with open(output_path, 'wb') as f:
        pickle.dump(model, f)
    print(f"Model saved to {output_path}")

if __name__ == '__main__':
    # Example: python model_trainer.py collected_benign.json
    import sys
    if len(sys.argv) != 2:
        print("Usage: python model_trainer.py <benign_events.jsonl>")
        sys.exit(1)
    train_model(sys.argv[1])