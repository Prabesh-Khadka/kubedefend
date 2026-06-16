#!/usr/bin/env python3
"""
KubeDefend Remediation Controller
Receives Falco events via webhook, runs ML inference, triggers honeypot conversion.
"""
import os
import json
import pickle
import threading
import time
import logging
from flask import Flask, request, jsonify
from kubernetes import client, config
from feature_extractor import FeatureExtractor

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

app = Flask(__name__)

# Load ML model
MODEL_PATH = os.environ.get('MODEL_PATH', '/app/model.pkl')
with open(MODEL_PATH, 'rb') as f:
    model = pickle.load(f)

# Kubernetes client
try:
    config.load_incluster_config()
    logger.info("Loaded in-cluster Kubernetes config")
except:
    config.load_kube_config()
    logger.info("Loaded local kube config")

core_v1 = client.CoreV1Api()
networking_v1 = client.NetworkingV1Api()

# Configuration
ANOMALY_THRESHOLD = float(os.environ.get('ANOMALY_THRESHOLD', 0.7))
QUARANTINE_LABEL = "security.kubedefend.io/state"
QUARANTINE_VALUE = "honeypot"
NAMESPACE_EXCLUSIONS = ["kube-system", "falco", "istio-system"]

def apply_network_quarantine(namespace, pod_name):
    """Create a NetworkPolicy that blocks all ingress/egress for the pod."""
    policy_name = f"quarantine-{pod_name[:30]}"
    body = client.V1NetworkPolicy(
        metadata=client.V1ObjectMeta(name=policy_name),
        spec=client.V1NetworkPolicySpec(
            pod_selector=client.V1LabelSelector(
                match_labels={"app": pod_name}  # Adjust if your pods have different labels
            ),
            policy_types=["Ingress", "Egress"]
        )
    )
    try:
        networking_v1.create_namespaced_network_policy(namespace, body)
        logger.info(f"Network quarantine policy {policy_name} applied to {namespace}/{pod_name}")
        return True
    except client.exceptions.ApiException as e:
        logger.error(f"Failed to apply quarantine: {e}")
        return False

def inject_honeypot_sidecar(namespace, pod_name):
    """
    Patch the pod to add a honeypot sidecar container.
    This is a simplified example. In production, you may need to update the pod's spec
    (requires pod replacement or using ephemeral containers).
    """
    # For simplicity, we will annotate the pod to indicate conversion.
    # Actual sidecar injection requires a more complex approach (e.g., using a mutating webhook).
    # Here we just label the pod and trust that a sidecar will be added by a separate operator.
    try:
        pod = core_v1.read_namespaced_pod(pod_name, namespace)
        if not pod.metadata.labels:
            pod.metadata.labels = {}
        pod.metadata.labels[QUARANTINE_LABEL] = QUARANTINE_VALUE
        core_v1.patch_namespaced_pod(pod_name, namespace, pod)
        logger.info(f"Labelled pod {namespace}/{pod_name} as honeypot")
        return True
    except Exception as e:
        logger.error(f"Failed to label pod: {e}")
        return False

def create_audit_event(namespace, pod_name, rule, score):
    """Create Kubernetes Event for audit trail."""
    event = client.CoreV1Event(
        metadata=client.V1ObjectMeta(name=f"kubedefend-{int(time.time())}"),
        involved_object=client.V1ObjectReference(
            kind="Pod",
            name=pod_name,
            namespace=namespace
        ),
        reason="KubeDefendAlert",
        message=f"Anomaly detected: rule={rule}, ML_score={score:.2f}, converted to honeypot",
        type="Warning"
    )
    try:
        core_v1.create_namespaced_event(namespace, event)
    except:
        pass  # Events are best-effort

def remediate(event):
    """Main remediation logic, runs in separate thread."""
    # Extract basic info
    rule = event.get('rule', 'unknown')
    priority = event.get('priority', 'WARNING')
    namespace = event.get('k8s', {}).get('ns', {}).get('name')
    pod_name = event.get('k8s', {}).get('pod', {}).get('name')
    
    if not namespace or not pod_name:
        logger.warning("Missing namespace or pod name, skipping")
        return
    
    if namespace in NAMESPACE_EXCLUSIONS:
        logger.info(f"Skipping system namespace {namespace}")
        return
    
    # Extract features and run ML inference
    features = FeatureExtractor.extract(event)
    score = model.decision_function([features])[0]  # higher = more normal
    # Convert to anomaly score (0-1) where 1 is anomalous
    anomaly_score = 1 - (score + 0.5) / 1.5 if score < 0 else 0
    anomaly_score = max(0, min(1, anomaly_score))
    
    logger.info(f"Event: rule={rule}, priority={priority}, anomaly_score={anomaly_score:.2f}")
    
    # Dual condition: Falco priority >= WARNING AND ML score > threshold
    if priority.upper() in ['WARNING', 'HIGH', 'CRITICAL'] and anomaly_score > ANOMALY_THRESHOLD:
        logger.warning(f"Remediating pod {namespace}/{pod_name} (score={anomaly_score:.2f})")
        apply_network_quarantine(namespace, pod_name)
        inject_honeypot_sidecar(namespace, pod_name)
        create_audit_event(namespace, pod_name, rule, anomaly_score)
    else:
        logger.info(f"No action taken for {namespace}/{pod_name} (score={anomaly_score:.2f})")

@app.route('/webhook', methods=['POST'])
def webhook():
    """Falcosidekick webhook endpoint."""
    try:
        event = request.json
        logger.info(f"Received event: {event.get('rule', 'unknown')}")
        # Process asynchronously to avoid blocking
        thread = threading.Thread(target=remediate, args=(event,))
        thread.start()
        return jsonify({"status": "accepted"}), 200
    except Exception as e:
        logger.error(f"Error processing webhook: {e}")
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "healthy"}), 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080)