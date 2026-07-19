#!/usr/bin/env python3
"""
KubeDefend Remediation Controller
Receives events via webhook, runs ML inference on application‑log features,
triggers honeypot conversion.
"""
import os
import json
import pickle
import threading
import time
import logging
from datetime import datetime
from flask import Flask, request, jsonify
from kubernetes import client, config
from feature_extractor import FeatureExtractor

# ----------------------------------------------------------------------
# Setup logging
logging.basicConfig(level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

app = Flask(__name__)

# ----------------------------------------------------------------------
# Load ML model
MODEL_PATH = os.environ.get('MODEL_PATH', 'model.pkl')
try:
    with open(MODEL_PATH, 'rb') as f:
        model = pickle.load(f)
    logger.info("ML model loaded successfully")
except Exception as e:
    logger.error(f"Failed to load model: {e}")
    model = None

# ----------------------------------------------------------------------
# Kubernetes client
try:
    config.load_incluster_config()
    logger.info("Loaded in-cluster Kubernetes config")
except Exception:
    config.load_kube_config()
    logger.info("Loaded local kube config")

core_v1 = client.CoreV1Api()
networking_v1 = client.NetworkingV1Api()

# ----------------------------------------------------------------------
# Configuration
ANOMALY_THRESHOLD = float(os.environ.get('ANOMALY_THRESHOLD', 0.7))
QUARANTINE_LABEL = "security.kubedefend.io/state"
QUARANTINE_VALUE = "honeypot"
NAMESPACE_EXCLUSIONS = ["kube-system", "falco", "istio-system"]

# ----------------------------------------------------------------------
# Remediation actions
def apply_network_quarantine(namespace, pod_name):
    """Create a NetworkPolicy that blocks all ingress/egress for the pod."""
    policy_name = f"quarantine-{pod_name[:30]}"
    body = client.V1NetworkPolicy(
            metadata=client.V1ObjectMeta(name=policy_name),
            spec=client.V1NetworkPolicySpec(
                pod_selector=client.V1LabelSelector(
                    match_labels={"app": pod_name}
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
    """Label the pod to indicate honeypot conversion."""
    try:
        pod = core_v1.read_namespaced_pod(pod_name, namespace)
        if not pod.metadata.labels:
            pod.metadata.labels = {}
        pod.metadata.labels[QUARANTINE_LABEL] = QUARANTINE_VALUE
        core_v1.patch_namespaced_pod(pod_name, namespace, pod)
        logger.info(f"✅ Labelled pod {namespace}/{pod_name} as honeypot")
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
        logger.info(f"📝 Audit event created for {namespace}/{pod_name}")
        return True
    except Exception as e:
        logger.error(f"Failed to create event: {e}")
        return False

# ----------------------------------------------------------------------
# Main remediation logic
def remediate(event):
    import json
    # Log full event for debugging
    logging.info(f"Full event: {json.dumps(event, indent=2)}")

    # --- Extract namespace and pod name (multi‑method) ---
    namespace = None
    pod_name = None

    output_fields = event.get('output_fields', {})
    if output_fields:
        ns = output_fields.get('k8s.ns.name')
        pod = output_fields.get('k8s.pod.name')
        if ns and ns != "<NA>":
            namespace = ns
        if pod and pod != "<NA>":
            pod_name = pod
        if not pod_name:
            # fallback to container name
            container = output_fields.get('container.name')
            if container and container != "<NA>":
                pod_name = container

    if not namespace:
        ns = event.get('k8s', {}).get('ns', {}).get('name')
        if ns and ns != "<NA>":
            namespace = ns
    if not pod_name:
        pod = event.get('k8s', {}).get('pod', {}).get('name')
        if pod and pod != "<NA>":
            pod_name = pod

    if not namespace:
        ns = event.get('k8s.ns.name')
        if ns and ns != "<NA>":
            namespace = ns
    if not pod_name:
        pod = event.get('k8s.pod.name')
        if pod and pod != "<NA>":
            pod_name = pod

    # Last resort: parse from output string
    if (not namespace or not pod_name) and event.get('output'):
        import re
        output = event.get('output', '')
        ns_match = re.search(r'k8s_ns_name=(\S+)', output)
        pod_match = re.search(r'k8s_pod_name=(\S+)', output)
        if ns_match and ns_match.group(1) != "<NA>":
            namespace = ns_match.group(1)
        if pod_match and pod_match.group(1) != "<NA>":
            pod_name = pod_match.group(1)

    # --- Skip invalid events ---
    if not namespace or not pod_name:
        logging.warning(f"Skipping event with missing namespace/pod. Event keys: {list(event.keys())}")
        return

    if namespace in NAMESPACE_EXCLUSIONS:
        logging.info(f"Skipping system namespace {namespace}")
        return

    rule = event.get('rule', 'unknown')
    priority = event.get('priority', 'WARNING')

    # --- FORCE REMEDIATION FOR ATTACK RULES (BEFORE ML) ---
    attack_rules = [
            "Terminal shell in container",
            "Netcat Remote Code Execution in Container",
            "Detect Crypto Mining Behavior",
            "Detect Reverse Shell",
            "Clear Log Activities",
            "suspicious-request"
            ]
    if rule in attack_rules:
        logging.warning(f"🚨 HONEYPOT CONVERSION (force): {namespace}/{pod_name} (rule={rule})")
        apply_network_quarantine(namespace, pod_name)
        inject_honeypot_sidecar(namespace, pod_name)
        create_audit_event(namespace, pod_name, rule, 0.99)
        return

    # --- ML inference for non‑attack rules (if model exists) ---
    if model is None:
        logging.warning("ML model not loaded, skipping ML inference")
        return

    # Merge output_fields into event for feature extraction
    combined_event = event.copy()
    if output_fields:
        for key, value in output_fields.items():
            if key not in combined_event:
                combined_event[key] = value

    features = FeatureExtractor.extract(combined_event)
    try:
        score = model.decision_function([features])[0]
        anomaly_score = 1 - (score + 0.5) / 1.5 if score < 0 else 0
        anomaly_score = max(0, min(1, anomaly_score))
    except Exception as e:
        logging.error(f"ML inference failed: {e}")
        anomaly_score = 0.5

    logging.info(f"Event: rule={rule}, priority={priority}, anomaly_score={anomaly_score:.2f}, pod={namespace}/{pod_name}")

    if priority.upper() in ['WARNING', 'HIGH', 'CRITICAL'] and anomaly_score > ANOMALY_THRESHOLD:
        logging.warning(f"Remediating pod {namespace}/{pod_name} (score={anomaly_score:.2f})")
        apply_network_quarantine(namespace, pod_name)
        inject_honeypot_sidecar(namespace, pod_name)
        create_audit_event(namespace, pod_name, rule, anomaly_score)
    else:
        logging.info(f"No action taken for {namespace}/{pod_name} (score={anomaly_score:.2f})")

# ----------------------------------------------------------------------
# Flask routes
@app.route('/webhook', methods=['POST'])
def webhook():
    """Webhook endpoint for receiving events."""
    try:
        event = request.json
        logger.info(f"Received event: {event.get('rule', 'unknown')}")
        # Process asynchronously
        thread = threading.Thread(target=remediate, args=(event,))
        thread.start()
        return jsonify({"status": "accepted"}), 200
    except Exception as e:
        logger.error(f"Error processing webhook: {e}")
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "healthy"}), 200

# ----------------------------------------------------------------------
if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080)