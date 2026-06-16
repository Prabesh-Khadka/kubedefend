#!/usr/bin/env python3
"""
Feature extraction from Falco events for Isolation Forest.
"""
import re
import math
from typing import Dict, Any, List

class FeatureExtractor:
    """Extract 15 features from a Falco event."""
    
    # Sensitive file patterns
    SENSITIVE_FILES = [
        '/etc/shadow', '/etc/passwd', '/var/run/docker.sock',
        '/root/.ssh', '/.ssh', '/credentials', '/secrets'
    ]
    
    # Malicious ports
    SUSPECT_PORTS = {4444, 1337, 31337, 6667, 12345}
    
    @staticmethod
    def extract(event: Dict[str, Any]) -> List[float]:
        """Return a list of 15 numeric features."""
        output = event.get('output', '')
        proc_name = event.get('proc_name', '')
        proc_cmdline = event.get('proc_cmdline', '')
        fd_name = event.get('fd_name', '')
        container_privileged = 1 if event.get('container_privileged') else 0
        syscall = event.get('syscall', '')
        
        # Feature 1: syscall_id (hash of syscall name to int)
        syscall_id = hash(syscall) % 100 if syscall else 0
        
        # Feature 2: proc_count (number of processes in container - approximate)
        # In real Falco, you'd get from container stats. Here we approximate from event.
        proc_count = len(re.findall(r'proc_name=', output)) + 1
        
        # Feature 3: proc_ancestry_depth (depth of process tree - simplified)
        proc_ancestry_depth = output.count('->') + 1
        
        # Feature 4: file_open_rate (dummy - from aggregated state; use 0 here)
        file_open_rate = 0.0
        
        # Feature 5: sensitive_file_access (boolean)
        sensitive_file_access = 1 if any(sf in fd_name for sf in FeatureExtractor.SENSITIVE_FILES) else 0
        
        # Feature 6: net_conn_rate (dummy)
        net_conn_rate = 0.0
        
        # Feature 7: execve_arg_len (length of command line)
        execve_arg_len = len(proc_cmdline) if proc_cmdline else 0
        
        # Feature 8: execve_arg_entropy (Shannon entropy of command line)
        if proc_cmdline:
            entropy = 0.0
            for c in set(proc_cmdline):
                p = proc_cmdline.count(c) / len(proc_cmdline)
                entropy -= p * math.log2(p)
            execve_arg_entropy = entropy
        else:
            execve_arg_entropy = 0.0
        
        # Feature 9: parent_executable (hash of parent process name)
        parent_match = re.search(r'parent=(\w+)', output)
        parent_exec = parent_match.group(1) if parent_match else 'none'
        parent_executable = hash(parent_exec) % 100
        
        # Feature 10: container_privileged (already boolean)
        # Feature 11: k8s_namespace (hash)
        namespace = event.get('k8s_ns', 'default')
        k8s_namespace = hash(namespace) % 50
        
        # Feature 12: cpu_usage_delta (from event if present, else 0)
        cpu_usage_delta = float(event.get('cpu_usage_delta', 0.0))
        
        # Feature 13: memory_usage_delta (MB)
        memory_usage_delta = float(event.get('memory_usage_delta', 0.0))
        
        # Feature 14: network_bytes_delta
        network_bytes_delta = float(event.get('network_bytes_delta', 0.0))
        
        # Feature 15: time_since_last_alert (seconds)
        # In real implementation, track last alert time. Here use 0.
        time_since_last_alert = 0.0
        
        features = [
            float(syscall_id),
            float(proc_count),
            float(proc_ancestry_depth),
            file_open_rate,
            float(sensitive_file_access),
            net_conn_rate,
            float(execve_arg_len),
            execve_arg_entropy,
            float(parent_executable),
            float(container_privileged),
            float(k8s_namespace),
            cpu_usage_delta,
            memory_usage_delta,
            network_bytes_delta,
            time_since_last_alert
        ]
        return features