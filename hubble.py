"""Classify a synthetic Hubble JSON-lines subset without retaining raw events."""
from collections import Counter
import json
import re

from engine import evaluate, flow_set

LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
KIND = re.compile(r"[A-Za-z][A-Za-z0-9]{0,62}")


def identity(endpoint):
    if not isinstance(endpoint, dict):
        return None
    workloads = endpoint.get("workloads")
    if not isinstance(workloads, list) or len(workloads) != 1 or not isinstance(workloads[0], dict):
        return None
    name = workloads[0].get("name")
    kind = workloads[0].get("kind")
    namespace = endpoint.get("namespace")
    for value, rule in ((namespace, LABEL), (kind, KIND), (name, LABEL)):
        if not isinstance(value, str) or not rule.fullmatch(value):
            return None
    return f"{namespace}/{kind}/{name}"


def normalize(flow):
    if not isinstance(flow, dict):
        return "missing_flow"
    if flow.get("traffic_direction") == "INGRESS":
        return "excluded_ingress"
    if flow.get("traffic_direction") != "EGRESS":
        return "unknown_direction"
    if flow.get("is_reply") is True:
        return "excluded_reply"
    if flow.get("is_reply") is not False:
        return "unknown_reply"
    if flow.get("verdict") == "DROPPED":
        return "excluded_drop"
    if flow.get("verdict") != "FORWARDED":
        return "unknown_verdict"
    source = identity(flow.get("source"))
    target = identity(flow.get("destination"))
    if not source or not target:
        return "unknown_identity"
    layer = flow.get("l4")
    if not isinstance(layer, dict) or len(layer) != 1:
        return "unknown_transport"
    protocol, fields = next(iter(layer.items()))
    if protocol not in ("TCP", "UDP", "SCTP") or not isinstance(fields, dict):
        return "unknown_transport"
    port = fields.get("destination_port")
    if type(port) is not int or not 1 <= port <= 65535:
        return "unknown_port"
    return {"workload": source, "destination": target, "protocol": protocol, "port": port}


def compare(policy, source, reject_duplicates):
    if set(policy) != {"approved"}:
        raise ValueError("expected only an allowlist")
    approved = flow_set(policy["approved"])
    for a, b, _, _ in approved:
        for key in (a, b):
            parts = key.split("/")
            if len(parts) != 3 or not all(r.fullmatch(v) for r, v in zip((LABEL, KIND, LABEL), parts)):
                raise ValueError("ambiguous policy identity")
    counts = Counter()
    rows = []
    for line in source.splitlines():
        if not line.strip():
            continue
        event = json.loads(line, object_pairs_hook=reject_duplicates)
        if not isinstance(event, dict):
            raise ValueError("invalid event envelope")
        result = normalize(event.get("flow"))
        if isinstance(result, str):
            counts[result] += 1
        else:
            rows.append(result)
    findings = evaluate({"approved": policy["approved"], "observed": rows}, None)
    if not rows or any(key.startswith(("unknown_", "missing_")) for key in counts):
        findings.append({"code": "incomplete_visibility"})
    return findings, {"compared": len(rows), "unique": len(flow_set(rows)), "excluded": dict(counts)}
