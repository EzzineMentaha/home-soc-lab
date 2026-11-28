#!/usr/bin/env python3
"""
Purple-team detection-latency correlator for the home SOC lab.

Finds Atomic Red Team "test start" markers (rule 100200) in the Wazuh
indexer, matches each one to the detection alert that actually belongs
to that technique (via EXPECTED_RULES), computes the latency in seconds,
and writes the result into a new 'soc-metrics-detection' index for
Grafana to chart.

Idempotent: re-running skips markers already correlated (tracked by the
marker's own document _id).

Usage: export OPENSEARCH_PASS='<your wazuh indexer admin password>' before running.
"""
import os
import json
import re
import ssl
import urllib.request
import base64
import sys
from datetime import datetime, timedelta

OPENSEARCH_URL = "https://localhost:9200"
OPENSEARCH_USER = "admin"
OPENSEARCH_PASS = os.environ.get("OPENSEARCH_PASS", "")  # set via env var, see README
ALERTS_INDEX = "wazuh-alerts-*"
METRICS_INDEX = "soc-metrics-detection"
WINDOW_SECONDS = 120  # how far after a marker to look for a detection

# Known-good detection rule(s) per technique, from this lab's own
# documented tests (detections/*.md). Keeps the correlator from crediting
# an unrelated alert that happens to fall in the time window (a real bug
# we hit and fixed: back-to-back tests leaking into each other's window).
EXPECTED_RULES = {
    "T1136.001-1": ["5902"],
    "T1110.001-5": ["5401", "5503"],
    "T1053.003-3": ["554"],
    "T1046": ["86601", "100100"],
}

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE


def parse_ts(ts):
    """Normalize Wazuh's two timestamp flavors ('...Z' and '...+0000',
    the latter missing the colon required by fromisoformat) into a
    real datetime object."""
    ts = ts.replace("Z", "+00:00")
    m = re.match(r"^(.*[+-]\d{2})(\d{2})$", ts)
    if m:
        ts = f"{m.group(1)}:{m.group(2)}"
    return datetime.fromisoformat(ts)


def opensearch_request(path, method="GET", body=None):
    url = f"{OPENSEARCH_URL}{path}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    creds = base64.b64encode(f"{OPENSEARCH_USER}:{OPENSEARCH_PASS}".encode()).decode()
    req.add_header("Authorization", f"Basic {creds}")
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, context=ctx) as resp:
        return json.loads(resp.read())


def get_markers():
    query = {
        "size": 200,
        "sort": [{"timestamp": "asc"}],
        "query": {"term": {"rule.id": "100200"}},
    }
    result = opensearch_request(f"/{ALERTS_INDEX}/_search", "POST", query)
    return result["hits"]["hits"]


def already_correlated(marker_id):
    query = {"size": 1, "query": {"term": {"marker_id.keyword": marker_id}}}
    try:
        result = opensearch_request(f"/{METRICS_INDEX}/_search", "POST", query)
        return result["hits"]["total"]["value"] > 0
    except Exception:
        return False  # index may not exist yet


def find_first_detection(agent_name, after_timestamp, technique):
    window_end = (parse_ts(after_timestamp) + timedelta(seconds=WINDOW_SECONDS)).isoformat()
    must = [
        {"term": {"agent.name": agent_name}},
        {"range": {"timestamp": {"gt": after_timestamp, "lte": window_end}}},
    ]
    expected = EXPECTED_RULES.get(technique)
    if expected:
        must.append({"terms": {"rule.id": expected}})
    else:
        must.append({"range": {"rule.level": {"gte": 5}}})

    query = {
        "size": 1,
        "sort": [{"timestamp": "asc"}],
        "query": {"bool": {"must": must, "must_not": [{"term": {"rule.id": "100200"}}]}},
    }
    result = opensearch_request(f"/{ALERTS_INDEX}/_search", "POST", query)
    hits = result["hits"]["hits"]
    return hits[0] if hits else None


def main():
    markers = get_markers()
    print(f"Found {len(markers)} test-start markers.")
    new_count = 0

    for m in markers:
        marker_id = m["_id"]
        src = m["_source"]
        if already_correlated(marker_id):
            continue

        technique = src["data"].get("technique", "unknown")
        agent_name = src["agent"]["name"]
        test_start = src["data"]["timestamp"]
        verified = technique in EXPECTED_RULES

        detection = find_first_detection(agent_name, test_start, technique)
        if not detection:
            print(f"  [{technique}] no detection found within {WINDOW_SECONDS}s window yet, skipping")
            continue

        det_src = detection["_source"]
        detected_at = det_src["timestamp"]

        t0 = parse_ts(test_start)
        t1 = parse_ts(detected_at)
        latency = (t1 - t0).total_seconds()

        doc = {
            "metric_type": "detection_latency",
            "marker_id": marker_id,
            "technique": technique,
            "agent": agent_name,
            "test_start": test_start,
            "detected_at": detected_at,
            "latency_seconds": latency,
            "detection_rule_id": det_src["rule"]["id"],
            "detection_rule_description": det_src["rule"]["description"],
            "technique_verified": verified,
            "source": "live_correlation",
            "timestamp": detected_at,
        }
        opensearch_request(f"/{METRICS_INDEX}/_doc", "POST", doc)
        tag = "" if verified else "  [UNVERIFIED MAPPING]"
        print(f"  [{technique}] latency={latency:.2f}s -> rule {det_src['rule']['id']} ({det_src['rule']['description']}){tag}")
        new_count += 1

    print(f"Done. {new_count} new detection-latency metrics written to '{METRICS_INDEX}'.")


if __name__ == "__main__":
    sys.exit(main())