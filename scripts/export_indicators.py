"""
export_indicators.py — Export IOCs from MISP to CSV and STIX 2.1
Pulls indicators from MISP and exports them for use in defensive tools.
Usage: python scripts/export_indicators.py
"""

import sys
import csv
import json
import logging
from datetime import datetime
from pymisp import PyMISP

sys.path.insert(0, ".")
from configs.misp_config import MISP_URL, MISP_KEY, MISP_VERIFYCERT

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
log = logging.getLogger(__name__)

EXPORT_DIR = "exports"
IOC_TYPES = ["ip-dst", "ip-src", "domain", "url", "md5", "sha256", "email-src"]


def connect_misp():
    misp = PyMISP(MISP_URL, MISP_KEY, MISP_VERIFYCERT)
    log.info(f"Connected to MISP at {MISP_URL}")
    return misp


def export_to_csv(attributes: list, filename: str):
    """Export IOC list to CSV format."""
    import os
    os.makedirs(EXPORT_DIR, exist_ok=True)
    path = f"{EXPORT_DIR}/{filename}"

    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["type", "value", "category", "event_id", "timestamp"])
        writer.writeheader()
        for attr in attributes:
            writer.writerow({
                "type": attr.get("type"),
                "value": attr.get("value"),
                "category": attr.get("category"),
                "event_id": attr.get("event_id"),
                "timestamp": attr.get("timestamp"),
            })

    log.info(f"CSV exported: {path} ({len(attributes)} indicators)")


def pull_indicators(misp: PyMISP):
    """Pull all IOC attributes matching standard indicator types."""
    log.info("Pulling indicators from MISP...")
    results = []

    for ioc_type in IOC_TYPES:
        attrs = misp.search(
            controller="attributes",
            type_attribute=ioc_type,
            pythonify=True
        )
        log.info(f"  {ioc_type}: {len(attrs)} indicator(s)")
        for a in attrs:
            results.append({
                "type": a.type,
                "value": a.value,
                "category": a.category,
                "event_id": a.event_id,
                "timestamp": str(a.timestamp),
            })

    return results


if __name__ == "__main__":
    misp = connect_misp()
    indicators = pull_indicators(misp)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    export_to_csv(indicators, f"iocs_{timestamp}.csv")
    log.info(f"Export complete. {len(indicators)} total indicators.")
