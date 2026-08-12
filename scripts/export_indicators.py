"""
export_indicators.py: Export our own curated IOCs from MISP to CSV

Exports indicators from this organisation's own events only, filtered to what
is actually safe to hand a defensive tool:

  to_ids=1             the analyst marked it as actionable
  published=1          the event has been reviewed and published
  enforceWarninglist=1 MISP drops known good values such as public resolvers

The previous version applied none of these filters and did not scope by org.
Against the droplet that produced 424,320 rows, nearly all of it a copy of the
CIRCL feed. That is a redistribution of somebody else's data, not our export.

Usage: python scripts/export_indicators.py
"""

import os
import sys
import csv
import logging
import urllib3
from datetime import datetime
from pymisp import PyMISP

sys.path.insert(0, ".")
from configs.misp_config import MISP_URL, MISP_KEY, MISP_VERIFYCERT

if not MISP_VERIFYCERT:
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
log = logging.getLogger(__name__)

EXPORT_DIR = "exports"
IOC_TYPES = ["ip-dst", "ip-src", "domain", "url", "md5", "sha256", "email-src"]
FIELDS = ["type", "value", "category", "to_ids", "event_id", "event_uuid", "timestamp"]


def connect_misp():
    misp = PyMISP(MISP_URL, MISP_KEY, MISP_VERIFYCERT)
    log.info(f"Connected to MISP at {MISP_URL}")
    return misp


def own_org(misp: PyMISP):
    me = misp.get_user("me")
    org_id = str(me.get("User", {}).get("org_id"))
    org_name = me.get("Organisation", {}).get("name")
    log.info(f"Exporting indicators owned by {org_name} (org id {org_id})")
    return org_id, org_name


def pull_indicators(misp: PyMISP, org_id: str):
    """Pull actionable IOCs belonging to our own published events."""
    log.info("Pulling indicators (to_ids=1, published=1, warninglist enforced)...")
    results = []

    for ioc_type in IOC_TYPES:
        attrs = misp.search(
            controller="attributes",
            type_attribute=ioc_type,
            org=org_id,
            to_ids=1,
            published=1,
            enforceWarninglist=1,
            includeEventUuid=1,
            pythonify=True,
        )
        log.info(f"  {ioc_type}: {len(attrs)} indicator(s)")
        for a in attrs:
            results.append({
                "type": a.type,
                "value": a.value,
                "category": a.category,
                "to_ids": a.to_ids,
                "event_id": a.event_id,
                "event_uuid": getattr(a, "event_uuid", ""),
                "timestamp": str(a.timestamp),
            })

    return deduplicate(results)


def deduplicate(rows: list):
    """
    Collapse repeats of the same type and value.

    The same indicator legitimately appears more than once on an event: once as
    a top level attribute the analyst added, and again inside an enrichment
    object that a Cortex or VirusTotal module attached. A blocklist does not
    want it twice.
    """
    seen = set()
    unique = []
    for row in rows:
        key = (row["type"], row["value"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(row)

    dropped = len(rows) - len(unique)
    if dropped:
        log.info(f"Removed {dropped} duplicate indicator(s)")
    return unique


def export_to_csv(attributes: list, filename: str):
    os.makedirs(EXPORT_DIR, exist_ok=True)
    path = os.path.join(EXPORT_DIR, filename)

    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        for attr in attributes:
            writer.writerow(attr)

    log.info(f"CSV exported: {path} ({len(attributes)} indicators)")
    return path


if __name__ == "__main__":
    misp = connect_misp()
    org_id, org_name = own_org(misp)
    indicators = pull_indicators(misp, org_id)

    if not indicators:
        log.error("Export produced 0 indicators. Nothing was written.")
        log.error("Most likely cause: the source event is not published yet, or")
        log.error("no attribute on it is marked to_ids. Both are required here.")
        sys.exit(1)

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    export_to_csv(indicators, f"iocs_{stamp}.csv")
    log.info(f"Export complete. {len(indicators)} total indicators.")
