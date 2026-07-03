"""
ingest_feed.py — Automated MISP Feed Ingestion
Connects to the MISP instance and pulls enabled threat feeds.
Usage: python scripts/ingest_feed.py
"""

import sys
import logging
from pymisp import PyMISP

sys.path.insert(0, ".")
from configs.misp_config import MISP_URL, MISP_KEY, MISP_VERIFYCERT

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
log = logging.getLogger(__name__)


def connect_misp():
    """Establish connection to MISP instance."""
    try:
        misp = PyMISP(MISP_URL, MISP_KEY, MISP_VERIFYCERT)
        log.info(f"Connected to MISP at {MISP_URL}")
        return misp
    except Exception as e:
        log.error(f"Failed to connect to MISP: {e}")
        sys.exit(1)


def fetch_feeds(misp: PyMISP):
    """Fetch and cache all enabled feeds."""
    log.info("Fetching enabled feeds...")
    feeds = misp.feeds()
    enabled = [f for f in feeds if f.get("Feed", {}).get("enabled")]
    log.info(f"Found {len(enabled)} enabled feed(s)")

    for feed in enabled:
        name = feed["Feed"]["name"]
        log.info(f"  Caching feed: {name}")
        misp.cache_feed(feed["Feed"]["id"])

    log.info("Feed ingestion complete.")
    return enabled


if __name__ == "__main__":
    misp = connect_misp()
    fetch_feeds(misp)
