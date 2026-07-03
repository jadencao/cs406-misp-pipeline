"""
tag_events.py — Apply TLP + MITRE ATT&CK Taxonomy Tags
Tags recent MISP events with standard TLP and MITRE ATT&CK labels.
Usage: python scripts/tag_events.py
"""

import sys
import logging
from pymisp import PyMISP, MISPEvent

sys.path.insert(0, ".")
from configs.misp_config import MISP_URL, MISP_KEY, MISP_VERIFYCERT

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
log = logging.getLogger(__name__)

# Default tags to apply to untagged events
DEFAULT_TAGS = [
    "tlp:green",
    "misp-galaxy:mitre-attack-pattern",
]


def connect_misp():
    misp = PyMISP(MISP_URL, MISP_KEY, MISP_VERIFYCERT)
    log.info(f"Connected to MISP at {MISP_URL}")
    return misp


def tag_recent_events(misp: PyMISP, limit: int = 20):
    """Apply default tags to the most recent untagged events."""
    log.info(f"Fetching {limit} most recent events...")
    events = misp.search(limit=limit, pythonify=True)

    tagged_count = 0
    for event in events:
        existing_tags = [t.name for t in event.tags] if event.tags else []
        needs_tagging = not any(t.startswith("tlp:") for t in existing_tags)

        if needs_tagging:
            for tag in DEFAULT_TAGS:
                misp.tag(event, tag)
                log.info(f"  Tagged event {event.id} with '{tag}'")
            tagged_count += 1

    log.info(f"Tagging complete. {tagged_count} event(s) updated.")


if __name__ == "__main__":
    misp = connect_misp()
    tag_recent_events(misp)
