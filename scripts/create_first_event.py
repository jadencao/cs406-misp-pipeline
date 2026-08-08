"""
create_first_event.py: Create a sample MISP event for CS406 Week 2

This script creates ONE demonstration event in MISP with:
- A realistic phishing scenario
- 4 attributes (IP, domain, URL, email)
- TLP:GREEN tag
- MITRE ATT&CK tag (Phishing - T1566)

SAFE TO RUN: Creates only, does not delete or modify anything.
To delete the event afterward: log into MISP web UI -> Events -> Delete.

Usage:
    cd ~/Documents/GitHub/Misp-Cortex-Threat-Intel
    cp .env.example .env        # fill in MISP_URL and MISP_KEY
    pip install pymisp python-dotenv
    python scripts/create_first_event.py
"""

import sys
import logging
import requests
import pymisp
from pymisp import PyMISP, MISPEvent

sys.path.insert(0, ".")
from configs.misp_config import MISP_URL, MISP_KEY, MISP_VERIFYCERT

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
log = logging.getLogger(__name__)


def connect_misp() -> PyMISP:
    """Connect to local MISP instance."""
    try:
        misp = PyMISP(MISP_URL, MISP_KEY, MISP_VERIFYCERT)
        log.info(f"Connected to MISP at {MISP_URL}")
        return misp
    except requests.exceptions.ConnectionError:
        log.error(f"Cannot connect to {MISP_URL}. Is Docker running?")
        sys.exit(1)
    except pymisp.exceptions.PyMISPError as e:
        log.error(f"PyMISP Error (check API Key/URL): {e}")
        sys.exit(1)
    except Exception as e:
        log.error(f"Could not connect to MISP: {e}")
        sys.exit(1)


def build_event() -> MISPEvent:
    """Build the demo phishing event object."""
    event = MISPEvent()

    # Core event metadata
    event.info = "Phishing Campaign Targeting OSU Students - Fake Microsoft Login"
    event.threat_level_id = 2      # 1=High 2=Medium 3=Low 4=Undefined
    event.analysis = 0             # 0=Initial 1=Ongoing 2=Complete
    event.distribution = 1        # 1=This community only (0 would be your org only)

    # Attributes (the actual threat indicators)
    indicators = [
        {
            "type": "ip-dst",
            "category": "Network activity",
            "value": "185.220.101.47",
            "comment": "C2 server hosting the fake Microsoft login page",
            "to_ids": True,    # flag this as an actionable indicator
        },
        {
            "type": "domain",
            "category": "Network activity",
            "value": "micros0ft-login.ru",
            "comment": "Lookalike domain used in phishing lure",
            "to_ids": True,
        },
        {
            "type": "url",
            "category": "External analysis",
            "value": "http://micros0ft-login.ru/osu/portal",
            "comment": "Full phishing URL sent in the email body",
            "to_ids": False,
        },
        {
            "type": "email-src",
            "category": "Payload delivery",
            "value": "noreply@osu-portal.net",
            "comment": "Spoofed sender address used in the phishing email",
            "to_ids": False,
        },
    ]

    for indicator in indicators:
        event.add_attribute(**indicator)

    return event


def add_tags(misp: PyMISP, event: MISPEvent) -> None:
    """Apply TLP and MITRE ATT&CK tags to the event."""
    tags = [
        "tlp:green",
        'misp-galaxy:mitre-attack-pattern="Phishing - T1566"',
    ]

    for tag in tags:
        try:
            misp.tag(event, tag)
            log.info(f"Tagged event with: {tag}")
        except Exception as e:
            log.warning(f"Could not apply tag '{tag}': {e}")
            log.warning("Tag may not exist yet in your MISP instance - add it manually in MISP -> Tags")


def create_event(misp: PyMISP) -> None:
    """Build and push the event to MISP."""
    log.info("Building event...")
    event = build_event()

    log.info("Pushing event to MISP...")
    result = misp.add_event(event, pythonify=True)

    if not result or isinstance(result, dict) and result.get("errors"):
        log.error(f"Failed to create event: {result}")
        sys.exit(1)

    log.info(f"Event created successfully!")
    log.info(f"  Event ID:  {result.id}")
    log.info(f"  Event URL: {MISP_URL}/events/view/{result.id}")
    log.info(f"  Title:     {result.info}")

    log.info("Applying tags...")
    add_tags(misp, result)

    log.info("Done. Open MISP in your browser to see the event:")
    log.info(f"  {MISP_URL}/events/index")
    log.info("To delete this event: MISP -> Events -> (click event) -> Delete Event")


if __name__ == "__main__":
    misp = connect_misp()
    create_event(misp)
