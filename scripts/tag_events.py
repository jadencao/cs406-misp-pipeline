"""
tag_events.py: Apply TLP and MITRE ATT&CK Taxonomy Tags

Tags are read from configs/attack_mapping.json, which the analyst maintains by
hand. Nothing is inferred from event titles or attribute values.

Two guard rails, both added after the first version misbehaved:

  1. Own org only. The previous version pulled the first 20 events MISP
     returned, which were the OLDEST events on the instance and belonged to
     CIRCL and other feed orgs, not to us. It would have written tags onto
     another organisation's data.

  2. Tags must already exist in MISP. Naming a tag that MISP does not know
     creates a new free text tag rather than failing. The previous version
     asked for "misp-galaxy:mitre-attack-pattern", which is a galaxy namespace
     and not a real cluster tag, so it would have created a junk tag. A valid
     cluster tag looks like:
       misp-galaxy:mitre-attack-pattern="Phishing - T1566"

Usage: python scripts/tag_events.py [--dry-run]
"""

import sys
import json
import logging
import urllib3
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

MAPPING_PATH = "configs/attack_mapping.json"


def connect_misp():
    misp = PyMISP(MISP_URL, MISP_KEY, MISP_VERIFYCERT)
    log.info(f"Connected to MISP at {MISP_URL}")
    return misp


def own_org(misp: PyMISP):
    """Return the (org_id, org_name) the API key belongs to."""
    me = misp.get_user("me")
    org_id = str(me.get("User", {}).get("org_id"))
    org_name = me.get("Organisation", {}).get("name")
    log.info(f"Scoping to own organisation: {org_name} (id {org_id})")
    return org_id, org_name


def load_mapping():
    with open(MAPPING_PATH) as f:
        mapping = json.load(f)
    entries = mapping.get("events", [])
    log.info(f"Loaded {len(entries)} mapped event(s) from {MAPPING_PATH}")
    return mapping, entries


def known_tags(misp: PyMISP):
    """Every tag name MISP already knows, so we never invent one."""
    tags = misp.tags()
    names = set()
    for t in tags:
        record = t.get("Tag", t) if isinstance(t, dict) else {}
        if record.get("name"):
            names.add(record["name"])
    log.info(f"MISP knows {len(names)} tag(s)")
    return names


def tag_mapped_events(misp: PyMISP, dry_run: bool = False):
    org_id, org_name = own_org(misp)
    mapping, entries = load_mapping()
    default_tlp = mapping.get("default_tlp")
    available = known_tags(misp)

    applied = 0
    skipped = 0
    problems = []

    for entry in entries:
        uuid = entry.get("uuid")
        results = misp.search(controller="events", uuid=uuid, pythonify=True)

        if not results:
            problems.append(f"{uuid}: not found on this instance")
            log.warning(f"Event {uuid} not found. Skipping.")
            continue

        event = results[0]

        if str(event.orgc_id) != org_id:
            problems.append(f"event {event.id}: owned by another org, refused")
            log.warning(
                f"Event {event.id} belongs to org id {event.orgc_id}, not {org_name}. "
                "Refusing to tag another organisation's data."
            )
            continue

        wanted = list(entry.get("attack", []))
        tlp = entry.get("tlp", default_tlp)
        if tlp:
            wanted.insert(0, tlp)

        existing = [t.name for t in event.tags] if event.tags else []
        log.info(f"Event {event.id} ({event.info[:52]})")
        log.info(f"  existing tags: {existing or 'none'}")

        for tag in wanted:
            if tag not in available:
                problems.append(f"event {event.id}: unknown tag {tag}")
                log.error(
                    f"  REFUSED '{tag}': MISP does not know this tag. "
                    "Applying it would create a junk free text tag."
                )
                continue

            if tag in existing:
                log.info(f"  already tagged '{tag}', nothing to do")
                skipped += 1
                continue

            if dry_run:
                log.info(f"  [dry run] would apply '{tag}'")
                continue

            response = misp.tag(event, tag)
            if isinstance(response, dict) and response.get("errors"):
                problems.append(f"event {event.id}: failed to apply {tag}")
                log.error(f"  FAILED to apply '{tag}': {response['errors']}")
                continue

            log.info(f"  applied '{tag}'")
            applied += 1

    log.info(
        f"Tagging complete. {applied} tag(s) applied, "
        f"{skipped} already present, {len(problems)} problem(s)."
    )

    if problems:
        for p in problems:
            log.error(f"  problem: {p}")
        sys.exit(1)


if __name__ == "__main__":
    dry_run = "--dry-run" in sys.argv
    if dry_run:
        log.info("DRY RUN: no tags will be written")
    misp = connect_misp()
    tag_mapped_events(misp, dry_run=dry_run)
