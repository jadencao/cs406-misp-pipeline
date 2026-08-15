"""
export_siem.py: turn curated MISP indicators into detection content

export_indicators.py produces a CSV for a human to read. This produces content
a defensive tool actually loads: Suricata rules for inline detection, and a
flat lookup table for a SIEM to enrich or correlate against.

The input is deliberately the same narrow set the CSV export uses: our own
org, published events only, to_ids=1, warninglist enforced. Everything that
made that export defensible matters more here, not less. A CSV with a bad row
wastes an analyst's afternoon. A Suricata rule with a bad row alerts on a
shared Tor exit node every time anyone on the network touches it, and the
first thing a SOC does with a noisy rule is disable the whole ruleset.

Two properties this needs that the CSV export does not:

  Deterministic SIDs. A rule's SID is its identity. If the SID for a given
  indicator changes between runs, every downstream tool sees the old rule
  deleted and a new unrelated rule added, and any tuning or suppression an
  analyst wrote against it is silently orphaned. SIDs here are derived from
  the indicator itself, so the same indicator always gets the same SID no
  matter what order MISP returns things in.

  Provenance on every line. Each rule carries the MISP event UUID it came
  from. When a rule fires at 3am, the analyst needs to get from the alert
  back to the event, the enrichment, and the analyst who marked it to_ids,
  without asking anyone.

Usage:
  python scripts/export_siem.py              write rules and lookup
  python scripts/export_siem.py --stdout     print instead of writing
"""

import os
import sys
import csv
import zlib
import logging
import urllib3
from datetime import datetime, timezone
from pymisp import PyMISP

sys.path.insert(0, ".")
from configs.misp_config import MISP_URL, MISP_KEY, MISP_VERIFYCERT

if not MISP_VERIFYCERT:
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger(__name__)

EXPORT_DIR = "exports"

# Suricata reserves 1000000 to 1999999 for local rules. Staying inside it
# guarantees we never collide with a vendor or ET Open ruleset.
SID_BASE = 1000000
SID_RANGE = 1000000

# Only types we can express as a defensible rule. An email-src or an AS number
# is real intelligence but it is not something Suricata can match on the wire,
# so it goes to the lookup table and not the ruleset.
RULE_TYPES = {"ip-dst", "ip-src", "domain", "hostname", "url"}
LOOKUP_TYPES = RULE_TYPES | {"md5", "sha256", "email-src"}


def connect():
    misp = PyMISP(MISP_URL, MISP_KEY, MISP_VERIFYCERT)
    log.info(f"Connected to MISP at {MISP_URL}")
    return misp


def own_org(misp):
    me = misp.get_user("me")
    org_id = str(me.get("User", {}).get("org_id"))
    org_name = me.get("Organisation", {}).get("name")
    log.info(f"Scoping to {org_name} (org id {org_id})")
    return org_id, org_name


def pull(misp, org_id):
    """Same filters as the CSV export. See that script for why each one is here."""
    rows = []
    for ioc_type in sorted(LOOKUP_TYPES):
        attrs = misp.search(
            controller="attributes", type_attribute=ioc_type, org=org_id,
            to_ids=1, published=1, enforceWarninglist=1, includeEventUuid=1,
            pythonify=True,
        )
        if attrs:
            log.info(f"  {ioc_type}: {len(attrs)}")
        for a in attrs:
            rows.append({
                "type": a.type,
                "value": a.value,
                "category": a.category,
                "event_id": a.event_id,
                "event_uuid": getattr(a, "event_uuid", ""),
                "comment": (getattr(a, "comment", "") or "").replace('"', "'"),
            })

    seen, unique = set(), []
    for row in rows:
        key = (row["type"], row["value"])
        if key not in seen:
            seen.add(key)
            unique.append(row)

    dropped = len(rows) - len(unique)
    if dropped:
        log.info(f"Removed {dropped} duplicate indicator(s)")
    return unique


def assign_sids(rows):
    """
    Derive a stable SID from the indicator itself.

    crc32 over "type:value" is deterministic across runs, machines and Python
    versions, unlike hash(), which is salted per process. Collisions inside a
    one million wide space are unlikely but not impossible, so they are
    detected and probed forward rather than silently overwriting a rule.
    """
    used, assigned = {}, []
    for row in sorted(rows, key=lambda r: (r["type"], r["value"])):
        seed = f"{row['type']}:{row['value']}".encode()
        sid = SID_BASE + (zlib.crc32(seed) % SID_RANGE)

        collisions = 0
        while sid in used:
            collisions += 1
            sid = SID_BASE + ((sid - SID_BASE + 1) % SID_RANGE)
            if collisions > 100:
                raise RuntimeError("could not place a unique SID, the space is too full")

        if collisions:
            log.warning(f"SID collision for {row['value']}, moved forward {collisions}")

        used[sid] = row
        assigned.append({**row, "sid": sid})

    return assigned


def escape(value):
    """Suricata content strings are quoted and semicolon delimited."""
    return value.replace("\\", "\\\\").replace('"', '\\"').replace(";", "\\;")


def build_rules(rows, org_name):
    """
    One rule per indicator we can actually match on the wire.

    classtype is trojan-activity rather than anything more specific because
    these came from a phishing event and Suricata's classification list has no
    phishing class. Overstating the classification is worse than a generic one.
    """
    rules, skipped = [], []

    for row in rows:
        t, value, sid = row["type"], row["value"], row["sid"]
        msg = f"{org_name} MISP indicator {t} {value} (event {row['event_uuid']})"

        # Options are assembled as a list and joined once. Building this by
        # slicing a prebuilt string is how the first version produced
        # "source MISP dns.query", swallowing a detection keyword into the
        # metadata value and quietly changing what the rule matched.
        header = None
        detection = []

        if t in ("ip-dst", "ip-src"):
            # Any traffic from the protected network to the address.
            header = f"alert ip $HOME_NET any -> {value} any"

        elif t in ("domain", "hostname"):
            # dns.query is a sticky buffer holding the name being resolved.
            # endswith so a subdomain of a known bad domain still matches.
            header = "alert dns $HOME_NET any -> any any"
            detection = ["dns.query", f'content:"{escape(value)}"', "nocase", "endswith"]

        elif t == "url":
            # Match the path only. The host is already covered by its own
            # domain rule, and matching both would double alert on one request.
            path = value.split("/", 3)[3] if value.count("/") >= 3 else ""
            if not path:
                skipped.append(row)
                continue
            header = "alert http $HOME_NET any -> any any"
            detection = ["http.uri", f'content:"/{escape(path)}"', "nocase"]

        else:
            skipped.append(row)
            continue

        options = [f'msg:"{escape(msg)}"']
        options += detection
        options += [
            "classtype:trojan-activity",
            f"sid:{sid}",
            "rev:1",
            f'metadata:misp_event_uuid {row["event_uuid"]}, '
            f'misp_event_id {row["event_id"]}, source MISP',
        ]

        rules.append(f"{header} ({'; '.join(options)};)")

    return rules, skipped


def write_rules(rules, org_name, stamp, path):
    header = [
        f"# Suricata rules generated from MISP by {org_name}",
        f"# Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"# Rules: {len(rules)}",
        "#",
        "# Source: published events owned by this organisation, to_ids=1 only,",
        "# with MISP warninglists enforced. SIDs are derived from the indicator",
        "# itself, so re-running this does not renumber existing rules.",
        "#",
        "# Review before deploying inline. These are intelligence, not policy.",
        "",
    ]
    with open(path, "w") as f:
        f.write("\n".join(header + rules) + "\n")
    log.info(f"Suricata rules written: {path} ({len(rules)} rules)")


def write_lookup(rows, path):
    fields = ["indicator", "indicator_type", "category", "misp_event_id",
              "misp_event_uuid", "suricata_sid", "comment"]
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({
                "indicator": row["value"],
                "indicator_type": row["type"],
                "category": row["category"],
                "misp_event_id": row["event_id"],
                "misp_event_uuid": row["event_uuid"],
                "suricata_sid": row["sid"],
                "comment": row["comment"],
            })
    log.info(f"SIEM lookup written: {path} ({len(rows)} rows)")


def main(argv):
    to_stdout = "--stdout" in argv

    misp = connect()
    org_id, org_name = own_org(misp)

    log.info("Pulling curated indicators (own org, published, to_ids, warninglist)...")
    rows = pull(misp, org_id)

    # An empty ruleset is not a successful export. A detection pipeline that
    # ships zero rules and says nothing is the same silent failure this whole
    # project has been about.
    if not rows:
        log.error("0 indicators matched. Nothing was written.")
        log.error("  Check that the source event is published and that at least")
        log.error("  one attribute on it is marked to_ids.")
        return 1

    rows = assign_sids(rows)
    rules, skipped = build_rules(rows, org_name)

    for row in skipped:
        log.info(f"  {row['type']} {row['value']}: lookup only, not expressible as a rule")

    if not rules:
        log.error("Indicators were found but none could be expressed as a rule.")
        return 1

    if to_stdout:
        print("\n".join(rules))
        return 0

    os.makedirs(EXPORT_DIR, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    rules_path = os.path.join(EXPORT_DIR, f"misp_{stamp}.rules")
    lookup_path = os.path.join(EXPORT_DIR, f"misp_lookup_{stamp}.csv")

    write_rules(rules, org_name, stamp, rules_path)
    write_lookup(rows, lookup_path)

    log.info(
        f"Export complete. {len(rules)} rule(s) from {len(rows)} indicator(s), "
        f"{len(skipped)} lookup only."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
