"""
verify_pipeline.py: prove the pipeline did what it claims

Every automation script in this repo used to answer one question: did I finish
without raising? All three answered yes while doing nothing at all. This
harness answers a different question: is the system in the state the pipeline
says it put it in?

The important design decision here is that there are three outcomes, not two.

  PASS        the live instance matches what was expected
  FAIL        the live instance contradicts what was expected
  UNVERIFIED  the check could not be run at all

Collapsing UNVERIFIED into PASS is the specific bug this whole project ran
into. MISP does not return 403 to a user who cannot see feeds, it silently
narrows the query and returns an empty list, so "no problems found" and "not
allowed to look" produce identical output. A harness that cannot tell those
apart is not evidence of anything. This one refuses to call an unverifiable
check a pass, and exits non zero for it.

Some facts are simply not visible to the Org Admin key the pipeline uses. The
Redis feed cache and the jobs table are both host side. Rather than escalate
the pipeline to a site admin key to make the harness look greener, those
checks are marked UNVERIFIED with the exact command to run, unless SSH access
is configured.

Usage:
  python scripts/verify_pipeline.py               API checks only
  python scripts/verify_pipeline.py --host        also run host side checks
  python scripts/verify_pipeline.py --host --json emit machine readable results

Host checks need SSH to the droplet:
  export MISP_SSH_HOST=root@164.92.66.163

Exit codes:
  0  every check passed
  1  at least one check failed
  2  no failures, but at least one check could not be verified
"""

import os
import re
import sys
import json
import shlex
import logging
import subprocess
import urllib3
from pymisp import PyMISP

sys.path.insert(0, ".")
from configs.misp_config import MISP_URL, MISP_KEY, MISP_VERIFYCERT

if not MISP_VERIFYCERT:
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger(__name__)

MAPPING_PATH = "configs/attack_mapping.json"
EXPECTATIONS_PATH = "configs/verify_expectations.json"

SSH_HOST = os.getenv("MISP_SSH_HOST", "")
CORE_CONTAINER = os.getenv("MISP_CONTAINER", "cs406-misp-pipeline-misp-core-1")
REDIS_CONTAINER = os.getenv("MISP_REDIS_CONTAINER", "cs406-misp-pipeline-redis-1")
DB_CONTAINER = os.getenv("MISP_DB_CONTAINER", "cs406-misp-pipeline-db-1")

PASS, FAIL, UNVERIFIED = "PASS", "FAIL", "UNVERIFIED"

IOC_TYPES = ["ip-dst", "ip-src", "domain", "url", "md5", "sha256", "email-src"]

# "0 feeds from 1 cached. Failed: 1 See error logs for more details."
JOB_MESSAGE_RE = re.compile(r"(\d+)\s+feeds?\s+from\s+(\d+)\s+cached\.\s*Failed:\s*(\d+)")


class Results:
    """Collects check outcomes and prints them as one report."""

    def __init__(self):
        self.rows = []

    def record(self, issue, check, status, detail, evidence=None):
        self.rows.append({
            "issue": issue,
            "check": check,
            "status": status,
            "detail": detail,
            "evidence": evidence,
        })
        marker = {PASS: "PASS", FAIL: "FAIL", UNVERIFIED: "????"}[status]
        line = f"[{marker}] {issue} {check}: {detail}"
        (log.info if status == PASS else log.error if status == FAIL else log.warning)(line)

    def counts(self):
        return (
            sum(1 for r in self.rows if r["status"] == PASS),
            sum(1 for r in self.rows if r["status"] == FAIL),
            sum(1 for r in self.rows if r["status"] == UNVERIFIED),
        )

    def report(self):
        passed, failed, unknown = self.counts()
        width = max(len(r["check"]) for r in self.rows) if self.rows else 10

        print()
        print("=" * 78)
        print("VERIFICATION REPORT")
        print("=" * 78)
        current = None
        for row in self.rows:
            if row["issue"] != current:
                current = row["issue"]
                print(f"\n{current}")
            print(f"  {row['status']:<10} {row['check']:<{width}}  {row['detail']}")

        print()
        print("-" * 78)
        print(f"  {passed} passed, {failed} failed, {unknown} unverified")
        if failed:
            print("  RESULT: the pipeline is NOT in the state it claims.")
        elif unknown:
            print("  RESULT: no contradictions found, but coverage is incomplete.")
            print("          An unverified check is not a passing check.")
        else:
            print("  RESULT: every claim the pipeline makes was checked and holds.")
        print("=" * 78)

    def exit_code(self):
        _, failed, unknown = self.counts()
        if failed:
            return 1
        if unknown:
            return 2
        return 0


def load_json(path):
    with open(path) as f:
        return json.load(f)


def connect():
    misp = PyMISP(MISP_URL, MISP_KEY, MISP_VERIFYCERT)
    log.info(f"Connected to MISP at {MISP_URL}")
    return misp


def whoami(misp):
    me = misp.get_user("me")
    return {
        "email": me.get("User", {}).get("email"),
        "org_id": str(me.get("User", {}).get("org_id")),
        "org_name": me.get("Organisation", {}).get("name"),
        "role": me.get("Role", {}).get("name"),
        "site_admin": bool(me.get("Role", {}).get("perm_site_admin")),
    }


# ----------------------------------------------------------------------------
# Host side facts. One SSH round trip, not one per key.
# ----------------------------------------------------------------------------

REMOTE_SCRIPT = r"""
set -u
RP=$(docker exec {core} printenv REDIS_PASSWORD 2>/dev/null)
PW=$(docker exec {db} printenv MYSQL_PASSWORD 2>/dev/null)
DBN=$(docker exec {db} printenv MYSQL_DATABASE 2>/dev/null)
USR=$(docker exec {db} printenv MYSQL_USER 2>/dev/null)

for fid in {feed_ids}; do
  n=$(docker exec {redis} redis-cli -a "$RP" --no-auth-warning -n {redis_db} \
        SCARD "misp:feed_cache:${{fid}}" 2>/dev/null)
  echo "feed_cache.${{fid}}=${{n:-ERR}}"
done

MSG=$(docker exec {db} mysql -u"$USR" -p"$PW" -D "$DBN" -N -B -e \
  "SELECT message FROM jobs WHERE job_type='cache_feeds' ORDER BY id DESC LIMIT 1;" 2>/dev/null)
echo "last_cache_job_message=${{MSG}}"

WHEN=$(docker exec {db} mysql -u"$USR" -p"$PW" -D "$DBN" -N -B -e \
  "SELECT date_modified FROM jobs WHERE job_type='cache_feeds' ORDER BY id DESC LIMIT 1;" 2>/dev/null)
echo "last_cache_job_time=${{WHEN}}"
"""


def gather_host_facts(feed_ids, redis_db):
    """Pull every host side fact in a single SSH call."""
    if not SSH_HOST:
        return None, "MISP_SSH_HOST is not set"

    script = REMOTE_SCRIPT.format(
        core=CORE_CONTAINER,
        db=DB_CONTAINER,
        redis=REDIS_CONTAINER,
        redis_db=redis_db,
        feed_ids=" ".join(str(f) for f in feed_ids),
    )

    try:
        proc = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", SSH_HOST, "bash -s"],
            input=script, capture_output=True, text=True, timeout=90,
        )
    except subprocess.TimeoutExpired:
        return None, f"SSH to {SSH_HOST} timed out"
    except FileNotFoundError:
        return None, "ssh binary not found"

    if proc.returncode != 0:
        return None, f"SSH failed: {proc.stderr.strip()[:160]}"

    facts = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, _, v = line.partition("=")
            facts[k.strip()] = v.strip()
    return facts, None


# ----------------------------------------------------------------------------
# Issue #6: feed ingestion
# ----------------------------------------------------------------------------

def check_feeds(misp, results, expectations, host_facts, host_error):
    issue = "Issue #6  feed ingestion"
    cfg = expectations["feeds"]
    expected = cfg["expected"]

    feeds = misp.feeds()

    # An empty feed list is the exact ambiguity that started this project.
    if not feeds:
        results.record(
            issue, "feeds-visible", FAIL,
            "MISP returned zero feeds. This means either no feeds exist or this "
            "user cannot see them, and the response does not say which.",
        )
    else:
        results.record(issue, "feeds-visible", PASS, f"{len(feeds)} feed(s) visible to this key")

    by_id = {}
    for f in feeds:
        record = f.get("Feed", f)
        by_id[int(record["id"])] = record

    for want in expected:
        fid, name = want["feed_id"], want["name"]
        record = by_id.get(fid)

        if record is None:
            results.record(issue, f"feed-{fid}-present", FAIL, f"feed {fid} ({name}) is not visible")
            continue

        if not record.get("enabled"):
            results.record(issue, f"feed-{fid}-enabled", FAIL, f"feed {fid} has enabled=0")
        elif not record.get("caching_enabled"):
            results.record(
                issue, f"feed-{fid}-enabled", FAIL,
                f"feed {fid} has caching_enabled=0, so cacheFeed iterates zero feeds "
                "and still reports success",
            )
        else:
            results.record(issue, f"feed-{fid}-enabled", PASS, f"feed {fid} enabled and caching_enabled")

    # Redis cardinality and job history are host side only.
    if host_facts is None:
        for want in expected:
            fid = want["feed_id"]
            results.record(
                issue, f"feed-{fid}-cached", UNVERIFIED,
                f"cannot read Redis from here ({host_error}). "
                f"On the host: redis-cli -n {cfg['redis_db']} SCARD misp:feed_cache:{fid}",
            )
        results.record(
            issue, "cache-job-outcome", UNVERIFIED,
            f"cannot read the jobs table from here ({host_error})",
        )
        return

    for want in expected:
        fid = want["feed_id"]
        floor = want["min_cached_indicators"]
        raw = host_facts.get(f"feed_cache.{fid}", "ERR")

        if not raw.isdigit():
            results.record(issue, f"feed-{fid}-cached", UNVERIFIED,
                           f"could not read SCARD for feed {fid} (got {raw!r})")
            continue

        cached = int(raw)
        if cached < floor:
            pct = (cached / floor) * 100 if floor else 0
            results.record(
                issue, f"feed-{fid}-cached", FAIL,
                f"cache holds {cached:,} indicators, floor is {floor:,} ({pct:.1f}% of floor). "
                "A partial cache looks identical to a healthy one from the UI.",
                evidence={"cached": cached, "floor": floor},
            )
        else:
            results.record(issue, f"feed-{fid}-cached", PASS,
                           f"cache holds {cached:,} indicators, floor is {floor:,}",
                           evidence={"cached": cached, "floor": floor})

    message = host_facts.get("last_cache_job_message", "")
    when = host_facts.get("last_cache_job_time", "unknown")
    match = JOB_MESSAGE_RE.search(message)

    if not match:
        results.record(issue, "cache-job-outcome", UNVERIFIED,
                       f"could not parse the last cache_feeds job message: {message!r}")
        return

    cached_n, total_n, failed_n = (int(g) for g in match.groups())

    if failed_n > 0:
        results.record(
            issue, "cache-job-outcome", FAIL,
            f"last cache_feeds job at {when} failed {failed_n} feed(s) and cached "
            f"{cached_n} of {total_n}. MISP still recorded it at progress=100.",
            evidence={"message": message, "when": when},
        )
    elif total_n == 0:
        results.record(
            issue, "cache-job-outcome", FAIL,
            f"last cache_feeds job at {when} had zero feeds to process and reported "
            "'Failed: 0'. A clean success message for no work done.",
            evidence={"message": message, "when": when},
        )
    elif cached_n < total_n:
        results.record(issue, "cache-job-outcome", FAIL,
                       f"last cache_feeds job cached only {cached_n} of {total_n} feeds")
    else:
        results.record(issue, "cache-job-outcome", PASS,
                       f"last cache_feeds job at {when} cached {cached_n} of {total_n}, 0 failed")


# ----------------------------------------------------------------------------
# Issue #7: tagging
# ----------------------------------------------------------------------------

def check_tags(misp, results, mapping, me):
    issue = "Issue #7  tagging"
    entries = mapping.get("events", [])
    default_tlp = mapping.get("default_tlp")

    known = set()
    for t in misp.tags():
        record = t.get("Tag", t) if isinstance(t, dict) else {}
        if record.get("name"):
            known.add(record["name"])

    if not entries:
        results.record(issue, "mapping-present", FAIL, f"{MAPPING_PATH} declares no events")
        return

    for entry in entries:
        uuid = entry["uuid"]
        short = uuid.split("-")[0]
        found = misp.search(controller="events", uuid=uuid, pythonify=True)

        if not found:
            results.record(issue, f"event-{short}-exists", FAIL, f"event {uuid} not found")
            continue

        event = found[0]
        results.record(issue, f"event-{short}-exists", PASS, f"event {event.id} found")

        if str(event.orgc_id) != me["org_id"]:
            results.record(
                issue, f"event-{short}-own-org", FAIL,
                f"event {event.id} is owned by org {event.orgc_id}, not {me['org_name']} "
                f"({me['org_id']}). Tagging it would write to another org's data.",
            )
            continue
        results.record(issue, f"event-{short}-own-org", PASS,
                       f"event {event.id} belongs to {me['org_name']}")

        wanted = list(entry.get("attack", []))
        tlp = entry.get("tlp", default_tlp)
        if tlp:
            wanted.insert(0, tlp)

        present = {t.name for t in event.tags} if event.tags else set()

        missing = [t for t in wanted if t not in present]
        invented = [t for t in wanted if t not in known]

        if invented:
            results.record(
                issue, f"event-{short}-tags-real", FAIL,
                f"MISP does not know these tag(s): {invented}. Applying one creates a "
                "junk free text tag rather than failing.",
            )
        else:
            results.record(issue, f"event-{short}-tags-real", PASS,
                           f"all {len(wanted)} declared tag(s) exist in MISP")

        if missing:
            results.record(issue, f"event-{short}-tagged", FAIL,
                           f"event {event.id} is missing {missing}")
        else:
            results.record(issue, f"event-{short}-tagged", PASS,
                           f"event {event.id} carries all {len(wanted)} declared tag(s)")


# ----------------------------------------------------------------------------
# Issue #8: export
# ----------------------------------------------------------------------------

def check_export(misp, results, expectations, me):
    issue = "Issue #8  IOC export"
    cfg = expectations["export"]

    rows = []
    for ioc_type in IOC_TYPES:
        attrs = misp.search(
            controller="attributes", type_attribute=ioc_type, org=me["org_id"],
            to_ids=1, published=1, enforceWarninglist=1, includeEventUuid=1,
            pythonify=True,
        )
        rows.extend(attrs)

    count = len(rows)
    low, high = cfg["min_indicators"], cfg["max_indicators"]

    if count < low:
        results.record(issue, "export-nonempty", FAIL,
                       f"export query returned {count} indicator(s), expected at least {low}. "
                       "Most likely the source event is unpublished or nothing is marked to_ids.")
        return

    if count > high:
        results.record(
            issue, "export-scoped", FAIL,
            f"export query returned {count:,} indicators, ceiling is {high:,}. "
            "An export this large means the org or to_ids filter was dropped and the "
            "feed is being redistributed as if it were our own work.",
            evidence={"count": count},
        )
    else:
        results.record(issue, "export-scoped", PASS,
                       f"{count} indicator(s), inside the expected {low} to {high} range")

    off_org = [a for a in rows if str(getattr(a, "org_id", me["org_id"])) != me["org_id"]]
    if off_org:
        results.record(issue, "export-own-org", FAIL,
                       f"{len(off_org)} exported indicator(s) belong to another org")
    else:
        results.record(issue, "export-own-org", PASS, "every indicator belongs to our own org")

    not_actionable = [a for a in rows if not a.to_ids]
    if not_actionable:
        results.record(issue, "export-actionable", FAIL,
                       f"{len(not_actionable)} exported indicator(s) have to_ids=0")
    else:
        results.record(issue, "export-actionable", PASS, "every indicator is marked to_ids")

    keys = [(a.type, a.value) for a in rows]
    dupes = len(keys) - len(set(keys))
    if dupes:
        results.record(issue, "export-deduped", FAIL,
                       f"{dupes} duplicate type/value pair(s) would reach the blocklist")
    else:
        results.record(issue, "export-deduped", PASS, "no duplicate type/value pairs")


# ----------------------------------------------------------------------------

def main(argv):
    want_host = "--host" in argv
    as_json = "--json" in argv

    mapping = load_json(MAPPING_PATH)
    expectations = load_json(EXPECTATIONS_PATH)

    misp = connect()
    me = whoami(misp)
    log.info(
        f"API user: {me['email']} | org: {me['org_name']} ({me['org_id']}) "
        f"| role: {me['role']} | site admin: {me['site_admin']}"
    )

    feed_ids = [f["feed_id"] for f in expectations["feeds"]["expected"]]
    redis_db = expectations["feeds"]["redis_db"]

    if want_host:
        host_facts, host_error = gather_host_facts(feed_ids, redis_db)
        if host_error:
            log.warning(f"Host checks unavailable: {host_error}")
    else:
        host_facts, host_error = None, "--host not requested"

    results = Results()
    check_feeds(misp, results, expectations, host_facts, host_error)
    check_tags(misp, results, mapping, me)
    check_export(misp, results, expectations, me)

    results.report()

    if as_json:
        path = "exports/verification.json"
        os.makedirs("exports", exist_ok=True)
        with open(path, "w") as f:
            json.dump({"user": me, "checks": results.rows}, f, indent=2)
        log.info(f"Machine readable results written to {path}")

    return results.exit_code()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
