"""
ingest_feed.py: MISP feed ingestion preflight and verification

Feed caching itself is site admin only, so it runs on the MISP host through
scripts/cache_feeds.sh. This script is the half that can run from anywhere
with the pipeline's Org Admin key: it checks that every feed is actually set
up to be ingested, and refuses to call that a success when it is not.

Why it exists in this shape: the first version called misp.feeds(), got back
an empty list, looped over nothing, logged "Feed ingestion complete" and
exited 0. MISP does not return 403 to a user who cannot see feeds. It quietly
narrows the query instead, so an empty list means either "no feeds" or "not
allowed to see them" and the script could not tell the difference. Neither is
a success for an ingestion pipeline.

Usage:
  python scripts/ingest_feed.py              preflight and verify
  python scripts/ingest_feed.py --try-api    also attempt caching over the API
                                             (expected to 403 unless the key
                                             belongs to a site admin)
"""

import sys
import time
import logging
import urllib3
from pymisp import PyMISP

sys.path.insert(0, ".")
from configs.misp_config import MISP_URL, MISP_KEY, MISP_VERIFYCERT

# The droplet still serves a self signed cert, so every request emits a
# warning. Silenced here to keep the log readable. Remove once the cert is
# reissued with the droplet IP in a SAN.
if not MISP_VERIFYCERT:
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
log = logging.getLogger(__name__)

JOB_TIMEOUT_SECONDS = 600
JOB_POLL_SECONDS = 10

HOST_COMMAND = "./scripts/cache_feeds.sh"


def connect_misp():
    try:
        misp = PyMISP(MISP_URL, MISP_KEY, MISP_VERIFYCERT)
        log.info(f"Connected to MISP at {MISP_URL}")
        return misp
    except Exception as e:
        log.error(f"Failed to connect to MISP: {e}")
        sys.exit(1)


def describe_api_user(misp: PyMISP):
    me = misp.get_user("me")
    role = me.get("Role", {})
    user = me.get("User", {})
    org = me.get("Organisation", {})
    log.info(
        f"API user: {user.get('email')} "
        f"| org: {org.get('name')} (id {user.get('org_id')}) "
        f"| role: {role.get('name')} "
        f"| site admin: {bool(role.get('perm_site_admin'))}"
    )
    return bool(role.get("perm_site_admin"))


def require_visible_feeds(misp: PyMISP, feeds: list):
    """Zero visible feeds is a failure, never a silent success."""
    if feeds:
        return

    log.error("MISP returned zero feeds. This is not a success state.")
    log.error("  Either the instance has no feeds, or this user cannot see them.")
    log.error("  MISP hides feeds from a user who is not a site admin and whose")
    log.error("  org does not match MISP.host_org_id, unless the feed has")
    log.error("  lookup_visible set. Note that MISP compares org id to")
    log.error("  host_org_id with !==, and the two are a string and an int, so")
    log.error("  matching host_org_id alone does not lift the filter.")
    log.error(f"  Check the feeds table on the host, then run {HOST_COMMAND}")
    sys.exit(1)


def preflight(feeds: list):
    """Report whether each feed is actually configured to be ingested."""
    ready, blocked = [], []

    for feed in feeds:
        record = feed["Feed"]
        name = record["name"]
        problems = []
        if not record.get("enabled"):
            problems.append("enabled=0")
        if not record.get("caching_enabled"):
            problems.append("caching_enabled=0 (cacheFeed will do nothing)")

        if problems:
            blocked.append((record, problems))
            log.warning(f"  feed {record['id']} '{name}': {', '.join(problems)}")
        else:
            ready.append(record)
            log.info(f"  feed {record['id']} '{name}': ready to cache")

    return ready, blocked


def wait_for_job(misp: PyMISP, job_id, feed_name: str) -> bool:
    deadline = time.time() + JOB_TIMEOUT_SECONDS
    while time.time() < deadline:
        try:
            job = misp.get_job(job_id)
        except Exception as e:
            log.warning(f"  could not read job {job_id} for '{feed_name}': {e}")
            return False

        record = job.get("Job", job) if isinstance(job, dict) else {}
        status = record.get("status")
        message = record.get("message", "")

        # MISP job status: 1 running, 2 failed, 3 completed.
        if status == 3:
            log.info(f"  '{feed_name}' cached. {message}")
            return True
        if status == 2:
            log.error(f"  '{feed_name}' cache job FAILED. {message}")
            return False

        log.info(f"  '{feed_name}' in progress ({record.get('progress')}%). {message}")
        time.sleep(JOB_POLL_SECONDS)

    log.error(f"  '{feed_name}' cache job timed out after {JOB_TIMEOUT_SECONDS}s.")
    return False


def try_api_cache(misp: PyMISP, ready: list) -> bool:
    """Attempt caching over the API. Only a site admin key can do this."""
    ok = True
    for record in ready:
        name, feed_id = record["name"], record["id"]
        log.info(f"Requesting cache over API for feed {feed_id}: {name}")
        try:
            response = misp.cache_feed(feed_id)
        except Exception as e:
            log.error(f"  request failed: {e}")
            ok = False
            continue

        if isinstance(response, dict) and response.get("errors"):
            log.error(f"  MISP rejected the request: {response['errors']}")
            log.error(f"  /feeds/cacheFeeds is site admin only. Run {HOST_COMMAND} on the host.")
            ok = False
            continue

        job_id = response.get("id") or response.get("job_id") if isinstance(response, dict) else None
        if job_id:
            ok = wait_for_job(misp, job_id, name) and ok
        else:
            log.info(f"  MISP said: {response}")

    return ok


def main(try_api: bool):
    misp = connect_misp()
    is_site_admin = describe_api_user(misp)

    feeds = misp.feeds()
    require_visible_feeds(misp, feeds)
    log.info(f"Feeds visible to this user: {len(feeds)}")

    ready, blocked = preflight(feeds)

    if not ready:
        log.error("No feed is in a state where caching would do anything.")
        sys.exit(1)

    if try_api:
        if not is_site_admin:
            log.warning("This key is not a site admin. The API attempt is expected to fail.")
        if not try_api_cache(misp, ready):
            log.error("API caching did not complete. Ingestion must run on the host.")
            log.error(f"  {HOST_COMMAND}")
            sys.exit(1)

    log.info(
        f"Preflight passed. {len(ready)} feed(s) ready, {len(blocked)} blocked."
    )
    if not try_api:
        log.info(f"Ingestion itself runs on the MISP host: {HOST_COMMAND}")


if __name__ == "__main__":
    main(try_api="--try-api" in sys.argv)
