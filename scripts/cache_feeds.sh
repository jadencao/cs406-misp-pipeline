#!/usr/bin/env bash
#
# cache_feeds.sh: server side feed ingestion for the MISP host
#
# Feed caching is site admin only. MISP returns 403 on /feeds/cacheFeeds to
# anyone else, so it cannot be driven by the Org Admin API key the pipeline
# uses. Rather than issue a site admin API key and hand the automation full
# rights, ingestion runs here, on the host, through MISP's own console.
#
# Run this ON the MISP host (or over ssh), not from a workstation.
#
# Usage:
#   ./scripts/cache_feeds.sh                 cache every feed
#   ./scripts/cache_feeds.sh 1               cache feed id 1
#
# The cake command MUST run as www-data. Running it as root rewrites
# app/Config/config.php to root:root 0600, which PHP can then no longer read,
# and every page silently 302s to the login screen. That cost us 25 minutes
# once already.

set -euo pipefail

CONTAINER="${MISP_CONTAINER:-cs406-misp-pipeline-misp-core-1}"
CAKE="/var/www/MISP/app/Console/cake"

# User id MISP runs the job as. Must be a site admin for feed caching.
# This is a local user id, not an API key, so nothing privileged leaves the host.
ADMIN_USER_ID="${MISP_ADMIN_USER_ID:-1}"

SCOPE="${1:-all}"

echo "Caching feed scope '${SCOPE}' as MISP user id ${ADMIN_USER_ID}"
echo "Container: ${CONTAINER}"

docker exec -u www-data "${CONTAINER}" "${CAKE}" Server cacheFeed "${ADMIN_USER_ID}" "${SCOPE}"

echo "Done. Verify from a workstation with: python scripts/ingest_feed.py"
