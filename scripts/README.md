# scripts/

PyMISP automation for this project. Run these against a MISP instance
already up via `docker compose up -d` (see repo root README).

## First-time setup
1. `cp .env.example .env` from repo root, fill in `MISP_KEY`
   (MISP web UI -> Administration -> List Auth Keys -> Add authentication key)
2. `python -m venv venv && source venv/bin/activate`
3. `pip install -r requirements.txt`

Note: First-time Docker boot takes ~5 minutes as MISP initializes the database.
Access MISP at https://localhost:8443 once the healthcheck passes.

## Scripts
| Script | Runs from | What it does | Safe to re-run? |
|---|---|---|---|
| `create_first_event.py` | workstation | Creates one demo phishing event with 4 indicators | Yes: creates a new event each run, delete manually via UI |
| `ingest_feed.py` | workstation | Feed preflight and verification. Confirms feeds are visible, enabled and cacheable | Yes, read-only unless `--try-api` |
| `cache_feeds.sh` | MISP host | The ingestion itself. Caches feeds through MISP's console | Yes, idempotent |
| `tag_events.py` | workstation | Applies the TLP and ATT&CK tags declared in `configs/attack_mapping.json` | Yes, idempotent. Use `--dry-run` first |
| `export_indicators.py` | workstation | Exports our own published, actionable IOCs to CSV | Yes, read-only |

Run from repo root: `python scripts/create_first_event.py`

## Why ingestion is split in two

Feed caching is site admin only. MISP returns 403 on `/feeds/cacheFeeds` to any
other user, so the pipeline's Org Admin key cannot trigger it. Rather than issue
a site admin API key and give the automation full rights over the instance,
ingestion runs on the host through `cache_feeds.sh`, and `ingest_feed.py` is the
check that it is set up correctly and actually ran.

Two MISP behaviours to know about, both of which cost us time:

- A user who cannot see feeds gets an empty list, not a 403. `misp.feeds()`
  returning `[]` means either "no feeds" or "not allowed", and nothing in the
  response distinguishes them. `ingest_feed.py` now treats an empty list as a
  failure rather than looping over nothing and reporting success.
- Feed visibility is meant to open up for the org named in `MISP.host_org_id`,
  but `FeedsController::index` compares that setting to the session org id with
  `!==`, and the two are an int and a string. The comparison never matches, so
  setting `host_org_id` alone changes nothing. Use `lookup_visible` on the feed.

## Tagging rules

`configs/attack_mapping.json` is maintained by hand. Tags are never inferred
from event titles or attribute values. `tag_events.py` will only touch events
created by our own org, and refuses any tag MISP does not already know, because
naming an unknown tag creates a new free text tag instead of failing. Note that
`misp-galaxy:mitre-attack-pattern` is a namespace, not a tag. The real thing
looks like `misp-galaxy:mitre-attack-pattern="Phishing - T1566"`.

## Export rules

`export_indicators.py` ships only what is genuinely actionable: our own org's
events, published, `to_ids` set, warninglists enforced, duplicates collapsed.

Watch `to_ids` on enrichment output. Attributes inside objects created by Cortex
or VirusTotal modules arrive with `to_ids=True` by default, including passive
DNS neighbours and whole netblocks belonging to shared infrastructure. Those are
context, not indicators, and they must not reach a blocklist. Review the objects
on an event, not just its top level attributes, before publishing.
