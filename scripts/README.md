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
| Script | What it does | Safe to re-run? |
|---|---|---|
| `create_first_event.py` | Creates one demo phishing event with 4 indicators | Yes: creates a new event each run, delete manually via UI |
| `ingest_feed.py` | Pulls indicators from configured OSINT feeds | Check script header |
| `tag_events.py` | Applies TLP/MITRE taxonomy tags | Check script header |
| `export_indicators.py` | Dumps IOCs to CSV | Yes, read-only |

Run from repo root: `python scripts/create_first_event.py`
