# Project Roadmap

Rough plan for our CS406 MISP project. This changes as we figure things out.

## Phase 1: Foundations (Weeks 1-2): COMPLETE

- [x] Read through the MISP training materials and docs
- [x] Get MISP running locally with Docker
- [x] Set up this repo with main and dev branches
- [x] Figure out project scope and the ORTSOC pilot idea

## Phase 2: Learning MISP (Weeks 3-4): COMPLETE

- [x] Write up notes on what the event fields mean (docs/event-fields.md)
- [x] Create and categorize our first MISP events
- [x] Add users and understand the different roles
- [x] Apply TLP tags and MITRE ATT&CK mappings
- [x] Enable a couple OSINT feeds (CIRCL, URLhaus, etc)

## Phase 3: Automation (Weeks 5-6): COMPLETE

- [x] Get the feed ingestion script working (scripts/ingest_feed.py)
- [x] Get the tagging script working (scripts/tag_events.py)
- [x] Get the IOC export script working (scripts/export_indicators.py)
- [x] Add the optional Cortex enrichment overlay (docker-compose.cortex.yml)

## Phase 4: Wrap Up (Weeks 7-8): IN PROGRESS

- [ ] Demo the whole thing end to end
- [ ] ORTSOC integration proposal
- [ ] Final writeup and presentation

## How we collaborate

We originally planned to run a shared MISP server in the cloud, but the free
tiers didn't work out. Instead we each run our own local MISP with Docker and
use this repo as the shared source of truth. Scripts, configs, and docs get
pushed here so either of us can pull and run the same setup.

Work happens on `dev` (or a feature branch), then gets merged into `main`
once it's tested.
