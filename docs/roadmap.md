# Project Roadmap

Timeline and milestone breakdown for the CS406 MISP CTI Engineering Pipeline.

---

## Phase 1: Foundations (Weeks 1-2): COMPLETE

- [x] Audit MISP training materials and official documentation
- [x] Deploy containerized MISP instance via Docker
- [x] Establish version-controlled project repository
- [x] Define project scope and ORTSOC pilot direction

## Phase 2: CTI Engineering (Weeks 3-4): IN PROGRESS

- [ ] Create and categorize first MISP events
- [ ] Apply TLP taxonomy tags to all events
- [ ] Map events to MITRE ATT&CK galaxy clusters
- [ ] Enable and validate OSINT feeds (URLhaus, CIRCL, MalwareBazaar, Feodo Tracker)
- [ ] Document taxonomy conventions in the playbook

## Phase 3: Automation (Weeks 5-6): PLANNED

- [ ] Deploy shared cloud MISP instance for team collaboration
- [ ] Build automated feed ingestion pipeline (`scripts/ingest_feed.py`)
- [ ] Build automated tagging pipeline (`scripts/tag_events.py`)
- [ ] Build IOC export pipeline (`scripts/export_indicators.py`)
- [ ] Add scheduled execution (cron) for the full pipeline

## Phase 4: Synthesis (Weeks 7-8): PLANNED

- [ ] End-to-end pipeline demonstration: feed to normalized event to export
- [ ] ORTSOC integration proposal and technical handoff
- [ ] Final CTI playbook documentation
- [ ] Project presentation and retrospective

---

## Branch Strategy

| Branch | Purpose |
|--------|---------|
| `main` | Stable, working code only. Protected. |
| `dev` | Integration branch. Features merge here first. |
| `feature/*` | One branch per feature (e.g. `feature/feed-ingestion`) |
| `fix/*` | Bug fixes (e.g. `fix/redis-timeout`) |

**Workflow:** create a `feature/*` branch from `dev`, open a pull request into `dev`, and merge `dev` into `main` at the end of each phase.

---

## Milestone Schedule

| Milestone | Target | Deliverable |
|-----------|--------|-------------|
| M1: Local environment reproducible | End of Week 2 | Any contributor can clone and run MISP locally |
| M2: Structured events with taxonomy | End of Week 4 | Tagged, categorized events with feed data |
| M3: Automation pipeline operational | End of Week 6 | Scripts run end-to-end against live instance |
| M4: Final playbook delivered | End of Week 8 | Complete documentation and ORTSOC handoff |
