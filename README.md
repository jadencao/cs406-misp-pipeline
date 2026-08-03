# CS406 MISP CTI Engineering Pipeline

A collaborative Cyber Threat Intelligence (CTI) engineering project built on the [MISP](https://www.misp-project.org/) platform. This repository provides a fully containerized MISP research environment and a structured PyMISP automation pipeline designed for student researchers and security analysts.

---

## Project Overview

This project engineers a structured intelligence pipeline using the MISP (Malware Information Sharing Platform) ecosystem. The goal is to demonstrate operational CTI workflows, from feed ingestion and taxonomy normalization to automated indicator export, in a reproducible and version-controlled environment.

**Core objectives:**
- Get a containerized MISP instance anyone can run locally in minutes
- Use standard taxonomies (MITRE ATT&CK, TLP) to organize threat data
- Write PyMISP scripts for feed ingestion and indicator export
- Put together a playbook for a possible ORTSOC integration

---

## Quickstart: Run MISP Locally in 5 Minutes

**Requirements:** [Docker Desktop](https://www.docker.com/products/docker-desktop/) installed and running

```bash
# 1. Clone the repo
git clone https://github.com/jadencao/cs406-misp-pipeline.git
cd cs406-misp-pipeline

# 2. Copy the environment template
cp .env.example .env

# 3. Set ADMIN_EMAIL and ADMIN_PASSWORD in .env
#    Both are required. There are no defaults.

# 4. Start the full MISP stack
docker compose up -d

# 5. Open MISP in your browser
open https://localhost:8443
```

**About the admin account:** `ADMIN_EMAIL` and `ADMIN_PASSWORD` are read on
first boot only. If either is missing, `docker compose up` stops and names
the variable it needs. This is deliberate: nothing here ships with a known
default account.

**About the URL:** the certificate is self signed, so your browser shows a
warning on the first visit. Accept it to continue. Use HTTPS on port 8443.
Port 8080 is bound to localhost for diagnostics only, because MISP sets its
session cookie with the Secure flag and browsers drop that cookie over
plain HTTP, which makes login over 8080 impossible.

---

## Repository Structure

```
cs406-misp-pipeline/
├── docker-compose.yml        # Full MISP stack definition
├── requirements.txt          # Python dependencies
├── .env.example              # Environment variable template (copy to .env)
├── configs/
│   └── misp_config.py        # PyMISP connection settings
├── scripts/
│   ├── ingest_feed.py        # Automated feed ingestion via PyMISP
│   ├── tag_events.py         # TLP + MITRE ATT&CK taxonomy tagging
│   └── export_indicators.py  # Export IOCs to CSV
├── feeds/
│   └── feed_sources.yaml     # Curated OSINT feed list
└── docs/
    ├── setup.md              # Detailed environment setup guide
    ├── event-fields.md       # Notes on what MISP event fields mean
    └── roadmap.md            # Project timeline and milestones
```

---

## Project Roadmap

| Phase | Weeks | Focus | Status |
|-------|-------|-------|--------|
| 1: Foundations | 1-2 | Environment setup, containerized MISP deployment | Complete |
| 2: CTI Engineering | 3-4 | Taxonomy implementation, feed normalization | In progress |
| 3: Automation | 5-6 | PyMISP ingestion and export pipelines | Planned |
| 4: Synthesis | 7-8 | ORTSOC integration, final playbook | Planned |

See [docs/roadmap.md](docs/roadmap.md) for the full milestone breakdown.

---

## Contributing

This is a two person class project, but if you find something broken feel free to open an issue.

**Contributors:**
- Jaden Cao, Oregon State University
- Young, Oregon State University

---

## Tech Stack

| Component | Technology |
|-----------|------------|
| Threat Intel Platform | MISP v2.5 |
| Containerization | Docker + Docker Compose |
| Automation | Python 3 + PyMISP |
| Data Standards | MITRE ATT&CK, TLP, STIX 2.1 |
| Version Control | Git / GitHub |

---

## License

MIT License. See [LICENSE](LICENSE) for details.
