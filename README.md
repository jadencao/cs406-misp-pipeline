# CS406 MISP CTI Engineering Pipeline

A collaborative Cyber Threat Intelligence (CTI) engineering project built on the [MISP](https://www.misp-project.org/) platform. This repository provides a fully containerized MISP research environment and a structured PyMISP automation pipeline designed for student researchers and security analysts.

---

## Project Overview

This project engineers a structured intelligence pipeline using the MISP (Malware Information Sharing Platform) ecosystem. The goal is to demonstrate operational CTI workflows, from feed ingestion and taxonomy normalization to automated indicator export, in a reproducible and version-controlled environment.

**Core objectives:**
- Deploy a containerized MISP instance anyone can run locally in minutes
- Implement standard taxonomies (MITRE ATT&CK, TLP) to normalize threat data
- Build automated PyMISP pipelines for feed ingestion and defensive export
- Maintain a professional-grade technical playbook for ORTSOC integration

---

## Quickstart: Run MISP Locally in 5 Minutes

**Requirements:** [Docker Desktop](https://www.docker.com/products/docker-desktop/) installed and running

```bash
# 1. Clone the repo
git clone https://github.com/jadencao/cs406-misp-pipeline.git
cd cs406-misp-pipeline

# 2. Copy the environment template
cp .env.example .env

# 3. Start the full MISP stack
docker compose up -d

# 4. Open MISP in your browser
open http://localhost:8080
```

Default login:
```
Email:    admin@admin.test
Password: admin
```
> Change the admin password immediately after first login.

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
    ├── roadmap.md            # Project timeline and milestones
    └── contributing.md       # How to contribute to this project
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

Pull requests are welcome. For major changes, open an issue first to discuss what you would like to change.

See [docs/contributing.md](docs/contributing.md) for full contribution guidelines.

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
