# MISP & Cortex Threat Intelligence Automation

A Cyber Threat Intelligence project built on [MISP](https://www.misp-project.org/) and [Cortex](https://thehive-project.org/).
This repo holds a containerized MISP environment and a set of PyMISP scripts for
feed ingestion, taxonomy tagging, Cortex automated enrichment, and indicator export.

---

## Project Overview

MISP (Malware Information Sharing Platform) is where the intelligence lives. This
project wires it into a workflow we can repeat: pull indicators from OSINT feeds,
tag them with standard taxonomies, optionally enrich them through Cortex, and
export what comes out. Everything runs in Docker and everything is tracked in git,
so the environment is reproducible on any system.

**Core objectives:**
- Get a containerized MISP instance anyone can run locally in minutes
- Use standard taxonomies (MITRE ATT&CK, TLP) to organize threat data
- Write PyMISP scripts for feed ingestion and indicator export
- Add optional Cortex enrichment so observables can be looked up automatically
- Put together a playbook for a possible ORTSOC integration

---

## Quickstart

**Requirements:** [Docker Desktop](https://www.docker.com/products/docker-desktop/) installed and running

```bash
# 1. Clone the repo
git clone https://github.com/jadencao/Misp-Cortex-Threat-Intel.git
cd Misp-Cortex-Threat-Intel

# 2. Copy the environment template
cp .env.example .env

# 3. Set ADMIN_EMAIL and ADMIN_PASSWORD in .env
#    Both are required. There are no defaults.

# 4. Start the MISP stack
docker compose up -d

# 5. Open MISP in your browser
open https://localhost:8443
```

First boot takes about five minutes while MISP builds its database. Wait for the
healthcheck to pass before trying to log in.

**About the admin account:** `ADMIN_EMAIL` and `ADMIN_PASSWORD` are read on
first boot only. If either is missing, `docker compose up` stops and names
the variable it needs. This is deliberate: nothing here ships with a known
default account.

**About the URL:** the certificate is self signed, so your browser shows a
warning on the first visit. Accept it to continue. Use HTTPS on port 8443.
Port 8080 is bound to localhost for diagnostics only, because MISP sets its
session cookie with the Secure flag and browsers drop that cookie over
plain HTTP, which makes login over 8080 impossible.

### Optional: start Cortex too

Cortex runs analyzers against observables (IPs, domains, hashes, URLs) and writes
the results back into MISP. It is opt in. The base stack does not need it.

```bash
# 1. Generate a signing key and add it to .env as CORTEX_SECRET
openssl rand -hex 32

# 2. Start MISP and Cortex together
docker compose -f docker-compose.yml -f docker-compose.cortex.yml up -d
```

Both `-f` flags are required. `docker-compose.cortex.yml` is an overlay that adds
Cortex and its Elasticsearch backend to the services in `docker-compose.yml`, and
it cannot start on its own.

One host prerequisite before the first run: Elasticsearch will not boot until
`vm.max_map_count` is raised to 262144. Ubuntu ships 65530. See
[cortex-config/README.md](cortex-config/README.md) for that step, the Docker
socket tradeoff, and how to roll the whole layer back.

---

## Reaching Cortex

Cortex is bound to `127.0.0.1:9001` on purpose. It stores analyzer API keys and
ships with no account until you create one, so it is not published to the
internet. Elasticsearch has no published port at all.

If the stack is running on a remote host, open a tunnel from your own machine:

```bash
ssh -L 9001:127.0.0.1:9001 <user>@<host>
```

Then open `http://localhost:9001` in your browser. If you are running everything
on your own laptop, that URL works directly and you can skip the tunnel.

The first visit asks you to create the administrator account and an organization.
Add analyzer API keys through that page so they never get typed into a terminal
or written into a tracked file.

To point MISP at Cortex, go to `Administration`, then
`Server Settings and Maintenance`, then `Plugin Settings`, then the `Cortex`
section. The values are listed in [cortex-config/README.md](cortex-config/README.md).

---

## Repository Structure

```
Misp-Cortex-Threat-Intel/
├── docker-compose.yml           # MISP stack: core, MariaDB, Valkey, modules
├── docker-compose.cortex.yml    # Optional Cortex and Elasticsearch overlay
├── requirements.txt             # Python dependencies
├── .env.example                 # Environment variable template (copy to .env)
├── configs/
│   └── misp_config.py           # PyMISP connection settings
├── cortex-config/
│   ├── application.conf         # Cortex settings, secrets read from .env
│   └── README.md                # Cortex deploy, verify, and rollback guide
├── scripts/
│   ├── README.md                # How to run the scripts
│   ├── create_first_event.py    # Creates one demo phishing event
│   ├── ingest_feed.py           # Automated feed ingestion via PyMISP
│   ├── tag_events.py            # TLP + MITRE ATT&CK taxonomy tagging
│   └── export_indicators.py     # Export IOCs to CSV
├── feeds/
│   └── feed_sources.yaml        # Curated OSINT feed list
└── docs/
    ├── setup.md                 # Detailed environment setup guide
    ├── event-fields.md          # Notes on what MISP event fields mean
    └── roadmap.md               # Project timeline and milestones
```

---

## Project Roadmap

| Phase | Weeks | Focus | Status |
|-------|-------|-------|--------|
| 1: Foundations | 1-2 | Environment setup, containerized MISP deployment | Complete |
| 2: CTI Engineering | 3-4 | Taxonomy implementation, feed normalization | Complete |
| 3: Automation | 5-6 | PyMISP ingestion and export pipelines | Complete |
| 4: Synthesis | 7-8 | ORTSOC integration, final playbook | In progress |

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
| Enrichment | Cortex 4.0.0 with Elasticsearch 7.17 |
| Containerization | Docker + Docker Compose |
| Automation | Python 3 + PyMISP |
| Data Standards | MITRE ATT&CK, TLP, STIX 2.1 |
| Version Control | Git / GitHub |

---

## License

MIT License. See [LICENSE](LICENSE) for details.
