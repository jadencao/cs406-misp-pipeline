# Setup Guide

This guide walks through setting up the CS406 MISP pipeline from scratch on any machine.

## Prerequisites

- [Docker Desktop](https://www.docker.com/products/docker-desktop/) installed and running
- Python 3.9+
- Git

## Step 1: Clone the Repository

```bash
git clone https://github.com/jadencao/Misp-Cortex-Threat-Intel.git
cd Misp-Cortex-Threat-Intel
```

## Step 2: Configure Environment

```bash
cp .env.example .env
```

Open `.env` and fill in your values. The only required field to start is `MISP_URL`. Leave `MISP_KEY` blank until after MISP is running and you generate an API key.

## Step 3: Start MISP

```bash
docker compose up -d
```

This pulls all required images and starts:
- MISP core application
- MariaDB database
- Redis cache
- MISP modules

First startup takes 5-10 minutes. Monitor with:
```bash
docker compose logs -f misp-core
```

Wait until you see `MISP is ready`.

## Step 4: Log Into MISP

Open your browser and go to:
```
https://localhost:8443
```

The certificate is self signed, so accept the browser warning on the first
visit.

Do not use `http://localhost:8080`. That port is bound to the loopback
interface for diagnostics only, and login over it can never succeed: MISP
sets its session cookie with the Secure flag, browsers refuse to store that
cookie over plain HTTP, and the login form then fails CSRF validation.

Login with the `ADMIN_EMAIL` and `ADMIN_PASSWORD` you set in `.env` before
the first start. If you skipped that step, `docker compose up` will have
stopped and told you which variable is missing. There is no default account.

## Step 5: Get Your API Key

1. In MISP: go to **Administration → Auth Keys**
2. Click **Add authentication key**
3. Copy the key
4. Paste it into your `.env` file as `MISP_KEY`

## Step 6: Install Python Dependencies

```bash
pip install pymisp python-dotenv
```

## Step 7: Run the Scripts

```bash
# Ingest enabled feeds
python scripts/ingest_feed.py

# Tag recent events with TLP + MITRE ATT&CK
python scripts/tag_events.py

# Export indicators to CSV
python scripts/export_indicators.py
```

## Stopping MISP

```bash
docker compose down
```

Your data is preserved in Docker volumes, so it will be there when you start again.

## Troubleshooting

**MISP page won't load:**
```bash
docker compose ps        # check all containers are running
docker compose logs misp-core | tail -20
```

**API connection refused:**
- Make sure MISP is fully started before running scripts
- Verify `MISP_KEY` in your `.env` matches what's in MISP → Auth Keys
