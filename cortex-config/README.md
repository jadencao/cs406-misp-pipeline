# Cortex Enrichment Layer

Cortex runs analyzers against observables (IP addresses, domains, hashes,
URLs) and writes the results back into MISP as enrichment. MISP holds the
intelligence; Cortex is the component that goes and looks things up.

This directory holds the Cortex configuration used by
`docker-compose.cortex.yml` at the repository root.

## How it fits together

```
docker-compose.yml            MISP core, MariaDB, Valkey, MISP modules
docker-compose.cortex.yml     Cortex plus its Elasticsearch backend
```

The second file is an overlay. It adds services to the first rather than
replacing it, so both run in one Docker project and share one network.
Cortex reaches Elasticsearch as `elasticsearch:9200`, and MISP reaches
Cortex as `cortex:9001`, all on the internal network.

Cortex does not use Redis. Its job store is Elasticsearch.

## Prerequisite: raise vm.max_map_count on the host

Elasticsearch refuses to start unless the host allows enough memory map
areas. Ubuntu ships 65530 and Elasticsearch requires 262144. Without this
the container exits during boot and restarts in a loop.

Check the current value:

```bash
sysctl vm.max_map_count
```

Apply it for the current boot, then persist it:

```bash
sysctl -w vm.max_map_count=262144
echo 'vm.max_map_count=262144' > /etc/sysctl.d/99-elasticsearch.conf
```

Confirm it survives a reboot by reading it back after the next restart.

## Security note: the Docker socket

Cortex runs each analyzer as a short lived container, so
`docker-compose.cortex.yml` mounts `/var/run/docker.sock` into the Cortex
container. Anything able to reach that socket can start containers on the
host, which is equivalent to root access on the host.

Two mitigations are already in place:

1. Cortex is bound to `127.0.0.1:9001`. It is not published to the
   internet, so reaching it requires an existing shell on the host or an
   SSH tunnel.
2. Elasticsearch has no published port at all.

Accept this tradeoff deliberately. If Docker socket access is not
acceptable for a given deployment, Cortex can instead run analyzers as
local processes, which requires installing the analyzer catalogue inside
the Cortex image and changing `job.runners` in `application.conf`.

## Secrets

`application.conf` contains no literal secrets. The Play signing key is
read from `CORTEX_SECRET` in `.env`, which is gitignored.

Generate one:

```bash
openssl rand -hex 32
```

Add it to `.env` as `CORTEX_SECRET`. The stack refuses to start if it is
missing.

## Deploy

```bash
docker compose -f docker-compose.yml -f docker-compose.cortex.yml up -d
```

First start is slow. Elasticsearch needs roughly a minute before it reports
healthy, and Cortex waits for it.

## Verify

Do not trust the web interface alone. Check each layer.

```bash
# 1. Both new containers exist and are healthy
docker compose -f docker-compose.yml -f docker-compose.cortex.yml ps

# 2. Elasticsearch cluster is up (expect status green or yellow)
docker compose -f docker-compose.yml -f docker-compose.cortex.yml \
  exec elasticsearch curl -s localhost:9200/_cluster/health

# 3. Cortex answers
docker compose -f docker-compose.yml -f docker-compose.cortex.yml \
  exec cortex curl -s localhost:9001/api/status

# 4. Cortex is NOT reachable from outside the host
#    Run this from another machine. It must fail.
curl --max-time 8 http://<host>:9001/api/status

# 5. MISP did not regress
docker compose ps
```

A green banner in a web interface is not evidence. Read the state back from
the service that owns it.

## First login

Cortex ships with no account. Open a tunnel from your own machine:

```bash
ssh -L 9001:127.0.0.1:9001 <user>@<host>
```

Then open `http://localhost:9001` locally and create the administrator
account and an organization. Add analyzer API keys through that interface
so they are never typed into a terminal or a tracked file.

## Connecting MISP to Cortex

In MISP, as a site administrator:

`Administration` then `Server Settings and Maintenance` then `Plugin Settings`
then the `Cortex` section.

| Setting | Value |
|---------|-------|
| `Plugin.Cortex_services_enable` | `true` |
| `Plugin.Cortex_services_url` | `http://cortex` |
| `Plugin.Cortex_services_port` | `9001` |
| `Plugin.Cortex_authkey` | an API key created inside Cortex |

Confirm the change landed by checking the MISP audit log for a
`serverSettingsEdit` entry, not by trusting the page.

## Rate limits

Analyzer quotas are the practical constraint, not host memory. A
VirusTotal free tier key allows roughly 4 requests per minute and 500 per
day, shared with any other tool using the same key. Enrich events owned by
your own organization only. Running analyzers across an entire imported
feed will exhaust a daily quota in minutes and modifies intelligence your
organization did not produce.

Analyzers that require no API key are useful for testing the pipeline
end to end without spending quota.

## Rollback

```bash
docker compose -f docker-compose.yml -f docker-compose.cortex.yml \
  stop cortex elasticsearch

docker compose -f docker-compose.yml -f docker-compose.cortex.yml \
  rm -f cortex elasticsearch
```

The MISP stack is unaffected. Removing the named volume `cortex_es_data`
also discards Cortex job history. The analyzer working directory is a host
bind mount at `/tmp/cortex-jobs`, so clear that path separately if you want
it gone as well.
