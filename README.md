# NetObs

NetObs is a self-hosted Linux tool for measuring reachability, latency, and disruptions from a single network vantage point. It runs DNS, TCP, TLS, and HTTP(S) probes, keeps their results in SQLite, and exposes the same measurements through a terminal CLI, a FastAPI REST API, and a responsive dashboard.

The built-in lab binds to loopback and exercises real DNS and HTTP traffic. A new installation makes no external measurements. Public targets require an exact operator-authorized origin and a conservative sampling interval.

## Quick start

Install Python 3.11 or newer and [uv 0.13.10](https://docs.astral.sh/uv/getting-started/installation/) on Linux. The system must provide SQLite 3.35+ with JSON functions and an OS trust store. The project lockfile covers Linux.

Run these commands from the project directory.

```sh
uv sync --locked
uv run --locked netobs serve --lab
```

Open [the local dashboard](http://127.0.0.1:8000). The first measurements appear within a few seconds. The lab includes a healthy endpoint, a working same-origin redirect, and an endpoint that deliberately returns HTTP 503. The dashboard displays the 503 in the disruption timeline and includes the HTTP observation in its evidence view.

Run a separate one-shot diagnostic and a monitored pass on a clean database when the dashboard is stopped.

```sh
uv run --locked netobs diagnose --lab --target 2
uv run --locked netobs monitor --lab --once
uv run --locked netobs report --hours 24
uv run --locked netobs export --format csv --output readings.csv
```

The default database is `data/netobs.sqlite3`. Pass `--db /path/to/netobs.sqlite3` before the subcommand or set `NETOBS_DATABASE` to select another file. Reports, target management, and exports can run while a monitor is active. Only one probe worker can own a database at a time.

## CLI

| Command | Use |
| --- | --- |
| `diagnose --target 1 --persist` | Probe a saved target and retain its measurement. Without `--persist`, print a one-off result. |
| `diagnose --url http://127.0.0.1:8765/` | Probe one authorized URL without creating a target. |
| `lab` | Start the lab DNS and HTTP services independently. |
| `monitor` | Sample enabled targets continuously. Use `--once` for one scheduled pass. |
| `serve` | Run the API, dashboard, and monitor together. Use `--no-monitor` when a separate worker owns the database. |
| `targets list --archived` | List target IDs with current and archived records. |
| `targets add "Local app" http://127.0.0.1:8080/ --interval 30` | Create an enabled target. Use `--paused` to create it disabled. |
| `targets update 4 --interval 60 --no-enabled` | Change a label or interval, or pause a target. |
| `targets archive 4` | Stop sampling a target and retain its measurements. |
| `report --target 1 --hours 6` | Summarize outcomes, per-protocol statistics, and interruption episodes. |
| `export --format json --limit 1000 --before 5001` | Export a descending ID page, excluding ID 5001 and newer. |

A diagnosis exits with code 0 when healthy or degraded, 1 when disrupted, and 2 on an invalid invocation or operational error. Continuous monitoring records failed measurements and keeps running. Machine-readable output goes to stdout and structured operational events go to stderr. An export written with `--output` uses a new owner-only file.

## Configuration and external monitoring

Copy [netobs.example.toml](netobs.example.toml) and provide it before a subcommand with `--config netobs.toml`, or set `NETOBS_CONFIG`. Configuration controls timeout, concurrent measurements, wire-operation rates, retention, target count, redirect depth, and anomaly baseline size. Each target has its own interval. HTTPS uses the system trust store by default. Set `ca_file` to a PEM trust bundle for a controlled private PKI.

Local target URLs may use loopback IP addresses, `localhost`, or names ending in `.netobs.test`. The local resolver is configured under `[primary_dns]` and defaults to the lab DNS service on port 53535. An optional `[reference_dns]` must use a separate loopback DNS endpoint.

For external measurements, put the exact scheme, hostname or public address, and custom port if applicable in `authorized_origins`. Hostname targets also need a numeric public DNS endpoint under `[external_dns]`. Configure `[external_reference_dns]` if you have authorization to compare against a separate resolver. For example, the following structure uses a reserved domain to illustrate the origin format. Replace it and the resolver address with services you are authorized to measure or query.

```toml
authorized_origins = ["https://measurement.example.org"]
external_min_interval = 300
external_requests_per_second = 1.0

[external_dns]
host = "9.9.9.9"
port = 53
```

Add each target through the dashboard, API, or CLI. The minimum external interval defaults to five minutes, and external operations are capped at one per second across a worker. Origin authorization covers probe requests and same-origin redirects. A DNS answer outside the authorized address scope is excluded, and cross-origin and query-bearing redirects are recorded without following them.

## REST API

The API describes its schemas at `GET /api/openapi.json`. Its endpoints share the CLI database and support UTC timestamps and cursor-based measurement pagination.

| Method and path | Result |
| --- | --- |
| `GET /api/health` | Process readiness |
| `GET /api/status` | Monitor and lab state |
| `GET /api/targets?archived=true` | Target registry |
| `POST /api/targets` | Create a target from `label`, `url`, `interval`, and `enabled` |
| `PUT /api/targets/{id}` | Set `label`, `interval`, and `enabled` |
| `DELETE /api/targets/{id}` | Archive a target |
| `GET /api/measurements?hours=24&limit=100` | Newest measurement IDs first, optionally filtered by `target_id` and `before` |
| `GET /api/summary?hours=24` | Outcome totals, protocol statistics, chart buckets, and up to 50 episodes |
| `GET /api/export/json` or `GET /api/export/csv` | Retained historical data filtered by optional `target_id`, `limit`, and `before` |

```sh
curl --fail 'http://127.0.0.1:8000/api/measurements?target_id=2&limit=5'
curl --fail -X POST http://127.0.0.1:8000/api/targets \
  -H 'Content-Type: application/json' -H 'X-NetObs-Request: 1' \
  -d '{"label":"Loopback test","url":"http://127.0.0.1:8765/","interval":30,"enabled":true}'
```

When `NETOBS_TOKEN` is set, send `Authorization: Bearer $NETOBS_TOKEN` for API requests other than health checks. The dashboard prompts for the token and keeps it in page memory. Non-loopback binds require a token. Keep NetObs local or put it behind an HTTPS reverse proxy, configure the public hostname through `allowed_hosts` or `NETOBS_ALLOWED_HOSTS`, and list the proxy's immediate peer IP in `trusted_proxy_ips` when relying on its forwarded scheme. Mutations require the custom request header and a matching browser origin when an Origin header is present.

## Docker Compose

Generate a token in your shell and start the lab dashboard.

```sh
export NETOBS_TOKEN="$(openssl rand -hex 32)"
docker compose up --build --wait
```

Open [the local dashboard](http://127.0.0.1:8000) and enter your token. Compose publishes only on the host loopback interface, runs the container as a non-root user, and stores measurements on the `measurements` volume. Set `NETOBS_PORT` to use a different host port. Use `docker compose down` to stop the instance and keep the volume.

For a standalone image, build with `docker build -t netobs .` and run with a private volume and the operator settings you need.

```sh
docker run --rm -p 127.0.0.1:8000:8000 -e NETOBS_TOKEN \
  -v netobs-data:/var/lib/netobs netobs serve --host 0.0.0.0 --lab
```

## Evidence and privacy

A measurement records a protocol result such as a DNS response, a TCP refusal, an invalid certificate, or an HTTP status. High confidence in an observation describes the recorded behavior. A hypothesis is a separate inference. Two separately timed HTTP 451 responses over validated TLS can produce a moderate-confidence policy-interference hypothesis. None of the rules confirms a censorship event or identifies who caused it. CDN, resolver, hosting, policy, and network differences can all affect these readings.

NetObs stores authorized target names and paths, response metadata, permitted DNS addresses, and aggregate statistics. It discards addresses outside the configured scope and omits response bodies, cookies, authorization headers, redirect destinations, and other raw headers. NetObs creates the database and named CLI exports with owner-only access. Keep the database, its WAL sidecars, volume, and exported data in private storage. The worker prunes historical rows after 90 days by default. Exports and backups follow the operator's own retention policy.

The [architecture and methodology](docs/architecture.md) explain protocol behavior, evidence thresholds, and the limits of a single vantage point.

## Architecture

[`src/netobs/probes.py`](src/netobs/probes.py) records protocol observations. [`src/netobs/service.py`](src/netobs/service.py) coordinates measurements, [`src/netobs/storage.py`](src/netobs/storage.py) persists them in SQLite, and [`src/netobs/analysis.py`](src/netobs/analysis.py) computes summaries. [`src/netobs/api.py`](src/netobs/api.py), [`src/netobs/cli.py`](src/netobs/cli.py), and [`src/netobs/static/`](src/netobs/static) provide the FastAPI, terminal, and web interfaces.

## Development

OpenSSL is required by the TLS test fixture. The browser test uses controlled loopback targets and can run with installed Chromium or Google Chrome.

```sh
uv sync --locked --all-groups
uv run --locked --all-groups playwright install chromium
uv run --locked --all-groups ruff check .
uv run --locked --all-groups ruff format --check .
uv run --locked --all-groups pytest --cov=netobs --cov-report=term-missing
uv build --wheel --python .venv/bin/python --no-build-isolation
```

Use `NETOBS_CHROME=/path/to/chrome` to select an existing Chromium executable. Use `pytest -m 'not browser'` for a backend-only run. CI covers Python 3.11 and 3.13 and runs a separate container smoke test. The project is available under the [MIT license](LICENSE).
