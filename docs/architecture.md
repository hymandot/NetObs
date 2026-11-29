# NetObs architecture and measurement methodology

## Components

```mermaid
flowchart LR
    CLI[CLI] --> Service[Observatory service]
    UI[Dashboard] --> API[FastAPI]
    API --> Service
    Service --> Scheduler[Async scheduler]
    Service --> Store[SQLite]
    Scheduler --> Policy[Authorization and rate gate]
    Policy --> DNS[DNS]
    DNS --> TCP[TCP]
    TCP --> TLS[TLS for HTTPS]
    TCP --> HTTP[HTTP response]
    TLS --> HTTP
    DNS --> Analysis[Rules and anomaly detection]
    TCP --> Analysis
    TLS --> Analysis
    HTTP --> Analysis
    Store --> Analysis
    Analysis --> Store
```

The package lives under `src/netobs`. Typed records in `models.py` are shared by the API, probe engine, storage, and serializers. `settings.py` constrains origins, addresses, and operator settings. `probes.py` implements bounded measurements and accepts an injected connection dependency. `service.py` schedules measurements and coordinates persistence. The service can receive an alternate store or probe factory for controlled testing.

The SQLite schema separates targets from append-only measurements, indexes target and time, and keeps versioned schema metadata. Writes use short transactions and WAL mode allows readers alongside the sampling process. Report queries use one read transaction to keep outcome totals, chart buckets, protocol statistics, and episodes consistent within a snapshot. Target URLs are immutable because a changed endpoint needs its own baseline. Archiving preserves the original target ID and timeline.

## Probe semantics

| Measurement | Procedure |
| --- | --- |
| DNS | Query absolute names for A and AAAA. Retry a truncated UDP reply over TCP. Record response codes, bounded answer sets, and times per resolver and record type. Compare like record types and report response-code or address-set differences. Timeouts, errors, or oversized answer sets can make a comparison inconclusive. The aggregate is the maximum primary query latency. IP literals and the special loopback name `localhost` skip DNS. |
| TCP | Try at most two authorized primary results per address family, recording latency and result for each attempt. Errors distinguish refusal, timeout, reset, and unreachable conditions. A successful connection pins the numeric transport address for the remaining stages. |
| TLS | For HTTPS, use the original hostname for certificate verification and SNI where applicable. Record negotiated TLS version and certificate expiry if validation succeeds, or the failure and verification code if validation fails. The probe uses the configured trust store and never retries with verification disabled. |
| HTTP(S) | Send an HTTP/1.1 GET with the original authority. Measure from connection start to final response headers, including the HTTPS handshake for the request. Each followed redirect adds its measured header time. Treat 2xx as successful, analyze final status classes, and record up to the configured number of followed redirects. A 16 KiB read limit bounds header processing. The collector retains response metadata, not bodies. |

A timeout applies per wire operation: a DNS query, TCP connection, TLS handshake, or HTTP response attempt. Rate-gate waiting does not count as probe latency. A failed prerequisite yields explicit skipped states, so an unreachable TCP service does not inflate TLS or HTTP failure counts. Peer address filtering occurs before any TCP connection. Reference DNS supplies comparative evidence and does not select the connection address.

Direct DNS allows measurement of a specific resolver path. This is a stub measurement of the configured resolvers, and it does not infer encrypted DNS behavior or validate DNSSEC. HTTP/2, HTTP/3, browser rendering, application authentication, and body-based blockpage matching are outside the current measurement model.

## Scheduling and storage

One Linux file lease per SQLite database prevents two local workers from duplicating traffic. The monitor uses a monotonic clock, a bounded count of in-flight target tasks, and an operation gate shared across those tasks. Target intervals in continuous mode run from the end of the previous job. A persistent timestamp for each external URL protects its interval across restarts, including direct diagnostic runs. An external origin needs operator approval even if its target already exists in the database. Rate limits are per database worker and need separate coordination if a deployment runs multiple vantage points.

The persistent timestamp is UTC and the recorded measurement time is UTC. Durations come from the monotonic clock. Pages are sorted by database ID and `before` is an exclusive cursor. Export JSON and CSV carry complete probe fields. CSV duplicates frequently used summary fields as columns and encodes structured probe, finding, and anomaly fields as JSON cells. The UI exports up to 1,000 retained rows for the selected target filter. The CLI and REST API support further cursor pages.

A disruption episode groups successive degraded or disrupted samples for one target within the requested window. A later healthy sample supplies the observed recovery time. Missing data and waiting intervals do not prove downtime, and the report does not calculate between-sample availability. Chart points contain mean successful latency per protocol in epoch-aligned buckets. Success rates use attempted checks as the denominator and report skipped checks separately.

## Evidence and confidence

| Outcome | Criteria |
| --- | --- |
| Healthy | Required checks succeeded and no rule or historical detector raised a warning. |
| Degraded | A DNS mismatch, an unfollowed out-of-scope or query-bearing redirect, or a latency anomaly was recorded without a required reachability failure. |
| Disrupted | An applicable protocol check failed, including DNS or TCP failure, invalid TLS, a failed HTTP request, or an unsuccessful final status. |

Rules produce evidence tied to protocol codes. Observations can report, for example, a TCP refusal, a certificate validation error, or resolver disagreement at high confidence in that observed behavior. They do not assign an actor or cause. A single HTTP 451 is an observed legal-restriction signal. Two consecutive HTTP 451 measurements separated by a configured sampling interval and both observed with authenticated HTTPS can support a moderate-confidence policy-interference hypothesis. The eligible spacing is 0.8× the current target interval through the larger of three intervals or 15 minutes. Replay of a single sample and a plain HTTP response are insufficient. Independent vantage points and documentary evidence are needed for causal attribution. [RFC 7725](https://www.rfc-editor.org/rfc/rfc7725)

## Historical detectors

The baseline uses at most 64 recent readings per target by default. The statistical detector checks successful per-protocol timings after at least 12 comparable observations. It computes a one-sided robust z-score from the median and the median absolute deviation. A scale floor of 1 ms or 5% of the median keeps a nearly flat baseline from treating tiny changes as outliers. A score of 5 or greater is recorded.

The scikit-learn Isolation Forest fits only when at least 24 complete, comparable successful vectors are available. It uses the protocols present in the current sample, 64 trees, fixed seed 42, and 5% contamination on the training window. A negative decision function records its magnitude as an outlier score. A slow but otherwise successful service can therefore be marked degraded. Scores reflect deviation from the available local history and are neither probabilities nor evidence of interference. [Isolation Forest reference](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html)

For research use, retain the configuration, the software version, the UTC observation window, and a separately controlled description of the vantage point and resolver choice. Treat timeouts, comparisons, clock changes, and short baselines as limits on interpretation. Use SQLite's backup mechanism for a consistent snapshot of a running WAL-mode store.
