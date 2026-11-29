from collections.abc import Sequence
from datetime import datetime
from statistics import median
from typing import Literal

from .models import PROTOCOLS, Anomaly, Evidence, Finding, Measurement, Probe, Protocol


def finding(
    protocol: Protocol,
    code: str,
    detail: str,
    category: str,
    confidence: Literal["low", "moderate", "high"] = "high",
) -> Finding:
    return Finding(
        category=category,
        confidence=confidence,
        kind="observation",
        evidence=[Evidence(protocol=protocol, code=code, detail=detail)],
    )


def legal_response(probes: dict[Protocol, Probe]) -> bool:
    http = probes["http"]
    return (
        probes["tls"].status == "ok"
        and http.status_code == 451
        and all(redirect.followed for redirect in http.redirects)
    )


def classify(
    probes: dict[Protocol, Probe],
    previous: Sequence[Measurement],
    started_at: datetime,
    interval: int,
) -> list[Finding]:
    findings = []
    dns = probes["dns"]
    if dns.status == "failed":
        findings.append(
            finding(
                "dns", dns.code, "The primary resolver supplied no usable address.", "dns_failure"
            )
        )
    if dns.dns_comparison in {"different_response", "different_addresses"}:
        evidence = [
            Evidence(
                protocol="dns",
                code=item.code,
                detail=(
                    f"{item.resolver} {item.record}: {len(item.addresses)} recorded, "
                    f"{item.excluded_addresses} excluded addresses"
                ),
            )
            for item in dns.dns
        ]
        findings.append(
            Finding(
                category="dns_resolver_disagreement",
                confidence="high",
                kind="observation",
                evidence=evidence,
            )
        )
    if dns.code == "resolved_with_excluded_addresses":
        findings.append(
            finding(
                "dns",
                dns.code,
                "Some answers fell outside authorized address scope.",
                "dns_scope_mismatch",
            )
        )
    tcp = probes["tcp"]
    if tcp.status == "failed":
        category = {"timeout": "tcp_timeout", "refused": "tcp_refused"}.get(tcp.code, "tcp_failure")
        findings.append(
            Finding(
                category=category,
                confidence="high",
                kind="observation",
                evidence=[
                    Evidence(
                        protocol="tcp",
                        code=item.code,
                        detail=f"{item.family} connection attempt took {item.latency_ms:g} ms",
                    )
                    for item in tcp.attempts
                ],
            )
        )
    tls = probes["tls"]
    if tls.status == "failed":
        detail = (
            f"Certificate verification returned code {tls.certificate_error}."
            if (tls.certificate_error is not None)
            else "The TLS handshake did not complete."
        )
        findings.append(
            finding(
                "tls",
                tls.code,
                detail,
                "tls_certificate_failure" if tls.certificate_error is not None else "tls_failure",
            )
        )
    http = probes["http"]
    if http.status == "failed":
        if http.status_code == 451:
            category = "http_legal_restriction_signal"
        elif http.code.startswith("redirect"):
            category = "http_redirect"
        elif http.status_code is not None:
            category = "http_status_failure"
        else:
            category = "http_transport_failure"
        detail = (
            f"HTTP returned {http.status_code} ({http.code})."
            if http.status_code is not None
            else "No complete final HTTP response was received."
        )
        findings.append(finding("http", http.code, detail, category))
    if legal_response(probes) and previous and legal_response(previous[0].probes):
        separation = (started_at - previous[0].started_at).total_seconds()
        if interval * 0.8 <= separation <= max(interval * 3, 900):
            findings.append(
                Finding(
                    category="possible_policy_interference",
                    confidence="moderate",
                    kind="hypothesis",
                    evidence=[
                        Evidence(
                            protocol="http",
                            code="http_451",
                            detail="Two consecutive, separately timed samples returned HTTP 451.",
                        ),
                        Evidence(
                            protocol="tls",
                            code="certificate_valid",
                            detail="Both samples used HTTPS with successful certificate validation.",
                        ),
                    ],
                )
            )
    return findings


def successful_latency(probe: Probe) -> float | None:
    return probe.latency_ms if probe.status == "ok" else None


def detect_anomalies(
    probes: dict[Protocol, Probe],
    history: Sequence[Measurement],
) -> list[Anomaly]:
    anomalies = []
    features = []
    for protocol in PROTOCOLS:
        current = successful_latency(probes[protocol])
        if current is None:
            continue
        features.append(protocol)
        baseline = [
            latency
            for measurement in history
            if (latency := successful_latency(measurement.probes[protocol])) is not None
        ]
        if len(baseline) < 12:
            continue
        center = median(baseline)
        deviation = median(abs(value - center) for value in baseline)
        scale = max(1.4826 * deviation, 1.0, center * 0.05)
        score = (current - center) / scale
        if score >= 5:
            anomalies.append(
                Anomaly(
                    method="robust_z",
                    metric=f"{protocol}_latency_ms",
                    score=round(score, 4),
                    baseline_size=len(baseline),
                )
            )
    if features and not any(probe.status == "failed" for probe in probes.values()):
        samples = [
            row
            for measurement in history
            if measurement.probes["http"].status == "ok"
            and None
            not in (
                row := [successful_latency(measurement.probes[protocol]) for protocol in features]
            )
        ]
        if len(samples) >= 24 and len({tuple(sample) for sample in samples}) > 1:
            from sklearn.ensemble import IsolationForest

            forest = IsolationForest(
                n_estimators=64,
                contamination=0.05,
                random_state=42,
                n_jobs=1,
            ).fit(samples)
            current_sample = [[successful_latency(probes[protocol]) for protocol in features]]
            decision = float(forest.decision_function(current_sample)[0])
            if decision < 0:
                anomalies.append(
                    Anomaly(
                        method="isolation_forest",
                        metric="joint_latency",
                        score=round(-decision, 6),
                        baseline_size=len(samples),
                    )
                )
    return anomalies


def assess(
    probes: dict[Protocol, Probe],
    history: Sequence[Measurement],
    started_at: datetime,
    interval: int,
) -> Measurement:
    findings = classify(probes, history, started_at, interval)
    anomalies = detect_anomalies(probes, history)
    failed = any(
        probe.status == "failed"
        and probe.code
        not in {
            "redirect_out_of_scope",
            "redirect_query_omitted",
        }
        for probe in probes.values()
    )
    outcome = "disrupted" if failed else "degraded" if findings or anomalies else "healthy"
    return Measurement(
        started_at=started_at,
        outcome=outcome,
        probes=probes,
        findings=findings,
        anomalies=anomalies,
    )
