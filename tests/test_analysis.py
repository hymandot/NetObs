from datetime import timedelta

import pytest

from netobs.analysis import assess, classify, detect_anomalies
from netobs.models import ConnectAttempt, DNSAnswer, Probe, utc_now


def healthy(latency: float = 10.0):
    return {
        "dns": Probe(status="ok", code="resolved", latency_ms=latency),
        "tcp": Probe(status="ok", code="connected", latency_ms=latency),
        "tls": Probe(status="ok", code="certificate_valid", latency_ms=latency),
        "http": Probe(status="ok", code="response_ok", latency_ms=latency, status_code=200),
    }


@pytest.mark.parametrize(
    ("code", "category"),
    [
        ("refused", "tcp_refused"),
        ("timeout", "tcp_timeout"),
        ("reset", "tcp_failure"),
    ],
)
def test_connectivity_observation_is_never_attribution(code, category):
    probes = healthy()
    probes["tcp"] = Probe(
        status="failed",
        code=code,
        attempts=[
            ConnectAttempt(family="IPv4", code=code, latency_ms=5),
        ],
    )
    probes["tls"] = Probe(status="skipped", code="tcp_dependency")
    probes["http"] = Probe(status="skipped", code="tcp_dependency")
    sample = assess(probes, [], utc_now(), 30)
    assert sample.outcome == "disrupted"
    assert [finding.category for finding in sample.findings] == [category]
    assert sample.findings[0].kind == "observation"
    assert sample.findings[0].confidence == "high"


def test_dns_disagreement_is_degradation_with_neutral_evidence():
    probes = healthy()
    probes["dns"].dns_comparison = "different_addresses"
    probes["dns"].dns = [
        DNSAnswer(
            resolver="primary", record="A", code="NOERROR", latency_ms=1, addresses=["127.0.0.1"]
        ),
        DNSAnswer(
            resolver="reference", record="A", code="NOERROR", latency_ms=1, addresses=["127.0.0.2"]
        ),
    ]
    sample = assess(probes, [], utc_now(), 30)
    assert sample.outcome == "degraded"
    assert sample.findings[0].category == "dns_resolver_disagreement"
    assert len(sample.findings[0].evidence) == 2
    assert all(finding.kind != "hypothesis" for finding in sample.findings)


def test_legal_signal_needs_separate_authenticated_observations():
    moment = utc_now()
    probes = healthy()
    probes["http"] = Probe(status="failed", code="http_4xx", status_code=451)
    recent = assess(probes, [], moment - timedelta(seconds=5), 30)
    previous = assess(probes, [], moment - timedelta(seconds=38), 30)
    assert len(classify(probes, [], moment, 30)) == 1
    assert len(classify(probes, [recent], moment, 30)) == 1
    findings = classify(probes, [previous], moment, 30)
    assert len(findings) == 2
    assert findings[-1].kind == "hypothesis"
    assert findings[-1].confidence == "moderate"
    assert len(findings[-1].evidence) == 2
    probes["tls"] = Probe(status="skipped", code="plain_http")
    assert len(classify(probes, [previous], moment, 30)) == 1


def test_statistical_and_isolation_forest_scores_are_repeatable():
    moment = utc_now()
    history = [
        assess(healthy(500 if index == 0 else 5 + index / 10), [], moment, 30)
        for index in range(40)
    ]
    assert detect_anomalies(healthy(10), history[:10]) == []
    current = healthy(900)
    anomalies = detect_anomalies(current, history)
    assert anomalies == detect_anomalies(current, history)
    assert any(entry.method == "robust_z" and entry.baseline_size == 40 for entry in anomalies)
    assert any(entry.method == "isolation_forest" and entry.score > 0 for entry in anomalies)
    assert assess(current, history, moment, 30).outcome == "degraded"
