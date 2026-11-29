from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

Protocol = Literal["dns", "tcp", "tls", "http"]
Status = Literal["ok", "failed", "skipped"]
Confidence = Literal["low", "moderate", "high"]
Outcome = Literal["healthy", "degraded", "disrupted"]
DNSComparison = Literal[
    "unavailable", "matching", "different_addresses", "different_response", "inconclusive"
]
Label = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)]
PROTOCOLS: tuple[Protocol, ...] = ("dns", "tcp", "tls", "http")


def utc_now() -> datetime:
    return datetime.now(UTC)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class TargetInput(StrictModel):
    label: Label
    url: Annotated[str, StringConstraints(min_length=1, max_length=500)]
    interval: int = Field(default=30, ge=5, le=86400)
    enabled: bool = True


class TargetUpdate(StrictModel):
    label: Label
    interval: int = Field(ge=5, le=86400)
    enabled: bool


class Target(TargetInput):
    id: int
    external: bool
    archived: bool = False


class DNSAnswer(StrictModel):
    resolver: Literal["primary", "reference"]
    record: Literal["A", "AAAA"]
    code: str
    latency_ms: float
    addresses: list[str] = Field(default_factory=list)
    excluded_addresses: int = 0
    truncated: bool = False


class ConnectAttempt(StrictModel):
    family: Literal["IPv4", "IPv6"]
    code: str
    latency_ms: float


class Redirect(StrictModel):
    status: int
    scope: Literal["same_origin", "out_of_scope", "invalid", "query_omitted"]
    followed: bool = False


class Probe(StrictModel):
    status: Status
    code: str
    latency_ms: float | None = None
    dns: list[DNSAnswer] = Field(default_factory=list)
    dns_comparison: DNSComparison = "unavailable"
    attempts: list[ConnectAttempt] = Field(default_factory=list)
    tls_version: str | None = None
    certificate_expires_at: datetime | None = None
    certificate_error: int | None = None
    status_code: int | None = None
    redirects: list[Redirect] = Field(default_factory=list)


class Evidence(StrictModel):
    protocol: Protocol
    code: str
    detail: str


class Finding(StrictModel):
    category: str
    confidence: Confidence
    kind: Literal["observation", "hypothesis"]
    evidence: list[Evidence]


class Anomaly(StrictModel):
    method: Literal["robust_z", "isolation_forest"]
    metric: str
    score: float
    baseline_size: int


class Measurement(StrictModel):
    id: int | None = None
    target_id: int | None = None
    started_at: datetime
    outcome: Outcome
    probes: dict[Protocol, Probe]
    findings: list[Finding]
    anomalies: list[Anomaly] = Field(default_factory=list)


class ProtocolStats(StrictModel):
    protocol: Protocol
    status: Status
    count: int
    average_ms: float | None


class LatencyBucket(StrictModel):
    time: datetime
    protocol: Protocol
    average_ms: float


class Episode(StrictModel):
    target_id: int
    label: str
    started_at: datetime
    last_at: datetime
    samples: int
    disrupted: bool
    recovered_at: datetime | None


class Summary(StrictModel):
    since: datetime
    snapshot_at: datetime
    outcomes: dict[Outcome, int]
    protocols: list[ProtocolStats]
    series: list[LatencyBucket]
    episodes: list[Episode]
