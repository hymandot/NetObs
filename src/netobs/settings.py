import ipaddress
import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Self
from urllib.parse import urlsplit, urlunsplit

from pydantic import Field, SecretStr, field_validator, model_validator

from .models import StrictModel, TargetInput

HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
BAD_URL = re.compile(r"[\x00-\x20\x7f-\uffff\\]")
LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "::1")


def address(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def permitted_ip(value: str, external: bool) -> bool:
    ip = address(value)
    if ip is None or "%" in value:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif ip.sixtofour or ip.teredo or ip in ipaddress.ip_network("64:ff9b::/96"):
            return False
    return (
        (ip.is_global and not ip.is_multicast and not ip.is_reserved)
        if external
        else ip.is_loopback
    )


@dataclass(frozen=True)
class Endpoint:
    scheme: str
    host: str
    port: int
    path: str

    @property
    def authority(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        default = 443 if self.scheme == "https" else 80
        return host if self.port == default else f"{host}:{self.port}"

    @property
    def origin(self) -> str:
        return f"{self.scheme}://{self.authority}"

    @property
    def url(self) -> str:
        return urlunsplit((self.scheme, self.authority, self.path, "", ""))


def parse_endpoint(url: str) -> Endpoint:
    if BAD_URL.search(url) or "?" in url or "#" in url:
        raise ValueError("use an ASCII HTTP(S) URL without query strings, fragments or whitespace")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise ValueError("URL contains an invalid hostname or port") from None
    host = (parts.hostname or "").rstrip(".").lower()
    ip = address(host)
    if (
        parts.scheme not in {"http", "https"}
        or not host
        or parts.username is not None
        or "%" in host
        or len(host) > 253
        or (ip is None and not all(HOST_LABEL.fullmatch(label) for label in host.split(".")))
    ):
        raise ValueError("use an HTTP(S) URL with a valid hostname and no credentials")
    if port == 0:
        raise ValueError("port must be between 1 and 65535")
    return Endpoint(
        parts.scheme, host, port or (443 if parts.scheme == "https" else 80), parts.path or "/"
    )


class Resolver(StrictModel):
    host: str
    port: int = Field(default=53, ge=1, le=65535)

    @field_validator("host")
    @classmethod
    def numeric_address(cls, value: str) -> str:
        if address(value) is None or "%" in value:
            raise ValueError("resolver must have an IP address without a scope ID")
        return value


class Settings(StrictModel):
    database: Path = Path("data/netobs.sqlite3")
    timeout: float = Field(default=3, ge=0.05, le=30)
    concurrency: int = Field(default=4, ge=1, le=16)
    requests_per_second: float = Field(default=5, ge=0.1, le=20)
    external_requests_per_second: float = Field(default=1, ge=0.05, le=1)
    external_min_interval: int = Field(default=300, ge=60, le=86400)
    retention_days: int = Field(default=90, ge=1, le=3650)
    max_targets: int = Field(default=50, ge=1, le=500)
    redirect_limit: int = Field(default=3, ge=0, le=5)
    baseline_size: int = Field(default=64, ge=24, le=256)
    primary_dns: Resolver = Field(default_factory=lambda: Resolver(host="127.0.0.1", port=53535))
    reference_dns: Resolver | None = None
    external_dns: Resolver | None = None
    external_reference_dns: Resolver | None = None
    authorized_origins: list[str] = Field(default_factory=list)
    allowed_hosts: list[str] = Field(default_factory=lambda: ["localhost", "127.0.0.1", "[::1]"])
    trusted_proxy_ips: list[str] = Field(default_factory=list)
    api_token: SecretStr | None = None
    ca_file: Path | None = None

    @model_validator(mode="after")
    def validate_policy(self) -> Self:
        for resolver in (self.primary_dns, self.reference_dns):
            if resolver and not permitted_ip(resolver.host, external=False):
                raise ValueError("local DNS resolvers must use loopback addresses")
        for resolver in (self.external_dns, self.external_reference_dns):
            if resolver and not permitted_ip(resolver.host, external=True):
                raise ValueError("external DNS resolvers must use public unicast addresses")
        if self.external_reference_dns and not self.external_dns:
            raise ValueError("an external reference requires an external primary resolver")
        for primary, reference in (
            (self.primary_dns, self.reference_dns),
            (self.external_dns, self.external_reference_dns),
        ):
            if (
                primary
                and reference
                and address(primary.host) == address(reference.host)
                and primary.port == reference.port
            ):
                raise ValueError("primary and reference resolvers must be different endpoints")
        normalized = []
        for origin in self.authorized_origins:
            endpoint = parse_endpoint(origin)
            if endpoint.path != "/" or (
                address(endpoint.host) and not permitted_ip(endpoint.host, True)
            ):
                raise ValueError("authorized origins must be public HTTP(S) origins without paths")
            if not address(endpoint.host) and self.external_dns is None:
                raise ValueError(
                    "external hostname targets require an explicit external_dns resolver"
                )
            normalized.append(endpoint.origin)
        self.authorized_origins = normalized
        if not self.allowed_hosts or any("*" in host for host in self.allowed_hosts):
            raise ValueError("allowed_hosts requires explicit host names")
        if any(address(ip) is None or "%" in ip for ip in self.trusted_proxy_ips):
            raise ValueError("trusted_proxy_ips must contain individual IP addresses")
        if self.api_token and not re.fullmatch(r"[!-~]{32,256}", self.api_token.get_secret_value()):
            raise ValueError("the API token must contain 32 to 256 visible ASCII characters")
        return self

    def authorize(self, target: TargetInput) -> tuple[Endpoint, bool]:
        endpoint = parse_endpoint(target.url)
        if permitted_ip(endpoint.host, False) or (
            endpoint.host == "localhost" or endpoint.host.endswith(".netobs.test")
        ):
            return endpoint, False
        if endpoint.origin not in self.authorized_origins:
            raise ValueError("target origin requires explicit operator authorization")
        if target.interval < self.external_min_interval:
            raise ValueError(
                f"external targets require an interval of at least {self.external_min_interval}s"
            )
        return endpoint, True


DEFAULT_TARGETS = (
    TargetInput(label="Lab Web", url="http://web.netobs.test:8765/"),
    TargetInput(label="Lab Redirect", url="http://redirect.netobs.test:8765/redirect"),
    TargetInput(label="Lab Service", url="http://service.netobs.test:8765/service"),
)


def load_settings(path: Path | None = None, database: Path | None = None) -> Settings:
    location = path or (
        Path(os.environ["NETOBS_CONFIG"]) if "NETOBS_CONFIG" in os.environ else None
    )
    values = {}
    if location:
        with location.open("rb") as config:
            values = tomllib.load(config)
    if database is not None:
        values["database"] = database
    elif "NETOBS_DATABASE" in os.environ:
        values["database"] = os.environ["NETOBS_DATABASE"]
    if "NETOBS_TOKEN" in os.environ:
        values["api_token"] = os.environ["NETOBS_TOKEN"]
    if "NETOBS_ALLOWED_HOSTS" in os.environ:
        values["allowed_hosts"] = os.environ["NETOBS_ALLOWED_HOSTS"].split(",")
    return Settings.model_validate(values)
