import asyncio
import errno
import ssl
from collections.abc import Awaitable, Callable
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from time import monotonic
from typing import Literal
from urllib.parse import urljoin, urlsplit

import dns.asyncquery
import dns.exception
import dns.flags
import dns.message
import dns.rcode
import h11

from .models import ConnectAttempt, DNSAnswer, DNSComparison, Probe, Protocol, Redirect, TargetInput
from .settings import Endpoint, Resolver, Settings, address, parse_endpoint, permitted_ip

Record = Literal["A", "AAAA"]
ResolverRole = Literal["primary", "reference"]
REDIRECT_CODES = {301, 302, 303, 307, 308}


def elapsed(start: float) -> float:
    return round((monotonic() - start) * 1000, 3)


def network_code(error: Exception) -> str:
    if isinstance(error, (TimeoutError, dns.exception.Timeout)):
        return "timeout"
    if isinstance(error, ssl.SSLCertVerificationError):
        return "certificate_invalid"
    if isinstance(error, ssl.SSLError):
        return "handshake_error"
    if isinstance(error, (h11.RemoteProtocolError, EOFError)):
        return "protocol_error"
    if isinstance(error, OSError):
        return {
            errno.ECONNREFUSED: "refused",
            errno.ECONNRESET: "reset",
            errno.ENETUNREACH: "network_unreachable",
            errno.EHOSTUNREACH: "host_unreachable",
            errno.ETIMEDOUT: "timeout",
            errno.EPIPE: "reset",
        }.get(error.errno, "network_error")
    return "protocol_error"


async def close_stream(writer: asyncio.StreamWriter) -> None:
    writer.close()
    with suppress(OSError, TimeoutError):
        await asyncio.wait_for(writer.wait_closed(), 0.2)


class RateGate:
    def __init__(self, settings: Settings) -> None:
        self.spacing = 1 / settings.requests_per_second
        self.external_spacing = 1 / settings.external_requests_per_second
        self.next_global = 0.0
        self.next_external = monotonic() + self.external_spacing
        self.lock = asyncio.Lock()

    async def wait(self, external: bool) -> None:
        while True:
            async with self.lock:
                now = monotonic()
                due = max(self.next_global, self.next_external if external else 0)
                if now >= due:
                    self.next_global = now + self.spacing
                    if external:
                        self.next_external = now + self.external_spacing
                    return
            await asyncio.sleep(due - now)


@dataclass(frozen=True)
class Dependencies:
    connect: Callable[..., Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]] = (
        asyncio.open_connection
    )


def compare_dns(answers: list[DNSAnswer]) -> DNSComparison:
    by_role = {(item.resolver, item.record): item for item in answers}
    comparisons = set()
    for record in ("A", "AAAA"):
        primary = by_role.get(("primary", record))
        reference = by_role.get(("reference", record))
        if not primary or not reference:
            continue
        if (
            primary.truncated
            or reference.truncated
            or {primary.code, reference.code} - {"NOERROR", "NXDOMAIN", "NODATA"}
        ):
            comparisons.add("inconclusive")
        elif primary.code != reference.code:
            comparisons.add("different_response")
        elif primary.addresses != reference.addresses:
            comparisons.add("different_addresses")
        else:
            comparisons.add("matching")
    precedence: tuple[DNSComparison, ...] = (
        "different_response",
        "different_addresses",
        "inconclusive",
        "matching",
    )
    return next(
        (item for item in precedence if item in comparisons),
        "unavailable",
    )


class Probes:
    def __init__(self, settings: Settings, dependencies: Dependencies | None = None) -> None:
        self.settings = settings
        self.dependencies = dependencies or Dependencies()
        self.gate = RateGate(settings)
        self.context = ssl.create_default_context(cafile=settings.ca_file)
        self.context.set_alpn_protocols(["http/1.1"])

    async def query(
        self, host: str, record: Record, resolver: Resolver, role: ResolverRole, external: bool
    ) -> DNSAnswer:
        request = dns.message.make_query(f"{host}.", record)
        await self.gate.wait(external)
        started = monotonic()
        duration = 0.0
        try:
            reply = await dns.asyncquery.udp(
                request,
                resolver.host,
                port=resolver.port,
                timeout=self.settings.timeout,
                ignore_errors=True,
                raise_on_truncation=False,
            )
            if reply.flags & dns.flags.TC:
                duration = elapsed(started)
                started = 0.0
                await self.gate.wait(external)
                started = monotonic()
                reply = await dns.asyncquery.tcp(
                    request,
                    resolver.host,
                    port=resolver.port,
                    timeout=self.settings.timeout,
                )
            code = dns.rcode.to_text(reply.rcode())
            addresses = []
            if code == "NOERROR":
                try:
                    resolved = reply.resolve_chaining().answer
                    addresses = sorted({entry.address for entry in resolved}) if resolved else []
                    if not addresses:
                        code = "NODATA"
                except dns.exception.DNSException:
                    code = "protocol_error"
            return DNSAnswer(
                resolver=role,
                record=record,
                code=code,
                latency_ms=round(duration + elapsed(started), 3),
                addresses=addresses[:32],
                truncated=len(addresses) > 32,
            )
        except (OSError, dns.exception.DNSException, EOFError) as error:
            return DNSAnswer(
                resolver=role,
                record=record,
                code=network_code(error),
                latency_ms=round(duration + elapsed(started), 3),
            )

    async def resolve(self, endpoint: Endpoint, external: bool) -> tuple[Probe, list[str]]:
        if address(endpoint.host) is not None:
            return Probe(status="skipped", code="address_literal"), [endpoint.host]
        if endpoint.host == "localhost":
            return Probe(status="skipped", code="loopback_name"), ["127.0.0.1", "::1"]
        primary = self.settings.external_dns if external else self.settings.primary_dns
        reference = (
            self.settings.external_reference_dns if external else self.settings.reference_dns
        )
        queries = []
        for resolver, role in ((primary, "primary"), (reference, "reference")):
            if resolver:
                queries.extend(
                    self.query(endpoint.host, record, resolver, role, external)
                    for record in ("A", "AAAA")
                )
        answers = await asyncio.gather(*queries)
        comparison = compare_dns(answers)
        for item in answers:
            visible = [ip for ip in item.addresses if permitted_ip(ip, external)]
            item.excluded_addresses = len(item.addresses) - len(visible)
            item.addresses = visible
        candidates = [item for item in answers if item.resolver == "primary"]
        authorized = [value for item in candidates for value in item.addresses[:2]]
        if authorized:
            code = (
                "resolved_with_excluded_addresses"
                if any(item.excluded_addresses for item in candidates)
                else "resolved"
            )
        elif any(item.excluded_addresses for item in candidates):
            code = "address_out_of_scope"
        else:
            codes = {item.code for item in candidates}
            code = next(
                (
                    item
                    for item in ("timeout", "SERVFAIL", "REFUSED", "NXDOMAIN", "NODATA")
                    if item in codes
                ),
                "resolution_failed",
            )
        duration = max((item.latency_ms for item in candidates), default=None)
        return (
            Probe(
                status="ok" if authorized else "failed",
                code=code,
                latency_ms=duration,
                dns=answers,
                dns_comparison=comparison,
            ),
            authorized,
        )

    async def tcp(
        self, endpoint: Endpoint, candidates: list[str], external: bool
    ) -> tuple[Probe, str | None]:
        attempts = []
        for candidate in candidates:
            await self.gate.wait(external)
            start = monotonic()
            try:
                async with asyncio.timeout(self.settings.timeout):
                    _, writer = await self.dependencies.connect(candidate, endpoint.port)
                latency = elapsed(start)
                await close_stream(writer)
                attempts.append(
                    ConnectAttempt(
                        family="IPv6" if ":" in candidate else "IPv4",
                        code="connected",
                        latency_ms=latency,
                    )
                )
                return Probe(
                    status="ok", code="connected", latency_ms=latency, attempts=attempts
                ), candidate
            except (OSError, TimeoutError) as error:
                attempts.append(
                    ConnectAttempt(
                        family="IPv6" if ":" in candidate else "IPv4",
                        code=network_code(error),
                        latency_ms=elapsed(start),
                    )
                )
        codes = {item.code for item in attempts}
        return (
            Probe(
                status="failed",
                code=attempts[0].code if len(codes) == 1 else "mixed_connection_errors",
                latency_ms=sum(item.latency_ms for item in attempts),
                attempts=attempts,
            ),
            None,
        )

    async def tls(self, endpoint: Endpoint, candidate: str, external: bool) -> Probe:
        await self.gate.wait(external)
        start = monotonic()
        writer = None
        try:
            async with asyncio.timeout(self.settings.timeout):
                _, writer = await self.dependencies.connect(
                    candidate, endpoint.port, ssl=self.context, server_hostname=endpoint.host
                )
            latency = elapsed(start)
            connection: ssl.SSLObject = writer.get_extra_info("ssl_object")
            expiry = connection.getpeercert().get("notAfter")
            return Probe(
                status="ok",
                code="certificate_valid",
                latency_ms=latency,
                tls_version=connection.version(),
                certificate_expires_at=datetime.fromtimestamp(ssl.cert_time_to_seconds(expiry), UTC)
                if expiry
                else None,
            )
        except (OSError, TimeoutError) as error:
            return Probe(
                status="failed",
                code=network_code(error),
                latency_ms=elapsed(start),
                certificate_error=error.verify_code
                if isinstance(error, ssl.SSLCertVerificationError)
                else None,
            )
        finally:
            if writer is not None:
                await close_stream(writer)

    async def response(
        self,
        endpoint: Endpoint,
        candidate: str,
    ) -> tuple[int, bytes | None, float]:
        start = monotonic()
        tls_options = (
            {"ssl": self.context, "server_hostname": endpoint.host}
            if endpoint.scheme == "https"
            else {}
        )
        reader, writer = await self.dependencies.connect(candidate, endpoint.port, **tls_options)
        try:
            connection = h11.Connection(h11.CLIENT, max_incomplete_event_size=16384)
            request = h11.Request(
                method="GET",
                target=endpoint.path,
                headers=[
                    ("Host", endpoint.authority),
                    ("Connection", "close"),
                    ("User-Agent", "Internet-Observatory/1.0"),
                    ("Accept", "*/*"),
                ],
            )
            writer.write(connection.send(request) + connection.send(h11.EndOfMessage()))
            await writer.drain()
            received = 0
            while True:
                event = connection.next_event()
                if isinstance(event, h11.Response):
                    locations = [value for name, value in event.headers if name == b"location"]
                    return (
                        event.status_code,
                        locations[0] if len(locations) == 1 else None,
                        elapsed(start),
                    )
                if event is h11.NEED_DATA:
                    data = await reader.read(min(4096, 16385 - received))
                    received += len(data)
                    if received > 16384:
                        raise h11.RemoteProtocolError("response header limit exceeded")
                    connection.receive_data(data)
                elif isinstance(event, h11.ConnectionClosed) or (
                    isinstance(event, h11.InformationalResponse) and event.status_code == 101
                ):
                    raise h11.RemoteProtocolError("no usable final HTTP response")
        finally:
            await close_stream(writer)

    @staticmethod
    def redirect(endpoint: Endpoint, location: bytes | None) -> tuple[str, Endpoint | None]:
        if not location or len(location) > 2048:
            return "invalid", None
        if any(byte <= 32 or byte >= 127 or byte == 92 for byte in location):
            return "invalid", None
        try:
            url = urljoin(endpoint.url, location.decode("ascii"))
            parts = urlsplit(url)
            destination = parse_endpoint(parts._replace(query="", fragment="").geturl())
        except (UnicodeError, ValueError):
            return "invalid", None
        if destination.origin != endpoint.origin:
            return "out_of_scope", None
        if "?" in url.split("#", 1)[0]:
            return "query_omitted", None
        return "same_origin", destination

    async def http(self, endpoint: Endpoint, candidate: str, external: bool) -> Probe:
        visited = {endpoint.url}
        redirects = []
        duration = 0.0
        status = None
        for hop in range(self.settings.redirect_limit + 1):
            await self.gate.wait(external)
            start = monotonic()
            try:
                async with asyncio.timeout(self.settings.timeout):
                    status, location, latency = await self.response(endpoint, candidate)
            except (OSError, TimeoutError, h11.ProtocolError) as error:
                return Probe(
                    status="failed",
                    code=network_code(error),
                    latency_ms=round(duration + elapsed(start), 3),
                    redirects=redirects,
                )
            duration += latency
            if status not in REDIRECT_CODES:
                code = "response_ok" if 200 <= status < 300 else f"http_{status // 100}xx"
                return Probe(
                    status="ok" if code == "response_ok" else "failed",
                    code=code,
                    latency_ms=round(duration, 3),
                    status_code=status,
                    redirects=redirects,
                )
            scope, destination = self.redirect(endpoint, location)
            code = "redirect_invalid"
            if scope in {"out_of_scope", "query_omitted"}:
                code = (
                    "redirect_out_of_scope" if scope == "out_of_scope" else "redirect_query_omitted"
                )
            elif destination:
                if destination.url in visited:
                    code = "redirect_loop"
                elif hop == self.settings.redirect_limit:
                    code = "redirect_limit"
                else:
                    redirects.append(Redirect(status=status, scope=scope, followed=True))
                    visited.add(destination.url)
                    endpoint = destination
                    continue
            redirects.append(Redirect(status=status, scope=scope))
            return Probe(
                status="failed",
                code=code,
                latency_ms=round(duration, 3),
                status_code=status,
                redirects=redirects,
            )
        raise RuntimeError("redirect limit invariant violated")

    async def measure(self, target: TargetInput) -> dict[Protocol, Probe]:
        endpoint, external = self.settings.authorize(target)
        dns_probe, candidates = await self.resolve(endpoint, external)
        result: dict[Protocol, Probe] = {
            "dns": dns_probe,
            "tcp": Probe(status="skipped", code="dns_dependency"),
            "tls": Probe(
                status="skipped",
                code="plain_http" if endpoint.scheme == "http" else "tcp_dependency",
            ),
            "http": Probe(status="skipped", code="tcp_dependency"),
        }
        if not candidates:
            return result
        result["tcp"], candidate = await self.tcp(endpoint, candidates, external)
        if candidate is None:
            return result
        if endpoint.scheme == "https":
            result["tls"] = await self.tls(endpoint, candidate, external)
            if result["tls"].status != "ok":
                result["http"] = Probe(status="skipped", code="tls_dependency")
                return result
        result["http"] = await self.http(endpoint, candidate, external)
        return result
