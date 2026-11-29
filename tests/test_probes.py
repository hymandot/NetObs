import asyncio
import socket
import ssl
import subprocess
from itertools import pairwise
from pathlib import Path

import dns.flags
import dns.message
import dns.rcode
import dns.rrset
import pytest

from netobs.lab import LabResolver, lab_http
from netobs.models import TargetInput
from netobs.probes import Dependencies, Probes, RateGate, close_stream
from netobs.settings import Resolver, Settings, parse_endpoint


@pytest.mark.parametrize(
    ("path", "code", "status", "redirect_count"),
    [
        ("/", "response_ok", 200, 0),
        ("/redirect", "response_ok", 200, 1),
        ("/service", "http_5xx", 503, 0),
        ("/missing", "http_4xx", 404, 0),
        ("/restricted", "http_4xx", 451, 0),
        ("/loop", "redirect_loop", 302, 1),
        ("/query", "redirect_query_omitted", 302, 1),
        ("/outside", "redirect_out_of_scope", 302, 1),
    ],
)
async def test_real_dns_and_http(lab, path, code, status, redirect_count):
    settings, origin = lab
    result = await Probes(settings).measure(TargetInput(label="Lab", url=origin + path))
    assert result["dns"].status == "ok"
    assert [(answer.record, answer.code, answer.addresses) for answer in result["dns"].dns] == [
        ("A", "NOERROR", ["127.0.0.1"]),
        ("AAAA", "NODATA", []),
    ]
    assert result["tcp"].code == "connected"
    assert result["tls"].code == "plain_http"
    assert result["http"].code == code
    assert result["http"].status_code == status
    assert (result["http"].latency_ms or 0) > 0
    assert len(result["http"].redirects) == redirect_count
    assert all(
        redirect.followed == (code == "response_ok") for redirect in result["http"].redirects
    )


async def test_dns_comparison_and_primary_address_pinning(lab):
    settings, origin = lab
    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: LabResolver("127.0.0.2"),
        local_addr=("127.0.0.1", 0),
    )
    seen = []

    async def record(address, port, **options):
        seen.append(address)
        return await asyncio.open_connection(address, port, **options)

    try:
        settings.reference_dns = Resolver(
            host="127.0.0.1", port=transport.get_extra_info("sockname")[1]
        )
        results = await Probes(settings, Dependencies(connect=record)).measure(
            TargetInput(label="Controlled", url=origin)
        )
        assert results["dns"].dns_comparison == "different_addresses"
        assert seen == ["127.0.0.1", "127.0.0.1"]
        assert results["http"].status_code == 200
    finally:
        transport.close()


class TruncatingDNS(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, sender):
        response = dns.message.make_response(dns.message.from_wire(data))
        response.flags |= dns.flags.TC
        self.transport.sendto(response.to_wire(), sender)


async def test_dns_udp_truncation_uses_tcp():
    async def answer(reader, writer):
        try:
            size = int.from_bytes(await reader.readexactly(2), "big")
            request = dns.message.from_wire(await reader.readexactly(size))
            response = dns.message.make_response(request)
            response.answer.append(
                dns.rrset.from_text(
                    request.question[0].name,
                    1,
                    "IN",
                    "A",
                    "127.0.0.1",
                )
            )
            wire = response.to_wire()
            writer.write(len(wire).to_bytes(2, "big") + wire)
            await writer.drain()
        finally:
            await close_stream(writer)

    async with await asyncio.start_server(answer, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            TruncatingDNS,
            local_addr=("127.0.0.1", port),
        )
        try:
            resolver = Resolver(host="127.0.0.1", port=port)
            probes = Probes(Settings(primary_dns=resolver, requests_per_second=20))
            reading = await probes.query("web.netobs.test", "A", resolver, "primary", False)
            assert reading.code == "NOERROR"
            assert reading.addresses == ["127.0.0.1"]
        finally:
            transport.close()


async def test_out_of_scope_dns_addresses_stop_the_chain():
    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: LabResolver("192.168.20.10"),
        local_addr=("127.0.0.1", 0),
    )
    try:
        resolver = Resolver(host="127.0.0.1", port=transport.get_extra_info("sockname")[1])
        result = await Probes(Settings(primary_dns=resolver, requests_per_second=20)).measure(
            TargetInput(label="Out-of-scope address", url="http://blocked.netobs.test:8080")
        )
        assert result["dns"].code == "address_out_of_scope"
        assert result["dns"].dns[0].excluded_addresses == 1
        assert not result["dns"].dns[0].addresses
        assert result["tcp"].status == "skipped"
        assert result["http"].status == "skipped"
    finally:
        transport.close()


async def test_tcp_refusal_and_controlled_timeout():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        result = await Probes(Settings()).measure(
            TargetInput(label="Refused", url=f"http://127.0.0.1:{port}")
        )
    assert result["dns"].code == "address_literal"
    assert result["tcp"].code == "refused"
    assert result["http"].code == "tcp_dependency"

    async def stall(*args, **kwargs):
        await asyncio.sleep(1)
        pytest.fail("connection timeout did not fire")

    endpoint = parse_endpoint("http://127.0.0.1:12345")
    probe, candidate = await Probes(Settings(timeout=0.05), Dependencies(connect=stall)).tcp(
        endpoint,
        ["127.0.0.1"],
        False,
    )
    assert candidate is None
    assert probe.code == "timeout"
    assert probe.attempts[0].code == "timeout"


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    directory = tmp_path_factory.mktemp("tls")
    certificate = directory / "lab.crt"
    key = directory / "lab.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
            "-keyout",
            str(key),
            "-out",
            str(certificate),
        ],
        check=True,
        capture_output=True,
    )
    return certificate, key


async def test_trusted_untrusted_and_wrong_hostname(certificate: tuple[Path, Path]):
    cert, key = certificate
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    async with await asyncio.start_server(lab_http, "127.0.0.1", 0, ssl=context) as server:
        port = server.sockets[0].getsockname()[1]
        trusted = Probes(Settings(ca_file=cert, requests_per_second=20))
        origin = f"https://localhost:{port}"
        service = await trusted.measure(TargetInput(label="TLS", url=origin))
        assert service["tls"].status == "ok"
        assert service["tls"].tls_version in {"TLSv1.2", "TLSv1.3"}
        assert service["tls"].certificate_expires_at
        assert service["http"].status_code == 200

        other = await trusted.measure(
            TargetInput(label="Wrong name", url=f"https://127.0.0.1:{port}")
        )
        assert other["tls"].code == "certificate_invalid"
        assert other["http"].code == "tls_dependency"

        untrusted = Probes(Settings(requests_per_second=20))
        rejected = await untrusted.measure(TargetInput(label="Untrusted", url=origin))
        assert rejected["tls"].code == "certificate_invalid"
        assert rejected["tls"].certificate_error is not None


@pytest.mark.parametrize(
    ("response", "expected"),
    [
        (b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n", "response_ok"),
        (b"HTTP/1.1 200 OK\r\nX-Big: " + b"a" * 17000 + b"\r\n\r\n", "protocol_error"),
        (b"invalid\r\n\r\n", "protocol_error"),
    ],
)
async def test_http_headers_are_bounded_and_informational_responses_are_skipped(response, expected):
    async def respond(reader, writer):
        try:
            if await reader.read(2048):
                writer.write(response)
                await writer.drain()
        finally:
            await close_stream(writer)

    async with await asyncio.start_server(respond, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        result = await Probes(Settings(requests_per_second=20)).measure(
            TargetInput(label="HTTP", url=f"http://127.0.0.1:{port}"),
        )
        assert result["http"].code == expected


async def test_rate_gate_spaces_concurrent_calls():
    gate = RateGate(Settings(requests_per_second=20))

    async def operation():
        await gate.wait(False)
        return asyncio.get_running_loop().time()

    times = sorted(await asyncio.gather(*(operation() for _ in range(4))))
    assert min(right - left for left, right in pairwise(times)) >= 0.045
