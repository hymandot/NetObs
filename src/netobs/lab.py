import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import dns.exception
import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset

from .probes import close_stream


class LabResolver(asyncio.DatagramProtocol):
    def __init__(self, answer: str = "127.0.0.1") -> None:
        self.answer = answer
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.DatagramTransport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, sender: tuple[str, int]) -> None:
        if self.transport is None or len(data) > 4096:
            return
        try:
            query = dns.message.from_wire(data)
            if len(query.question) != 1:
                return
            question = query.question[0]
            reply = dns.message.make_response(query)
            if not question.name.to_text().lower().endswith(".netobs.test."):
                reply.set_rcode(dns.rcode.NXDOMAIN)
            elif question.rdtype == dns.rdatatype.A:
                reply.answer.append(dns.rrset.from_text(question.name, 1, "IN", "A", self.answer))
            self.transport.sendto(reply.to_wire(), sender)
        except dns.exception.DNSException:
            return


LAB_RESPONSES: dict[bytes, tuple[bytes, bytes, bytes]] = {
    b"/": (b"200 OK", b"", b"NetObs local lab\n"),
    b"/redirect": (b"302 Found", b"Location: /\r\n", b""),
    b"/service": (b"503 Service Unavailable", b"", b"Controlled unavailable service\n"),
    b"/loop": (b"302 Found", b"Location: /loop\r\n", b""),
    b"/restricted": (b"451 Unavailable For Legal Reasons", b"", b"Controlled legal status\n"),
    b"/query": (b"302 Found", b"Location: /?value=local\r\n", b""),
    b"/outside": (b"302 Found", b"Location: http://outside.invalid/\r\n", b""),
}


async def lab_http(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        async with asyncio.timeout(3):
            request = await reader.readuntil(b"\r\n\r\n")
            start = request.split(b"\r\n", 1)[0].split()
            if len(start) != 3 or start[0] != b"GET":
                return
            status, headers, body = LAB_RESPONSES.get(start[1], (b"404 Not Found", b"", b""))
            writer.write(
                b"HTTP/1.1 "
                + status
                + b"\r\nConnection: close\r\nContent-Type: text/plain\r\n"
                + f"Content-Length: {len(body)}\r\n".encode()
                + headers
                + b"\r\n"
                + body
            )
            await writer.drain()
    except (TimeoutError, OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        pass
    finally:
        await close_stream(writer)


@asynccontextmanager
async def local_lab(http_port: int = 8765, dns_port: int = 53535) -> AsyncIterator[tuple[int, int]]:
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        LabResolver,
        local_addr=("127.0.0.1", dns_port),
    )
    try:
        server = await asyncio.start_server(lab_http, "127.0.0.1", http_port, limit=8192)
        async with server:
            yield server.sockets[0].getsockname()[1], transport.get_extra_info("sockname")[1]
    finally:
        transport.close()


async def run_lab() -> None:
    async with local_lab():
        await asyncio.Event().wait()
