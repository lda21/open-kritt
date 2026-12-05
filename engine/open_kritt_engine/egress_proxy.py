"""Allowlisting HTTP CONNECT egress proxy for isolated scan runners.

Run it as::

    python -m open_kritt_engine.egress_proxy --listen 0.0.0.0:3128 --allow openrouter.ai:443

The allowlist may also come from ``EGRESS_PROXY_ALLOW`` (comma or whitespace
separated ``host:port`` entries). Policy, in order:

1. Only ``CONNECT host:port`` is accepted; any other method gets ``403`` and
   nothing is forwarded.
2. IP-literal targets are refused; the target host must be a DNS name.
3. ``host:port`` must match an allowlist entry exactly (case-insensitive,
   trailing dot ignored). Non-allowlisted names are never resolved.
4. The proxy resolves the name itself and refuses the request when any
   resolved address is private, loopback, link-local (including the cloud
   metadata address 169.254.169.254), multicast, reserved, unspecified or
   otherwise not globally routable, for IPv4 and IPv6. It then connects to the
   vetted address, so a second lookup cannot change the destination.

Each connection produces exactly one JSON line on stdout with the timestamp,
client address, target host/port, decision, reason, byte counts in each
direction (``bytes_up`` client to destination, ``bytes_down`` destination to
client), how an allowed tunnel closed, and duration. Request headers, payloads
and credentials are never logged. Only the Python standard library is used.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import ipaddress
import json
import os
import re
import signal
import socket
import sys
import time
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone

DEFAULT_LISTEN = "0.0.0.0:3128"
DEFAULT_MAX_HEADER_BYTES = 16 * 1024
DEFAULT_HEADER_TIMEOUT_SECONDS = 10.0
DEFAULT_CONNECT_TIMEOUT_SECONDS = 10.0
DEFAULT_IDLE_TIMEOUT_SECONDS = 300.0
DEFAULT_MAX_CONNECTIONS = 256
RELAY_CHUNK_BYTES = 64 * 1024
ALLOW_ENV = "EGRESS_PROXY_ALLOW"
LISTEN_ENV = "EGRESS_PROXY_LISTEN"

_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$")
_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")

Resolver = Callable[[str, int], Awaitable[list[str]]]
AddressPolicy = Callable[[str], "str | None"]
LogSink = Callable[[dict], None]


class ProxyConfigError(ValueError):
    """Invalid proxy configuration."""


class TargetRejected(ValueError):
    """A CONNECT target that fails syntax checks. ``host`` is set only when it is log-safe."""

    def __init__(self, reason: str, host: str | None = None, port: int | None = None):
        super().__init__(reason)
        self.reason = reason
        self.host = host
        self.port = port


# --------------------------------------------------------------------------
# Target and allowlist parsing
# --------------------------------------------------------------------------


def normalize_host(host: str) -> str:
    """Lower-case a host name and strip one trailing root dot."""

    value = host.strip().lower()
    if value.endswith(".") and not value.endswith(".."):
        value = value[:-1]
    return value


def is_ip_literal(host: str) -> bool:
    """True for IPv4/IPv6 literals, including legacy numeric IPv4 spellings."""

    candidate = host.strip().strip("[]")
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0]
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        pass
    try:
        # inet_aton accepts forms such as "127.1" or "0x7f.0.0.1" that some
        # resolvers turn into addresses.
        socket.inet_aton(candidate)
        return True
    except OSError:
        return False


def valid_host_name(host: str) -> bool:
    if not host or len(host) > 253 or not host.isascii():
        return False
    labels = host.split(".")
    if labels[-1].isdigit():
        return False
    return all(_DNS_LABEL_RE.match(label) for label in labels)


def _parse_port(text: str) -> int:
    if not text.isdigit():
        raise ValueError("port must be a number")
    port = int(text)
    if not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    return port


def parse_allow_entry(entry: str) -> tuple[str, int]:
    """Parse one ``host:port`` allowlist entry."""

    text = entry.strip()
    if text.startswith("[") or text.count(":") != 1:
        raise ProxyConfigError(f"allowlist entry {entry!r} must be host:port (IP literals are not allowed)")
    raw_host, raw_port = text.rsplit(":", 1)
    host = normalize_host(raw_host)
    if is_ip_literal(host):
        raise ProxyConfigError(f"allowlist entry {entry!r} uses an IP literal; list DNS host names only")
    if not valid_host_name(host):
        raise ProxyConfigError(f"allowlist entry {entry!r} has an invalid host name")
    try:
        port = _parse_port(raw_port)
    except ValueError as exc:
        raise ProxyConfigError(f"allowlist entry {entry!r}: {exc}") from exc
    return host, port


def parse_allowlist(values: Iterable[str] | str | None) -> frozenset[tuple[str, int]]:
    """Parse comma/whitespace separated ``host:port`` entries."""

    if values is None:
        return frozenset()
    if isinstance(values, str):
        values = [values]
    entries: set[tuple[str, int]] = set()
    for value in values:
        for item in re.split(r"[\s,]+", value or ""):
            if item:
                entries.add(parse_allow_entry(item))
    return frozenset(entries)


def parse_listen(value: str) -> tuple[str, int]:
    text = (value or "").strip()
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        if not rest.startswith(":"):
            raise ProxyConfigError(f"listen address {value!r} must be host:port")
        raw_port = rest[1:]
    else:
        host, sep, raw_port = text.rpartition(":")
        if not sep or not host:
            raise ProxyConfigError(f"listen address {value!r} must be host:port")
    try:
        return host, _parse_port(raw_port)
    except ValueError as exc:
        raise ProxyConfigError(f"listen address {value!r}: {exc}") from exc


def _log_safe_ip(text: str) -> str | None:
    try:
        return str(ipaddress.ip_address(text.strip("[]").split("%", 1)[0]))
    except ValueError:
        return None


def parse_connect_target(target: str) -> tuple[str, int]:
    """Parse a CONNECT authority; raises :class:`TargetRejected` with a log-safe reason."""

    text = target.strip()
    raw_host, sep, raw_port = text.rpartition(":")
    try:
        port = _parse_port(raw_port) if sep else None
    except ValueError:
        port = None
    if text.startswith("[") or raw_host.count(":"):
        raise TargetRejected("ip_literal", _log_safe_ip(raw_host), port)
    if not sep or port is None:
        raise TargetRejected("invalid_target")
    host = normalize_host(raw_host)
    if is_ip_literal(host):
        raise TargetRejected("ip_literal", _log_safe_ip(host), port)
    if not valid_host_name(host):
        raise TargetRejected("invalid_target")
    return host, port


# --------------------------------------------------------------------------
# Destination address policy and resolution
# --------------------------------------------------------------------------


def _embedded_ipv4(address: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    if address.ipv4_mapped is not None:
        return address.ipv4_mapped
    if address.sixtofour is not None:
        return address.sixtofour
    if address.teredo is not None:
        return address.teredo[1]
    if address in _NAT64_WELL_KNOWN:
        return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    return None


def _address_denial(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    checks = (
        ("unspecified", address.is_unspecified),
        ("loopback", address.is_loopback),
        ("link_local", address.is_link_local),
        ("multicast", address.is_multicast),
        ("private", address.is_private),
        ("reserved", address.is_reserved),
    )
    for name, matched in checks:
        if matched:
            return name
    if isinstance(address, ipaddress.IPv6Address) and address.is_site_local:
        return "site_local"
    if not address.is_global:
        return "not_global"
    return None


def default_address_policy(address: str) -> str | None:
    """Return why ``address`` is not an acceptable destination, or ``None``."""

    try:
        parsed = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return "invalid_address"
    denial = _address_denial(parsed)
    if denial:
        return denial
    if isinstance(parsed, ipaddress.IPv6Address):
        embedded = _embedded_ipv4(parsed)
        if embedded is not None:
            embedded_denial = _address_denial(embedded)
            if embedded_denial:
                return f"embedded_{embedded_denial}"
    return None


async def default_resolver(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    addresses: list[str] = []
    for _family, _type, _proto, _canonname, sockaddr in infos:
        address = str(sockaddr[0])
        if address not in addresses:
            addresses.append(address)
    return addresses


# --------------------------------------------------------------------------
# Proxy server
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class ProxyConfig:
    allow: frozenset[tuple[str, int]]
    listen_host: str = "0.0.0.0"
    listen_port: int = 3128
    max_header_bytes: int = DEFAULT_MAX_HEADER_BYTES
    header_timeout: float = DEFAULT_HEADER_TIMEOUT_SECONDS
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT_SECONDS
    idle_timeout: float = DEFAULT_IDLE_TIMEOUT_SECONDS
    max_connections: int = DEFAULT_MAX_CONNECTIONS

    def validate(self) -> ProxyConfig:
        if not self.allow:
            raise ProxyConfigError(f"at least one --allow host:port entry (or {ALLOW_ENV}) is required")
        for name in ("header_timeout", "connect_timeout", "idle_timeout"):
            if not getattr(self, name) > 0:
                raise ProxyConfigError(f"{name} must be positive")
        if self.max_header_bytes < 256:
            raise ProxyConfigError("max_header_bytes must be at least 256")
        if self.max_connections < 1:
            raise ProxyConfigError("max_connections must be at least 1")
        if not 0 <= self.listen_port <= 65535:
            raise ProxyConfigError("listen port is out of range")
        return self


@dataclass
class _ConnectionRecord:
    client: str
    started: float = field(default_factory=time.monotonic)
    host: str | None = None
    port: int | None = None
    decision: str = "deny"
    reason: str = "unknown"
    bytes_up: int = 0
    bytes_down: int = 0
    close: str | None = None
    last_activity: float = field(default_factory=time.monotonic)

    def as_log(self) -> dict:
        return {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "event": "egress_connection",
            "client": self.client,
            "host": self.host,
            "port": self.port,
            "decision": self.decision,
            "reason": self.reason,
            "bytes_up": self.bytes_up,
            "bytes_down": self.bytes_down,
            "close": self.close,
            "duration_ms": int((time.monotonic() - self.started) * 1000),
        }


def stdout_log_sink(entry: dict) -> None:
    sys.stdout.write(json.dumps(entry, sort_keys=True) + "\n")
    sys.stdout.flush()


_STATUS_TEXT = {
    400: "Bad Request",
    403: "Forbidden",
    431: "Request Header Fields Too Large",
    502: "Bad Gateway",
    503: "Service Unavailable",
    504: "Gateway Timeout",
}


class EgressProxy:
    """CONNECT-only allowlisting proxy. Resolver and address policy are injectable for tests."""

    def __init__(
        self,
        config: ProxyConfig,
        *,
        resolver: Resolver | None = None,
        address_policy: AddressPolicy | None = None,
        log: LogSink | None = None,
    ):
        self.config = config.validate()
        self.resolver = resolver or default_resolver
        self.address_policy = address_policy or default_address_policy
        self.log = log or stdout_log_sink
        self.active_connections = 0
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> asyncio.AbstractServer:
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self.config.listen_host,
            port=self.config.listen_port,
            limit=self.config.max_header_bytes,
        )
        return self._server

    @property
    def sockets(self):
        return self._server.sockets if self._server else ()

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        client = f"{peer[0]}:{peer[1]}" if isinstance(peer, tuple) and len(peer) >= 2 else "unknown"
        record = _ConnectionRecord(client=client)
        if self.active_connections >= self.config.max_connections:
            record.reason = "too_many_connections"
            await self._respond(writer, 503)
            await self._close(writer)
            self._emit(record)
            return
        self.active_connections += 1
        upstream_writer: asyncio.StreamWriter | None = None
        try:
            upstream = await self._negotiate(reader, writer, record)
            if upstream is None:
                return
            upstream_reader, upstream_writer = upstream
            record.decision = "allow"
            record.reason = "allowlisted"
            await self._relay(reader, writer, upstream_reader, upstream_writer, record)
        except Exception:  # pragma: no cover - defensive: never crash the server loop
            if record.decision == "allow":
                record.close = "relay_error"
            else:
                record.reason = "internal_error"
        finally:
            self.active_connections -= 1
            if upstream_writer is not None:
                await self._close(upstream_writer)
            await self._close(writer)
            self._emit(record)

    async def _negotiate(self, reader, writer, record: _ConnectionRecord):
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=self.config.header_timeout)
        except asyncio.LimitOverrunError:
            record.reason = "header_too_large"
            await self._respond(writer, 431)
            return None
        except asyncio.IncompleteReadError as exc:
            record.reason = (
                "header_too_large" if len(exc.partial) >= self.config.max_header_bytes else "incomplete_request"
            )
            if record.reason == "header_too_large":
                await self._respond(writer, 431)
            return None
        except (asyncio.TimeoutError, TimeoutError):
            record.reason = "header_timeout"
            await self._respond(writer, 400)
            return None
        except (ConnectionError, OSError):
            record.reason = "client_error"
            return None
        if len(head) > self.config.max_header_bytes:
            record.reason = "header_too_large"
            await self._respond(writer, 431)
            return None

        request_line = head.split(b"\r\n", 1)[0].decode("latin-1")
        parts = request_line.split(" ")
        if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
            record.reason = "malformed_request"
            await self._respond(writer, 400)
            return None
        method, target, _version = parts
        if method.upper() != "CONNECT":
            record.reason = "method_not_allowed"
            await self._respond(writer, 403)
            return None
        try:
            host, port = parse_connect_target(target)
        except TargetRejected as exc:
            record.reason, record.host, record.port = exc.reason, exc.host, exc.port
            await self._respond(writer, 403 if exc.reason == "ip_literal" else 400)
            return None
        record.host, record.port = host, port
        if (host, port) not in self.config.allow:
            record.reason = "not_allowlisted"
            await self._respond(writer, 403)
            return None

        try:
            addresses = await asyncio.wait_for(self.resolver(host, port), timeout=self.config.connect_timeout)
        except (asyncio.TimeoutError, TimeoutError):
            record.reason = "resolution_timeout"
            await self._respond(writer, 504)
            return None
        except (OSError, UnicodeError, ValueError):
            record.reason = "resolution_failed"
            await self._respond(writer, 502)
            return None
        if not addresses:
            record.reason = "resolution_failed"
            await self._respond(writer, 502)
            return None
        for address in addresses:
            denial = self.address_policy(address)
            if denial:
                record.reason = f"destination_not_public:{denial}"
                await self._respond(writer, 403)
                return None

        deadline = time.monotonic() + self.config.connect_timeout
        last_reason = "connect_failed"
        for address in addresses:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                last_reason = "connect_timeout"
                break
            try:
                upstream = await asyncio.wait_for(
                    asyncio.open_connection(address, port, limit=RELAY_CHUNK_BYTES), timeout=remaining
                )
            except (asyncio.TimeoutError, TimeoutError):
                last_reason = "connect_timeout"
                continue
            except OSError:
                last_reason = "connect_failed"
                continue
            try:
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
            except (ConnectionError, OSError):
                await self._close(upstream[1])
                record.reason = "client_error"
                return None
            return upstream
        record.reason = last_reason
        await self._respond(writer, 504 if last_reason == "connect_timeout" else 502)
        return None

    async def _relay(self, client_reader, client_writer, upstream_reader, upstream_writer, record) -> None:
        async def pump(source, sink, direction: str):
            while True:
                data = await source.read(RELAY_CHUNK_BYTES)
                if not data:
                    break
                record.last_activity = time.monotonic()
                if direction == "up":
                    record.bytes_up += len(data)
                else:
                    record.bytes_down += len(data)
                sink.write(data)
                await sink.drain()
            with contextlib.suppress(OSError, RuntimeError):
                if sink.can_write_eof():
                    sink.write_eof()

        tasks = {
            asyncio.ensure_future(pump(client_reader, upstream_writer, "up")),
            asyncio.ensure_future(pump(upstream_reader, client_writer, "down")),
        }
        poll = min(1.0, self.config.idle_timeout / 4)
        try:
            pending = tasks
            while pending:
                done, pending = await asyncio.wait(pending, timeout=poll, return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    if task.exception() is not None:
                        record.close = "connection_reset"
                        return
                if pending and time.monotonic() - record.last_activity > self.config.idle_timeout:
                    record.close = "idle_timeout"
                    return
            record.close = "eof"
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _respond(self, writer: asyncio.StreamWriter, status: int) -> None:
        text = _STATUS_TEXT.get(status, "Error")
        body = f"HTTP/1.1 {status} {text}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode("ascii")
        with contextlib.suppress(ConnectionError, OSError, RuntimeError):
            writer.write(body)
            await writer.drain()

    async def _close(self, writer: asyncio.StreamWriter) -> None:
        # wait_for raises asyncio.TimeoutError when the peer never acknowledges the close.
        with contextlib.suppress(ConnectionError, OSError, RuntimeError, asyncio.TimeoutError):
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), timeout=1.0)

    def _emit(self, record: _ConnectionRecord) -> None:
        with contextlib.suppress(Exception):
            self.log(record.as_log())


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------


_SELF_TEST_DENIED = (
    "127.0.0.1",
    "10.0.0.1",
    "172.16.0.1",
    "192.168.0.1",
    "169.254.169.254",
    "0.0.0.0",
    "::1",
    "fe80::1",
)


def self_test(config: ProxyConfig, *, address_policy: AddressPolicy = default_address_policy) -> dict:
    """Validate configuration and the address policy without opening sockets."""

    config.validate()
    for address in _SELF_TEST_DENIED:
        if address_policy(address) is None:
            raise ProxyConfigError(f"address policy unexpectedly allows {address}")
    return {
        "self_test": "ok",
        "listen": f"{config.listen_host}:{config.listen_port}",
        "allow": sorted(f"{host}:{port}" for host, port in config.allow),
        "max_connections": config.max_connections,
        "connect_timeout": config.connect_timeout,
        "idle_timeout": config.idle_timeout,
        "header_timeout": config.header_timeout,
        "max_header_bytes": config.max_header_bytes,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m open_kritt_engine.egress_proxy",
        description="Allowlisting HTTP CONNECT egress proxy for open-kritt scan runners.",
    )
    parser.add_argument("--listen", default=os.getenv(LISTEN_ENV) or DEFAULT_LISTEN, help="host:port to listen on")
    parser.add_argument(
        "--allow",
        action="append",
        default=None,
        help=f"allowed host:port (repeatable, comma separated). Defaults to ${ALLOW_ENV}.",
    )
    parser.add_argument("--max-connections", type=int, default=DEFAULT_MAX_CONNECTIONS)
    parser.add_argument("--connect-timeout", type=float, default=DEFAULT_CONNECT_TIMEOUT_SECONDS)
    parser.add_argument("--idle-timeout", type=float, default=DEFAULT_IDLE_TIMEOUT_SECONDS)
    parser.add_argument("--header-timeout", type=float, default=DEFAULT_HEADER_TIMEOUT_SECONDS)
    parser.add_argument("--max-header-bytes", type=int, default=DEFAULT_MAX_HEADER_BYTES)
    parser.add_argument("--self-test", action="store_true", help="validate the configuration and exit")
    return parser


def config_from_args(args: argparse.Namespace) -> ProxyConfig:
    listen_host, listen_port = parse_listen(args.listen)
    allow_values = args.allow if args.allow else [os.getenv(ALLOW_ENV, "")]
    return ProxyConfig(
        allow=parse_allowlist(allow_values),
        listen_host=listen_host,
        listen_port=listen_port,
        max_header_bytes=args.max_header_bytes,
        header_timeout=args.header_timeout,
        connect_timeout=args.connect_timeout,
        idle_timeout=args.idle_timeout,
        max_connections=args.max_connections,
    ).validate()


async def serve(config: ProxyConfig) -> None:
    proxy = EgressProxy(config)
    await proxy.start()
    stdout_log_sink(
        {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "event": "egress_proxy_started",
            "listen": f"{config.listen_host}:{config.listen_port}",
            "allow": sorted(f"{host}:{port}" for host, port in config.allow),
        }
    )
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(signum, stop.set)
    try:
        await stop.wait()
    finally:
        await proxy.close()


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        config = config_from_args(args)
        if args.self_test:
            stdout_log_sink(self_test(config))
            return 0
    except ProxyConfigError as exc:
        sys.stderr.write(json.dumps({"self_test" if args.self_test else "error": "failed", "detail": str(exc)}) + "\n")
        return 2
    asyncio.run(serve(config))
    return 0


if __name__ == "__main__":
    sys.exit(main())
