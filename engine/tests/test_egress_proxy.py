"""Tests for the allowlisting CONNECT egress proxy used by isolated scan runners."""

from __future__ import annotations

import asyncio
import json

import pytest

from open_kritt_engine import egress_proxy
from open_kritt_engine.egress_proxy import (
    EgressProxy,
    ProxyConfig,
    ProxyConfigError,
    TargetRejected,
    default_address_policy,
    parse_allow_entry,
    parse_allowlist,
    parse_connect_target,
)

# --------------------------------------------------------------------------
# Policy units
# --------------------------------------------------------------------------


def test_allowlist_is_exact_case_insensitive_and_ignores_trailing_dot():
    allow = parse_allowlist("Inference.Example.COM.:443, api.example.net:8443\nthird.example.org:443")

    assert allow == frozenset({("inference.example.com", 443), ("api.example.net", 8443), ("third.example.org", 443)})
    assert parse_allowlist(["a.example.com:443", "b.example.com:443,c.example.com:443"]) == frozenset(
        {("a.example.com", 443), ("b.example.com", 443), ("c.example.com", 443)}
    )


@pytest.mark.parametrize(
    "entry",
    [
        "10.0.0.1:443",
        "169.254.169.254:80",
        "[::1]:443",
        "127.1:443",
        "inference.example.com",
        "inference.example.com:0",
        "inference.example.com:70000",
        "inference.example.com:https",
        "bad host:443",
        "*.example.com:443",
    ],
)
def test_allowlist_rejects_ip_literals_and_malformed_entries(entry):
    with pytest.raises(ProxyConfigError):
        parse_allow_entry(entry)


def test_connect_target_parsing_normalizes_names_and_flags_ip_literals():
    assert parse_connect_target("Inference.Example.COM.:443") == ("inference.example.com", 443)

    for target, host in (
        ("127.0.0.1:443", "127.0.0.1"),
        ("169.254.169.254:80", "169.254.169.254"),
        ("[::1]:443", "::1"),
        ("[fd00::1]:443", "fd00::1"),
        ("127.1:443", None),
        ("0x7f.0.0.1:443", None),
    ):
        with pytest.raises(TargetRejected) as exc_info:
            parse_connect_target(target)
        assert exc_info.value.reason == "ip_literal"
        assert exc_info.value.host == host

    for target in ("inference.example.com", "inference.example.com:abc", "bad host:443", "/path:443"):
        with pytest.raises(TargetRejected) as exc_info:
            parse_connect_target(target)
        assert exc_info.value.reason == "invalid_target"


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::1",
        "::",
        "fe80::1",
        "fc00::1",
        "fd12:3456::1",
        "ff02::1",
        "::ffff:10.0.0.1",
        "::ffff:169.254.169.254",
        "64:ff9b::a9fe:a9fe",
        "2002:a9fe:a9fe::1",
        "2001:db8::1",
        "not-an-address",
    ],
)
def test_default_policy_refuses_non_public_destinations(address):
    assert default_address_policy(address) is not None


@pytest.mark.parametrize("address", ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"])
def test_default_policy_accepts_public_destinations(address):
    assert default_address_policy(address) is None


def test_metadata_address_is_reported_as_link_local():
    assert default_address_policy("169.254.169.254") == "link_local"


def test_config_requires_a_non_empty_allowlist_and_sane_limits():
    with pytest.raises(ProxyConfigError, match="at least one"):
        ProxyConfig(allow=frozenset()).validate()
    with pytest.raises(ProxyConfigError):
        ProxyConfig(allow=frozenset({("a.example.com", 443)}), max_connections=0).validate()
    with pytest.raises(ProxyConfigError):
        ProxyConfig(allow=frozenset({("a.example.com", 443)}), idle_timeout=0).validate()


def test_self_test_flag_validates_configuration_and_exits(capsys, monkeypatch):
    monkeypatch.delenv(egress_proxy.ALLOW_ENV, raising=False)

    assert egress_proxy.main(["--self-test", "--allow", "Inference.Example.com:443"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["self_test"] == "ok"
    assert report["allow"] == ["inference.example.com:443"]

    monkeypatch.setenv(egress_proxy.ALLOW_ENV, "inference.example.com:443,api.example.net:443")
    assert egress_proxy.main(["--self-test"]) == 0
    assert json.loads(capsys.readouterr().out)["allow"] == ["api.example.net:443", "inference.example.com:443"]

    monkeypatch.delenv(egress_proxy.ALLOW_ENV)
    assert egress_proxy.main(["--self-test"]) == 2
    assert json.loads(capsys.readouterr().err)["self_test"] == "failed"
    assert egress_proxy.main(["--self-test", "--allow", "10.0.0.1:443"]) == 2


# --------------------------------------------------------------------------
# End-to-end (local sockets only)
# --------------------------------------------------------------------------


class EchoServer:
    def __init__(self):
        self.accepted = 0
        self.server = None
        self.port = None

    async def __aenter__(self):
        async def handle(reader, writer):
            self.accepted += 1
            try:
                while data := await reader.read(65536):
                    writer.write(data)
                    await writer.drain()
            finally:
                writer.close()

        self.server = await asyncio.start_server(handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *_exc):
        self.server.close()
        await self.server.wait_closed()


class ProxyHarness:
    def __init__(self, *, allow, names=None, policy=None, **config):
        self.logs: list[dict] = []
        self.resolved: list[tuple[str, int]] = []
        names = names or {}

        async def resolver(host, port):
            self.resolved.append((host, port))
            if host not in names:
                raise OSError("unknown test host")
            return list(names[host])

        self.proxy = EgressProxy(
            ProxyConfig(allow=parse_allowlist(allow), listen_host="127.0.0.1", listen_port=0, **config),
            resolver=resolver,
            address_policy=policy or default_address_policy,
            log=self.logs.append,
        )

    async def __aenter__(self):
        await self.proxy.start()
        self.port = self.proxy.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *_exc):
        await self.proxy.close()

    async def open(self):
        return await asyncio.open_connection("127.0.0.1", self.port)

    async def request(self, head: bytes) -> tuple[bytes, asyncio.StreamReader, asyncio.StreamWriter]:
        reader, writer = await self.open()
        writer.write(head)
        await writer.drain()
        status = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
        return status, reader, writer

    async def wait_for_logs(self, count: int = 1):
        for _ in range(200):
            if len(self.logs) >= count:
                return self.logs
            await asyncio.sleep(0.01)
        raise AssertionError(f"expected {count} log lines, got {self.logs}")


def loopback_only_for_tests(address: str) -> str | None:
    """Treat 127.0.0.1 as the 'public' test destination; everything else uses the real policy."""

    return None if address == "127.0.0.1" else default_address_policy(address)


def run(coro):
    return asyncio.run(asyncio.wait_for(coro, timeout=20))


def test_allowlisted_connect_tunnels_bytes_and_logs_one_line():
    async def scenario():
        async with EchoServer() as echo:
            allow = f"allowed.test:{echo.port}"
            async with ProxyHarness(
                allow=allow, names={"allowed.test": ["127.0.0.1"]}, policy=loopback_only_for_tests
            ) as proxy:
                status, reader, writer = await proxy.request(
                    f"CONNECT Allowed.Test.:{echo.port} HTTP/1.1\r\n"
                    f"Host: allowed.test:{echo.port}\r\n"
                    "Proxy-Authorization: Basic c2VjcmV0LXRva2Vu\r\n\r\n".encode()
                )
                assert status.startswith(b"HTTP/1.1 200")
                writer.write(b"hello through the tunnel")
                await writer.drain()
                assert await reader.readexactly(24) == b"hello through the tunnel"
                writer.close()
                logs = await proxy.wait_for_logs()
                return echo.accepted, logs, proxy.resolved

    accepted, logs, resolved = run(scenario())

    assert accepted == 1
    assert resolved and resolved[0][0] == "allowed.test"
    assert len(logs) == 1
    entry = logs[0]
    assert entry["decision"] == "allow"
    assert entry["reason"] == "allowlisted"
    assert entry["host"] == "allowed.test"
    assert entry["bytes_up"] == 24
    assert entry["bytes_down"] == 24
    assert entry["client"].startswith("127.0.0.1:")
    assert {"ts", "port", "duration_ms", "close"} <= set(entry)
    serialized = json.dumps(entry)
    assert "c2VjcmV0LXRva2Vu" not in serialized
    assert "Proxy-Authorization" not in serialized
    assert "hello" not in serialized


def test_non_allowlisted_host_is_refused_without_resolution():
    async def scenario():
        async with ProxyHarness(allow="allowed.test:443", names={"other.test": ["1.1.1.1"]}) as proxy:
            status, _reader, writer = await proxy.request(b"CONNECT other.test:443 HTTP/1.1\r\n\r\n")
            writer.close()
            return status, await proxy.wait_for_logs(), proxy.resolved

    status, logs, resolved = run(scenario())

    assert status.startswith(b"HTTP/1.1 403")
    assert resolved == []
    assert logs[0]["decision"] == "deny"
    assert logs[0]["reason"] == "not_allowlisted"
    assert (logs[0]["host"], logs[0]["port"]) == ("other.test", 443)


def test_allowlisted_port_must_match_exactly():
    async def scenario():
        async with ProxyHarness(allow="allowed.test:443", names={"allowed.test": ["1.1.1.1"]}) as proxy:
            status, _reader, writer = await proxy.request(b"CONNECT allowed.test:80 HTTP/1.1\r\n\r\n")
            writer.close()
            return status, await proxy.wait_for_logs(), proxy.resolved

    status, logs, resolved = run(scenario())

    assert status.startswith(b"HTTP/1.1 403")
    assert resolved == []
    assert logs[0]["reason"] == "not_allowlisted"


@pytest.mark.parametrize(
    "addresses",
    [
        ["169.254.169.254"],
        ["10.0.0.5"],
        ["::1"],
        ["fd00::5"],
        ["::ffff:169.254.169.254"],
        ["1.1.1.1", "192.168.0.10"],
    ],
)
def test_allowlisted_name_resolving_to_internal_address_is_refused(addresses):
    async def scenario():
        async with EchoServer() as echo:
            async with ProxyHarness(allow=f"allowed.test:{echo.port}", names={"allowed.test": addresses}) as proxy:
                status, _reader, writer = await proxy.request(
                    f"CONNECT allowed.test:{echo.port} HTTP/1.1\r\n\r\n".encode()
                )
                writer.close()
                return status, await proxy.wait_for_logs(), echo.accepted

    status, logs, accepted = run(scenario())

    assert status.startswith(b"HTTP/1.1 403")
    assert accepted == 0
    assert logs[0]["decision"] == "deny"
    assert logs[0]["reason"].startswith("destination_not_public:")


def test_metadata_service_name_is_refused_with_default_policy():
    async def scenario():
        async with ProxyHarness(allow="metadata.test:80", names={"metadata.test": ["169.254.169.254"]}) as proxy:
            status, _reader, writer = await proxy.request(b"CONNECT metadata.test:80 HTTP/1.1\r\n\r\n")
            writer.close()
            return status, await proxy.wait_for_logs()

    status, logs = run(scenario())

    assert status.startswith(b"HTTP/1.1 403")
    assert logs[0]["reason"] == "destination_not_public:link_local"


def test_ip_literal_connect_is_refused_without_forwarding():
    async def scenario():
        async with EchoServer() as echo:
            async with ProxyHarness(allow=f"allowed.test:{echo.port}", policy=loopback_only_for_tests) as proxy:
                status, _reader, writer = await proxy.request(
                    f"CONNECT 127.0.0.1:{echo.port} HTTP/1.1\r\n\r\n".encode()
                )
                writer.close()
                return status, await proxy.wait_for_logs(), echo.accepted, proxy.resolved

    status, logs, accepted, resolved = run(scenario())

    assert status.startswith(b"HTTP/1.1 403")
    assert accepted == 0
    assert resolved == []
    assert logs[0]["reason"] == "ip_literal"
    assert logs[0]["host"] == "127.0.0.1"


@pytest.mark.parametrize("method", ["GET", "POST", "HEAD", "PUT", "OPTIONS"])
def test_non_connect_methods_are_refused_without_forwarding(method):
    async def scenario():
        async with EchoServer() as echo:
            async with ProxyHarness(
                allow=f"allowed.test:{echo.port}", names={"allowed.test": ["127.0.0.1"]}, policy=loopback_only_for_tests
            ) as proxy:
                status, _reader, writer = await proxy.request(
                    f"{method} http://user:pass@allowed.test:{echo.port}/v1/secret?token=abc HTTP/1.1\r\n"
                    f"Host: allowed.test:{echo.port}\r\nAuthorization: Bearer top-secret\r\n\r\n".encode()
                )
                writer.close()
                return status, await proxy.wait_for_logs(), echo.accepted, proxy.resolved

    status, logs, accepted, resolved = run(scenario())

    assert status.startswith(b"HTTP/1.1 403")
    assert accepted == 0
    assert resolved == []
    assert logs[0]["reason"] == "method_not_allowed"
    assert logs[0]["host"] is None
    serialized = json.dumps(logs[0])
    for secret in ("top-secret", "user:pass", "token=abc", "/v1/secret"):
        assert secret not in serialized


def test_oversized_request_head_is_refused():
    async def scenario():
        async with ProxyHarness(allow="allowed.test:443", max_header_bytes=512) as proxy:
            status, _reader, writer = await proxy.request(
                b"CONNECT allowed.test:443 HTTP/1.1\r\nX-Filler: " + b"a" * 2048 + b"\r\n\r\n"
            )
            writer.close()
            return status, await proxy.wait_for_logs()

    status, logs = run(scenario())

    assert status.startswith(b"HTTP/1.1 431")
    assert logs[0]["reason"] == "header_too_large"


def test_connection_cap_rejects_excess_clients():
    async def scenario():
        async with ProxyHarness(allow="allowed.test:443", max_connections=1, header_timeout=5) as proxy:
            _idle_reader, idle_writer = await proxy.open()
            await asyncio.sleep(0.05)
            status, _reader, writer = await proxy.request(b"CONNECT allowed.test:443 HTTP/1.1\r\n\r\n")
            writer.close()
            idle_writer.close()
            return status, await proxy.wait_for_logs(2)

    status, logs = run(scenario())

    assert status.startswith(b"HTTP/1.1 503")
    assert any(entry["reason"] == "too_many_connections" for entry in logs)


def test_slow_request_head_times_out():
    async def scenario():
        async with ProxyHarness(allow="allowed.test:443", header_timeout=0.2) as proxy:
            reader, writer = await proxy.open()
            writer.write(b"CONNECT allowed.test:443 HTTP/1.1\r\n")
            await writer.drain()
            status = await asyncio.wait_for(reader.read(1024), timeout=5)
            writer.close()
            return status, await proxy.wait_for_logs()

    status, logs = run(scenario())

    assert status.startswith(b"HTTP/1.1 400")
    assert logs[0]["reason"] == "header_timeout"


def test_idle_tunnel_is_closed_after_idle_timeout():
    async def scenario():
        async with EchoServer() as echo:
            async with ProxyHarness(
                allow=f"allowed.test:{echo.port}",
                names={"allowed.test": ["127.0.0.1"]},
                policy=loopback_only_for_tests,
                idle_timeout=0.3,
            ) as proxy:
                status, reader, writer = await proxy.request(
                    f"CONNECT allowed.test:{echo.port} HTTP/1.1\r\n\r\n".encode()
                )
                assert status.startswith(b"HTTP/1.1 200")
                closed = await asyncio.wait_for(reader.read(1), timeout=5)
                writer.close()
                return closed, await proxy.wait_for_logs()

    closed, logs = run(scenario())

    assert closed == b""
    assert logs[0]["decision"] == "allow"
    assert logs[0]["close"] == "idle_timeout"


def test_unresolvable_allowlisted_name_fails_closed():
    async def scenario():
        async with ProxyHarness(allow="allowed.test:443") as proxy:
            status, _reader, writer = await proxy.request(b"CONNECT allowed.test:443 HTTP/1.1\r\n\r\n")
            writer.close()
            return status, await proxy.wait_for_logs()

    status, logs = run(scenario())

    assert status.startswith(b"HTTP/1.1 502")
    assert logs[0]["reason"] == "resolution_failed"
