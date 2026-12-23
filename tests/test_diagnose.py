"""Exercise functional connectivity diagnostics against local loopback servers."""

import base64
import contextlib
import io
import json
import os
import select
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from boxsteward import context, network
from boxsteward.bundle import bundle_script

STUN_MAGIC = 0x2112A442


def _stun_addr_attr(attr_type: int, ip: str, port: int, xor_cookie: bool = False) -> bytes:
    raw_ip = struct.unpack("!I", socket.inet_aton(ip))[0]
    encoded_port = port ^ (STUN_MAGIC >> 16) if xor_cookie else port
    encoded_ip = raw_ip ^ STUN_MAGIC if xor_cookie else raw_ip
    value = struct.pack("!BBHI", 0, 1, encoded_port, encoded_ip)
    return struct.pack("!HH", attr_type, len(value)) + value


def _stun_response(tid: bytes, attrs: bytes, msg_type: int = 0x0101) -> bytes:
    return struct.pack("!HHI", msg_type, len(attrs), STUN_MAGIC) + tid + attrs


class MockStunServer:
    """Dual-IP (127.0.0.1 & 127.0.0.2) loopback STUN server simulating NAT modes."""

    def __init__(self, mode: str = "full_cone"):
        self.mode = mode
        self.events = []
        self._stop = threading.Event()
        self.sockets = {}
        # Bind 4 distinct loopback UDP endpoints: (ip1, p1), (ip1, p2), (ip2, p1), (ip2, p2).
        s_p1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s_p1.bind(("127.0.0.1", 0))
        self.primary_port = s_p1.getsockname()[1]

        s_p2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s_p2.bind(("127.0.0.1", 0))
        self.alt_port = s_p2.getsockname()[1]

        s_a1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s_a1.bind(("127.0.0.2", self.primary_port))

        s_a2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s_a2.bind(("127.0.0.2", self.alt_port))

        self.sockets = {
            ("127.0.0.1", self.primary_port): s_p1,
            ("127.0.0.1", self.alt_port): s_p2,
            ("127.0.0.2", self.primary_port): s_a1,
            ("127.0.0.2", self.alt_port): s_a2,
        }
        self._thread = threading.Thread(target=self._serve, daemon=True)

    @property
    def primary(self):
        return ("127.0.0.1", self.primary_port)

    def _mapped_for(self, dst_ep, peer):
        if self.mode in ("open_internet", "symmetric_firewall"):
            return peer
        if self.mode == "symmetric_adm":
            return ("203.0.113.10", 50001 if dst_ep[0] == "127.0.0.1" else 50002)
        if self.mode == "symmetric_apdm":
            table = {
                ("127.0.0.1", self.primary_port): 50001,
                ("127.0.0.2", self.primary_port): 50002,
                ("127.0.0.2", self.alt_port): 50003,
            }
            return ("203.0.113.10", table.get(dst_ep, 50009))
        return ("203.0.113.10", 50000)

    def _parse_change_flags(self, data: bytes) -> int:
        offset = 20
        msg_len = struct.unpack("!H", data[2:4])[0]
        end = min(len(data), 20 + msg_len)
        while offset + 4 <= end:
            atype, alen = struct.unpack("!HH", data[offset : offset + 4])
            val = data[offset + 4 : offset + 4 + alen]
            if atype == 0x0003 and len(val) == 4:
                return struct.unpack("!I", val)[0]
            offset += 4 + ((alen + 3) & ~3)
        return 0

    def _serve(self):
        sock_to_ep = {sock: ep for ep, sock in self.sockets.items()}
        while not self._stop.is_set():
            readable, _, _ = select.select(list(self.sockets.values()), [], [], 0.05)
            for sock in readable:
                try:
                    data, peer = sock.recvfrom(2048)
                except OSError:
                    continue
                if len(data) < 20:
                    continue
                dst_ep = sock_to_ep[sock]
                tid = data[8:20]
                change = self._parse_change_flags(data)
                self.events.append((dst_ep, change))
                if self.mode == "blocked":
                    continue
                if self.mode == "legacy_rfc3489" and dst_ep == ("127.0.0.2", self.primary_port):
                    continue
                mapped_ip, mapped_port = self._mapped_for(dst_ep, peer)
                if self.mode == "legacy_rfc3489":
                    attrs = _stun_addr_attr(0x0001, mapped_ip, mapped_port, xor_cookie=False)
                    attrs += _stun_addr_attr(0x0005, "127.0.0.2", self.alt_port, xor_cookie=False)
                    origin_attr = 0x0004
                else:
                    attrs = _stun_addr_attr(0x0020, mapped_ip, mapped_port, xor_cookie=True)
                    if self.mode != "no_other":
                        attrs += _stun_addr_attr(
                            0x802C, "127.0.0.2", self.alt_port, xor_cookie=False
                        )
                    origin_attr = 0x802B
                if change == 0x06:
                    if self.mode == "broken_ignore_change":
                        origin_ep = dst_ep
                        reply = _stun_response(
                            tid, attrs + _stun_addr_attr(origin_attr, origin_ep[0], origin_ep[1])
                        )
                        sock.sendto(reply, peer)
                    elif self.mode == "error_on_change":
                        sock.sendto(_stun_response(tid, b"", msg_type=0x0111), peer)
                    elif self.mode in ("open_internet", "full_cone", "legacy_rfc3489"):
                        origin_ep = ("127.0.0.2", self.alt_port)
                        reply = _stun_response(
                            tid, attrs + _stun_addr_attr(origin_attr, origin_ep[0], origin_ep[1])
                        )
                        self.sockets[origin_ep].sendto(reply, peer)
                elif change == 0x02:
                    if self.mode == "restricted_cone":
                        origin_ep = ("127.0.0.1", self.alt_port)
                        reply = _stun_response(
                            tid, attrs + _stun_addr_attr(origin_attr, origin_ep[0], origin_ep[1])
                        )
                        self.sockets[origin_ep].sendto(reply, peer)
                else:
                    reply = _stun_response(
                        tid, attrs + _stun_addr_attr(origin_attr, dst_ep[0], dst_ep[1])
                    )
                    sock.sendto(reply, peer)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *args):
        self._stop.set()
        self._thread.join(timeout=3)
        for sock in self.sockets.values():
            sock.close()


class MockHttpsEchoServer:
    """Local TLS HTTP/1.1 server returning a fixed IP text body."""

    def __init__(self, cert, key, body: str, chunked: bool = False):
        self.body = body.encode("ascii")
        self.chunked = chunked
        self._stop = threading.Event()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, raw):
        try:
            with raw:
                raw.settimeout(3)
                with self.ctx.wrap_socket(raw, server_side=True) as tls:
                    req = b""
                    while b"\r\n\r\n" not in req:
                        chunk = tls.recv(1024)
                        if not chunk:
                            return
                        req += chunk
                    if self.chunked:
                        payload = (
                            f"{len(self.body):x}\r\n".encode("ascii") + self.body + b"\r\n0\r\n\r\n"
                        )
                        response = (
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                            + payload
                        )
                    else:
                        response = (
                            f"HTTP/1.1 200 OK\r\nContent-Length: {len(self.body)}\r\nConnection: close\r\n\r\n".encode(
                                "ascii"
                            )
                            + self.body
                        )
                    tls.sendall(response)
        except OSError:
            pass

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *args):
        self._stop.set()
        self.listener.close()
        self._thread.join(timeout=3)


class MockSocks5Server:
    """Loopback SOCKS5 server with auth, TCP CONNECT forwarding and UDP ASSOCIATE relay."""

    def __init__(
        self,
        username="",
        password="",
        connect_routes=None,
        udp_enabled=True,
        unspecified_bind=True,
        v4_mapped_udp=False,
        rewrite_udp_source=False,
    ):
        self.username = username
        self.password = password
        self.connect_routes = connect_routes or {}
        self.udp_enabled = udp_enabled
        self.unspecified_bind = unspecified_bind
        self.v4_mapped_udp = v4_mapped_udp
        self.rewrite_udp_source = rewrite_udp_source
        self._stop = threading.Event()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _recv_exact(self, conn, n):
        out = b""
        while len(out) < n:
            chunk = conn.recv(n - len(out))
            if not chunk:
                raise EOFError
            out += chunk
        return out

    def _pipe(self, left, right):
        try:
            while True:
                r, _, _ = select.select([left, right], [], [], 2.0)
                if not r:
                    break
                for sock in r:
                    other = right if sock is left else left
                    data = sock.recv(4096)
                    if not data:
                        return
                    other.sendall(data)
        except OSError:
            pass

    def _handle(self, conn):
        try:
            with conn:
                conn.settimeout(5)
                ver, nmethods = self._recv_exact(conn, 2)
                if ver != 5:
                    return
                methods = self._recv_exact(conn, nmethods)
                need_auth = bool(self.username or self.password)
                wanted = 2 if need_auth else 0
                if wanted not in methods:
                    conn.sendall(b"\x05\xff")
                    return
                conn.sendall(bytes([5, wanted]))
                if need_auth:
                    aver = self._recv_exact(conn, 1)[0]
                    ulen = self._recv_exact(conn, 1)[0]
                    user = self._recv_exact(conn, ulen).decode("utf-8")
                    plen = self._recv_exact(conn, 1)[0]
                    pw = self._recv_exact(conn, plen).decode("utf-8")
                    if aver != 1 or user != self.username or pw != self.password:
                        conn.sendall(b"\x01\x01")
                        return
                    conn.sendall(b"\x01\x00")
                ver, cmd, _rsv, atyp = self._recv_exact(conn, 4)
                if atyp == 1:
                    host = socket.inet_ntop(socket.AF_INET, self._recv_exact(conn, 4))
                elif atyp == 3:
                    length = self._recv_exact(conn, 1)[0]
                    host = self._recv_exact(conn, length).decode("ascii")
                elif atyp == 4:
                    host = socket.inet_ntop(socket.AF_INET6, self._recv_exact(conn, 16))
                else:
                    return
                port = struct.unpack("!H", self._recv_exact(conn, 2))[0]
                if cmd == 1:
                    target = self.connect_routes.get((host, port))
                    if target is None:
                        conn.sendall(b"\x05\x04\x00\x01" + bytes(6))
                        return
                    with socket.create_connection(target, timeout=3) as upstream:
                        conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + b"\x00\x00")
                        self._pipe(conn, upstream)
                elif cmd == 3:
                    if not self.udp_enabled:
                        conn.sendall(b"\x05\x07\x00\x01" + bytes(6))
                        return
                    self._handle_udp_associate(conn)
                else:
                    conn.sendall(b"\x05\x07\x00\x01" + bytes(6))
        except (OSError, EOFError):
            pass

    def _handle_udp_associate(self, tcp_conn):
        relay_client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        relay_upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            relay_client.bind(("127.0.0.1", 0))
            relay_upstream.bind(("127.0.0.1", 0))
            relay_port = relay_client.getsockname()[1]
            bind_bytes = bytes(4) if self.unspecified_bind else socket.inet_aton("127.0.0.1")
            tcp_conn.sendall(
                b"\x05\x00\x00\x01" + bind_bytes + struct.pack("!H", relay_port)
            )
            client_peer = None
            last_dst = None
            while not self._stop.is_set():
                r, _, _ = select.select([tcp_conn, relay_client, relay_upstream], [], [], 0.1)
                if tcp_conn in r:
                    if not tcp_conn.recv(1):
                        break
                if relay_client in r:
                    packet, peer = relay_client.recvfrom(4096)
                    client_peer = peer
                    unpacked = network._unpack_socks5_udp(packet)
                    if unpacked:
                        dst_host, dst_port, payload = unpacked
                        last_dst = (dst_host, dst_port)
                        relay_upstream.sendto(payload, (dst_host, dst_port))
                if relay_upstream in r and client_peer is not None:
                    payload, (src_ip, src_port) = relay_upstream.recvfrom(4096)
                    if self.rewrite_udp_source and last_dst is not None:
                        src_ip, src_port = last_dst
                    if self.v4_mapped_udp:
                        addr = struct.pack("!12s4s", b"\x00" * 10 + b"\xff\xff", socket.inet_aton(src_ip))
                        header = b"\x00\x00\x00\x04" + addr + struct.pack("!H", src_port)
                    else:
                        header = b"\x00\x00\x00\x01" + socket.inet_aton(src_ip) + struct.pack("!H", src_port)
                    relay_client.sendto(header + payload, client_peer)
        finally:
            relay_client.close()
            relay_upstream.close()

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *args):
        self._stop.set()
        self.listener.close()
        self._thread.join(timeout=3)


class MockHttpsForwardProxy:
    """Loopback HTTPS CONNECT proxy piping raw TLS-in-TLS streams to local targets."""

    def __init__(self, cert, key, routes, expected_auth=None, status_override=None):
        self.routes = routes
        self.expected_auth = expected_auth
        self.status_override = status_override
        self._stop = threading.Event()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        self.ctx.set_alpn_protocols(["http/1.1"])
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        while not self._stop.is_set():
            try:
                raw, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(raw,), daemon=True).start()

    def _pipe(self, left, right):
        try:
            while True:
                r, _, _ = select.select([left, right], [], [], 2.0)
                if not r:
                    break
                for sock in r:
                    other = right if sock is left else left
                    data = sock.recv(4096)
                    if not data:
                        return
                    other.sendall(data)
        except OSError:
            pass

    def _handle(self, raw):
        try:
            with raw:
                raw.settimeout(4)
                with self.ctx.wrap_socket(raw, server_side=True) as tls:
                    req = b""
                    while b"\r\n\r\n" not in req:
                        chunk = tls.recv(1024)
                        if not chunk:
                            return
                        req += chunk
                    if self.status_override:
                        tls.sendall(self.status_override)
                        return
                    lines = req.decode("ascii").split("\r\n")
                    _, authority, _ = lines[0].split(" ", 2)
                    host, port_text = authority.rsplit(":", 1)
                    if self.expected_auth:
                        expected = "Proxy-Authorization: Basic " + base64.b64encode(
                            self.expected_auth.encode()
                        ).decode("ascii")
                        if expected not in lines:
                            tls.sendall(b"HTTP/1.1 407 Proxy Auth Required\r\n\r\n")
                            return
                    target = self.routes.get((host, int(port_text)))
                    if not target:
                        tls.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                        return
                    with socket.create_connection(target, timeout=3) as upstream:
                        tls.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        self._pipe(tls, upstream)
        except OSError:
            pass

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *args):
        self._stop.set()
        self.listener.close()
        self._thread.join(timeout=3)


class DiagnoseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root = Path(cls.tmp.name)
        cls.cert = cls.root / "test.crt"
        cls.key = cls.root / "test.key"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-days",
                "2",
                "-subj",
                "/CN=echo.example",
                "-addext",
                "subjectAltName=DNS:echo.example,DNS:proxy.example,IP:127.0.0.1",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-keyout",
                str(cls.key),
                "-out",
                str(cls.cert),
            ],
            check=True,
            capture_output=True,
        )

    def _run_diagnose(self, config: dict, env=None):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(config))
            out = io.StringIO()
            with (
                context.temporary(env or {}),
                patch.object(sys, "argv", ["network", str(path)]),
                contextlib.redirect_stdout(out),
            ):
                network.diagnose()
            fields = out.getvalue().split("\0")
            self.assertEqual(fields[-2:], ["READY", ""])
            body = fields[:-2]
            self.assertEqual(len(body) % 2, 0)
            return list(zip(body[::2], body[1::2], strict=True))

    def test_stun_classifies_all_nat_types_and_runs_filtering_before_mapping(self):
        cases = (
            ("open_internet", "success", "Open Internet"),
            ("symmetric_firewall", "warning", "Symmetric UDP Firewall"),
            ("full_cone", "success", "Full Cone NAT"),
            ("restricted_cone", "warning", "Restricted Cone NAT"),
            ("port_restricted_cone", "warning", "Port Restricted Cone NAT"),
            ("symmetric_adm", "warning", "Symmetric NAT"),
            ("symmetric_apdm", "warning", "Symmetric NAT"),
            ("legacy_rfc3489", "success", "Full Cone NAT"),
        )
        for mode, expected_level, expected_label in cases:
            with self.subTest(mode=mode), MockStunServer(mode) as stun:
                result = network._probe_stun_nat([stun.primary], timeout=0.15)
                self.assertEqual(result["status"], "ok", result)
                self.assertEqual(result["level"], expected_level)
                self.assertIn(expected_label, result["label"])
                # Filtering CHANGE-REQUEST must happen BEFORE any packet is sent to alt IP (127.0.0.2).
                change_indices = [i for i, (_, flag) in enumerate(stun.events) if flag != 0]
                alt_ip_indices = [i for i, (ep, _) in enumerate(stun.events) if ep[0] == "127.0.0.2"]
                self.assertTrue(change_indices, stun.events)
                if alt_ip_indices:
                    self.assertLess(max(change_indices), min(alt_ip_indices))

    def test_stun_rejects_broken_server_and_falls_back_to_next_candidate(self):
        for broken_mode in ("broken_ignore_change", "error_on_change", "no_other", "blocked"):
            with (
                self.subTest(broken_mode=broken_mode),
                MockStunServer(broken_mode) as broken,
                MockStunServer("full_cone") as good,
            ):
                result = network._probe_stun_nat([broken.primary, good.primary], timeout=0.15)
                self.assertEqual(result["status"], "ok")
                self.assertIn("Full Cone NAT", result["label"])

        # When only a broken server exists, it must NOT falsely report Full Cone.
        with MockStunServer("broken_ignore_change") as broken:
            result = network._probe_stun_nat([broken.primary], timeout=0.15)
            self.assertEqual(result["status"], "unsupported_change")
            level, text = network._format_nat_result(result)
            self.assertEqual(level, "warning")
            self.assertNotIn("Full Cone", text)

        with MockStunServer("blocked") as blocked:
            result = network._probe_stun_nat([blocked.primary], timeout=0.12)
            self.assertEqual(result["status"], "blocked")
            level, text = network._format_nat_result(result)
            self.assertEqual(level, "warning")
            self.assertIn("UDP Blocked", text)

    def test_socks5_udp_associate_stun_handles_unspecified_bind_and_v4_mapped(self):
        for unspecified, v4_mapped, rewrite_src in (
            (True, False, False),
            (False, True, False),
            (True, False, True),
        ):
            with (
                self.subTest(unspecified=unspecified, v4_mapped=v4_mapped, rewrite_src=rewrite_src),
                MockStunServer("full_cone") as stun,
                MockSocks5Server(
                    username="u",
                    password="p",
                    udp_enabled=True,
                    unspecified_bind=unspecified,
                    v4_mapped_udp=v4_mapped,
                    rewrite_udp_source=rewrite_src,
                ) as socks,
            ):
                with network._socks5_udp_associate("127.0.0.1", socks.port, "u", "p", 3.0) as relay:
                    result = network._probe_stun_nat([stun.primary], socks5_relay=relay, timeout=0.2)
                self.assertEqual(result["status"], "ok")
                self.assertIn("Full Cone NAT", result["label"])

        # Even when SOCKS5 rewrites UDP source headers, a broken STUN server whose
        # RESPONSE-ORIGIN stays on primary must still be rejected (no false Full Cone).
        with (
            MockStunServer("broken_ignore_change") as broken,
            MockSocks5Server(
                username="u", password="p", udp_enabled=True, rewrite_udp_source=True
            ) as socks,
        ):
            with network._socks5_udp_associate("127.0.0.1", socks.port, "u", "p", 3.0) as relay:
                result = network._probe_stun_nat([broken.primary], socks5_relay=relay, timeout=0.2)
            self.assertEqual(result["status"], "unsupported_change")

    def test_https_tls_in_tls_echo_and_chunked_decoding(self):
        with (
            MockHttpsEchoServer(self.cert, self.key, "192.0.2.77\n", chunked=True) as echo_v4,
            MockHttpsEchoServer(self.cert, self.key, "2001:db8::77\n", chunked=False) as echo_v6,
            MockHttpsForwardProxy(
                self.cert,
                self.key,
                routes={
                    ("echo.example", echo_v4.port): ("127.0.0.1", echo_v4.port),
                    ("echo.example", echo_v6.port): ("127.0.0.1", echo_v6.port),
                },
                expected_auth="user:secret-pass",
            ) as proxy,
            patch.dict(os.environ, {"SSL_CERT_FILE": str(self.cert)}),
            patch.object(network, "_IPV4_ECHO_TARGETS", (("echo.example", echo_v4.port, "/"),)),
            patch.object(network, "_IPV6_ECHO_TARGETS", (("echo.example", echo_v6.port, "/"),)),
            patch.object(
                network,
                "_DNS_PROBE_DOMAINS",
                ("localhost",),
            ),
        ):
            config = {
                "dns": {"strategy": "ipv4_only", "servers": [{"tag": "local", "type": "local"}]},
                "inbounds": [],
                "outbounds": [
                    {
                        "type": "http",
                        "tag": "ai-socks",
                        "server": "127.0.0.1",
                        "server_port": proxy.port,
                        "username": "user",
                        "password": "secret-pass",
                        "tls": {
                            "enabled": True,
                            "server_name": "proxy.example",
                            "certificate_path": str(self.cert),
                        },
                    }
                ],
            }
            records = self._run_diagnose(config)
        levels = [level for level, _ in records]
        joined = "\n".join(text for _, text in records)
        self.assertNotIn("error", levels, records)
        self.assertIn("192.0.2.77", joined)
        self.assertIn("2001:db8::77", joined)
        self.assertIn("HTTPS 代理不支持 UDP", joined)
        self.assertNotIn("secret-pass", joined)

    def test_diagnose_https_warns_without_failing_for_insecure_or_unsupported_alpn(self):
        with (
            MockHttpsEchoServer(self.cert, self.key, "192.0.2.88\n") as echo_v4,
            MockHttpsForwardProxy(
                self.cert,
                self.key,
                routes={("echo.example", echo_v4.port): ("127.0.0.1", echo_v4.port)},
            ) as proxy,
            patch.dict(os.environ, {"SSL_CERT_FILE": str(self.cert)}),
            patch.object(network, "_IPV4_ECHO_TARGETS", (("echo.example", echo_v4.port, "/"),)),
            patch.object(network, "_IPV6_ECHO_TARGETS", ()),
            patch.object(network, "_DNS_PROBE_DOMAINS", ("localhost",)),
        ):
            config = {
                "inbounds": [],
                "outbounds": [
                    {
                        "type": "http",
                        "tag": "insecure-https",
                        "server": "127.0.0.1",
                        "server_port": proxy.port,
                        "tls": {"enabled": True, "server_name": "wrong.example", "insecure": True},
                    },
                    {
                        "type": "http",
                        "tag": "h2-https",
                        "server": "127.0.0.1",
                        "server_port": proxy.port,
                        "tls": {"enabled": True, "alpn": ["h2"]},
                    },
                ],
            }
            records = self._run_diagnose(config)
        levels = [level for level, _ in records]
        joined = "\n".join(text for _, text in records)
        self.assertNotIn("error", levels, records)
        self.assertIn("tls.insecure", joined)
        self.assertIn("192.0.2.88", joined)
        self.assertIn("跳过自动探测", joined)

    def test_diagnose_full_pipeline_mixed_outbounds_nat_and_duplicate_ip_warning(self):
        real_getaddrinfo = socket.getaddrinfo

        def fake_getaddrinfo(host, port, family=0, *args, **kwargs):
            if host == "example.com":
                if family == socket.AF_INET:
                    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", 443))]
                if family == socket.AF_INET6:
                    return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1::1", 443, 0, 0))]
            return real_getaddrinfo(host, port, family, *args, **kwargs)

        with (
            MockStunServer("full_cone") as stun_fc,
            MockHttpsEchoServer(self.cert, self.key, "198.51.100.10\n") as echo_shared,
            MockHttpsEchoServer(self.cert, self.key, "203.0.113.99\n") as echo_direct,
            MockSocks5Server(
                username="guser",
                password="g-secret-value",
                connect_routes={("echo.example", echo_shared.port): ("127.0.0.1", echo_shared.port)},
                udp_enabled=True,
            ) as socks_udp,
            MockSocks5Server(
                username="ouser",
                password="o-secret-value",
                connect_routes={("echo.example", echo_shared.port): ("127.0.0.1", echo_shared.port)},
                udp_enabled=False,
            ) as socks_no_udp,
            patch.dict(os.environ, {"SSL_CERT_FILE": str(self.cert)}),
            patch.object(network, "_IPV4_ECHO_TARGETS", (("echo.example", echo_shared.port, "/"),)),
            patch.object(network, "_IPV6_ECHO_TARGETS", ()),
            patch.object(
                network,
                "_connect_family",
                side_effect=lambda h, p, fam, timeout=5.0: socket.create_connection(
                    ("127.0.0.1", echo_direct.port), timeout=timeout
                ),
            ),
            patch("socket.getaddrinfo", side_effect=fake_getaddrinfo),
        ):
            config = {
                "dns": {"strategy": "ipv4_only", "servers": [{"tag": "local", "type": "local"}]},
                "inbounds": [],
                "outbounds": [
                    {"type": "direct", "tag": "direct"},
                    {
                        "type": "socks",
                        "tag": "google-socks",
                        "server": "127.0.0.1",
                        "server_port": socks_udp.port,
                        "username": "guser",
                        "password": "g-secret-value",
                    },
                    {
                        "type": "socks",
                        "tag": "other-socks",
                        "server": "127.0.0.1",
                        "server_port": socks_no_udp.port,
                        "username": "ouser",
                        "password": "o-secret-value",
                    },
                ],
            }
            records = self._run_diagnose(
                config, env={"STUN_SERVER": f"127.0.0.1:{stun_fc.primary_port}"}
            )

        levels = [level for level, _ in records]
        joined = "\n".join(text for _, text in records)
        self.assertNotIn("error", levels, records)
        self.assertIn("IPv4 解析正常", joined)
        self.assertIn("203.0.113.99", joined)
        self.assertIn("Full Cone NAT", joined)
        self.assertIn("不支持或拒绝 UDP ASSOCIATE", joined)
        self.assertIn("共用 IPv4（198.51.100.10）", joined)
        self.assertNotIn("g-secret-value", joined)
        self.assertNotIn("o-secret-value", joined)

    def test_diagnose_reports_hard_errors_on_auth_failure_and_bad_stun_server(self):
        with (
            MockHttpsForwardProxy(
                self.cert,
                self.key,
                routes={},
                status_override=b"HTTP/1.1 407 leaked-proxy-secret\r\n\r\n",
            ) as bad_https,
            MockSocks5Server(username="right", password="right-password") as bad_socks,
        ):
            config = {
                "dns": {"strategy": "ipv4_only", "servers": [{"tag": "local", "type": "local"}]},
                "inbounds": [],
                "outbounds": [
                    {
                        "type": "http",
                        "tag": "ai-socks",
                        "server": "127.0.0.1",
                        "server_port": bad_https.port,
                        "username": "user",
                        "password": "my-secret-password",
                        "tls": {
                            "enabled": True,
                            "server_name": "proxy.example",
                            "certificate_path": str(self.cert),
                        },
                    },
                    {
                        "type": "socks",
                        "tag": "google-socks",
                        "server": "127.0.0.1",
                        "server_port": bad_socks.port,
                        "username": "wrong",
                        "password": "wrong-secret-password",
                    },
                ],
            }
            records = self._run_diagnose(config)
        errors = [text for level, text in records if level == "error"]
        joined = "\n".join(text for _, text in records)
        self.assertTrue(any("HTTP 407" in line for line in errors), errors)
        self.assertTrue(any("authentication rejected" in line for line in errors), errors)
        self.assertNotIn("leaked-proxy-secret", joined)
        self.assertNotIn("my-secret-password", joined)
        self.assertNotIn("wrong-secret-password", joined)

        # Invalid STUN_SERVER fails cleanly with an error record + READY.
        bad_stun_records = self._run_diagnose({"inbounds": [], "outbounds": []}, env={"STUN_SERVER": "bad:99999"})
        self.assertTrue(any(level == "error" and "STUN_SERVER" in text for level, text in bad_stun_records))

    def test_diagnose_reality_verifies_tls13_and_h2_alpn_against_real_openssl(self):
        def start_tls_server(alpn, tls13=True):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            if tls13:
                ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            else:
                ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(self.cert, self.key)
            if alpn:
                ctx.set_alpn_protocols(alpn)
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0))
            srv.listen(4)
            srv.settimeout(3.0)
            port = srv.getsockname()[1]

            def serve():
                try:
                    conn, _ = srv.accept()
                    with conn:
                        conn.settimeout(3.0)
                        with ctx.wrap_socket(conn, server_side=True) as tls:
                            tls.recv(16)
                except OSError:
                    pass
                finally:
                    srv.close()

            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            return thread, port

        cases = (
            (["h2"], True, "success", "TLS 1.3 + h2"),
            (["http/1.1"], True, "error", "ALPN h2"),
            (None, True, "error", "ALPN h2"),
            (["h2"], False, "error", "TLS 1.3 或证书校验失败"),
        )
        for alpn, tls13, expected_level, expected_text in cases:
            with self.subTest(alpn=alpn, tls13=tls13):
                thread, port = start_tls_server(alpn, tls13=tls13)
                try:
                    config = {
                        "inbounds": [
                            {
                                "type": "vless",
                                "tag": "vless-reality",
                                "tls": {
                                    "enabled": True,
                                    "server_name": "127.0.0.1",
                                    "reality": {
                                        "enabled": True,
                                        "handshake": {"server": "127.0.0.1", "server_port": port},
                                    },
                                },
                            }
                        ],
                        "outbounds": [],
                    }
                    with (
                        patch.dict(os.environ, {"SSL_CERT_FILE": str(self.cert)}),
                        patch.object(network, "_DNS_PROBE_DOMAINS", ("localhost",)),
                    ):
                        records = self._run_diagnose(config)
                    reality_lines = [
                        (level, text) for level, text in records if "vless-reality" in text
                    ]
                    self.assertEqual(len(reality_lines), 1, records)
                    self.assertEqual(reality_lines[0][0], expected_level, reality_lines)
                    self.assertIn(expected_text, reality_lines[0][1])
                finally:
                    thread.join(timeout=3.0)

    def test_diagnose_dns_reports_private_warning_and_failure_error(self):
        real_getaddrinfo = socket.getaddrinfo
        with patch(
            "socket.getaddrinfo",
            side_effect=lambda *a, **k: (_ for _ in ()).throw(socket.gaierror("fail")),
        ):
            records = self._run_diagnose({"inbounds": [], "outbounds": []})
        self.assertTrue(
            any(level == "error" and "无法解析 IPv4" in text for level, text in records), records
        )

        with patch(
            "socket.getaddrinfo",
            side_effect=lambda host, port, family=0, *a, **k: (
                [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
                if family == socket.AF_INET
                else real_getaddrinfo(host, port, family, *a, **k)
            ),
        ):
            records = self._run_diagnose({"inbounds": [], "outbounds": []})
        self.assertTrue(
            any(level == "warning" and "非公网地址" in text for level, text in records), records
        )

    def test_standalone_release_bundle_supports_diagnose(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            release = root / "standalone.sh"
            release.write_text(
                bundle_script((ROOT / "boxsteward.sh").read_text(), ROOT / "lib/boxsteward")
            )
            config = root / "config.json"
            config.write_text(json.dumps({"inbounds": [], "outbounds": []}))
            library = release.read_text().split('\ncase "${1:')[0]
            entry = root / "invoke.sh"
            entry.write_text(
                library
                + f'\nSTUN_SERVER="bad:99999" python_module network diagnose "{config}"\n'
            )
            result = subprocess.run(
                ["bash", str(entry)], capture_output=True, text=True, cwd=root, timeout=10
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("STUN_SERVER", result.stdout)
            self.assertTrue(result.stdout.endswith("READY\0"))
