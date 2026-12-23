"""Network validation, configured connection probes and functional diagnostics."""

import base64
import contextlib
import http.client
import ipaddress
import json
import os
import pathlib
import re
import socket
import ssl
import struct
import subprocess
import sys
import time

_DEFAULT_STUN_SERVERS = (
    ("stun.hot-chilli.net", 3478),
    ("stun.miwifi.com", 3478),
    ("stun.sipgate.net", 3478),
    ("stun.qq.com", 3478),
)
_IPV4_ECHO_TARGETS = (
    ("api4.ipify.org", 443, "/"),
    ("ipv4.icanhazip.com", 443, "/"),
    ("checkip.amazonaws.com", 443, "/"),
    ("ifconfig.me", 443, "/ip"),
)
_IPV6_ECHO_TARGETS = (
    ("api6.ipify.org", 443, "/"),
    ("ipv6.icanhazip.com", 443, "/"),
)
_DNS_PROBE_DOMAINS = ("example.com", "cloudflare.com")

_STUN_MAGIC = 0x2112A442
_STUN_BINDING_REQUEST = 0x0001
_STUN_BINDING_RESPONSE = 0x0101
_STUN_BINDING_ERROR = 0x0111
_STUN_ATTR_MAPPED_ADDRESS = 0x0001
_STUN_ATTR_CHANGE_REQUEST = 0x0003
_STUN_ATTR_SOURCE_ADDRESS = 0x0004
_STUN_ATTR_CHANGED_ADDRESS = 0x0005
_STUN_ATTR_XOR_MAPPED_ADDRESS = 0x0020
_STUN_ATTR_RESPONSE_ORIGIN = 0x802B
_STUN_ATTR_OTHER_ADDRESS = 0x802C
_STUN_CHANGE_IP_PORT = 0x06
_STUN_CHANGE_PORT = 0x02


class _UnsupportedProbeError(Exception):
    """Raised when an outbound uses advanced settings that this probe cannot reproduce."""


class _SocksReplyError(Exception):
    """Raised when a SOCKS5 server rejects a command with a non-zero reply code."""

    def __init__(self, code: int):
        super().__init__(f"SOCKS reply {code}")
        self.code = code


class _HttpConnectStatusError(Exception):
    """Raised when an HTTPS proxy returns a non-2xx CONNECT status code."""

    def __init__(self, status: int):
        super().__init__(f"HTTP {status}")
        self.status = status


def https_insecure_warning(outbound: dict):
    """Return a prominent warning when an HTTPS outbound disables certificate checks."""
    tls = outbound.get("tls") or {}
    if (
        outbound.get("type") != "http"
        or tls.get("enabled") is not True
        or tls.get("insecure") is not True
    ):
        return None
    label = json.dumps(outbound.get("tag", "未命名"), ensure_ascii=False)
    return (
        "警告：HTTPS 出口 "
        + label
        + " 启用了 tls.insecure，TLS 证书校验已关闭；密码和流量可能被中间人截获。"
    )


def _recv_exact(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ValueError("upstream closed the connection")
        data += chunk
    return data


def _socks5_handshake(sock, user_bytes: bytes, pass_bytes: bytes):
    authenticated = bool(user_bytes or pass_bytes)
    if authenticated and not (1 <= len(user_bytes) <= 255 and 1 <= len(pass_bytes) <= 255):
        raise ValueError("SOCKS5 username/password must each contain 1-255 UTF-8 bytes.")
    method = b"\x02" if authenticated else b"\x00"
    sock.sendall(b"\x05\x01" + method)
    if _recv_exact(sock, 2) != b"\x05" + method:
        raise ValueError("upstream did not accept the configured authentication method")
    if authenticated:
        sock.sendall(
            b"\x01" + bytes([len(user_bytes)]) + user_bytes + bytes([len(pass_bytes)]) + pass_bytes
        )
        if _recv_exact(sock, 2) != b"\x01\x00":
            raise ValueError("authentication rejected")


def _encode_socks5_address(host: str, port: int) -> bytes:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        encoded = host.encode("ascii")
        if not 1 <= len(encoded) <= 255:
            raise ValueError("invalid SOCKS target host") from None
        return b"\x03" + bytes([len(encoded)]) + encoded + struct.pack("!H", port)
    if ip.version == 4:
        return b"\x01" + ip.packed + struct.pack("!H", port)
    return b"\x04" + ip.packed + struct.pack("!H", port)


def _socks5_read_reply(sock):
    version, reply, reserved, atyp = _recv_exact(sock, 4)
    if version != 5 or reserved != 0:
        raise ValueError("invalid SOCKS5 reply header")
    if atyp == 1:
        bound_host = socket.inet_ntop(socket.AF_INET, _recv_exact(sock, 4))
    elif atyp == 4:
        bound_host = socket.inet_ntop(socket.AF_INET6, _recv_exact(sock, 16))
    elif atyp == 3:
        length = _recv_exact(sock, 1)[0]
        bound_host = _recv_exact(sock, length).decode("ascii", errors="replace")
    else:
        raise ValueError("invalid SOCKS address type")
    bound_port = struct.unpack("!H", _recv_exact(sock, 2))[0]
    return reply, bound_host, bound_port


def _socks5_connect(host, port, user, password, target_host, target_port, timeout=10.0):
    user_bytes, pass_bytes = user.encode("utf-8"), password.encode("utf-8")
    if (user_bytes or pass_bytes) and not (
        1 <= len(user_bytes) <= 255 and 1 <= len(pass_bytes) <= 255
    ):
        raise ValueError("SOCKS5 username/password must each contain 1-255 UTF-8 bytes.")
    started = time.monotonic()
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        _socks5_handshake(sock, user_bytes, pass_bytes)
        sock.sendall(b"\x05\x01\x00" + _encode_socks5_address(target_host, target_port))
        reply, _, _ = _socks5_read_reply(sock)
        if reply != 0:
            raise _SocksReplyError(reply)
    except BaseException:
        sock.close()
        raise
    return sock, round((time.monotonic() - started) * 1000, 1)


@contextlib.contextmanager
def _socks5_udp_associate(host, port, user, password, timeout=5.0):
    user_bytes, pass_bytes = user.encode("utf-8"), password.encode("utf-8")
    tcp = socket.create_connection((host, port), timeout=timeout)
    try:
        tcp.settimeout(timeout)
        _socks5_handshake(tcp, user_bytes, pass_bytes)
        tcp.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        reply, bound_host, bound_port = _socks5_read_reply(tcp)
        if reply != 0:
            raise _SocksReplyError(reply)
        if not 1 <= bound_port <= 65535:
            raise ValueError("SOCKS5 UDP relay returned an invalid port")
        relay_host = bound_host
        try:
            if ipaddress.ip_address(bound_host).is_unspecified:
                relay_host = tcp.getpeername()[0]
        except ValueError:
            pass
        # Keep the TCP control channel open for the lifetime of the UDP association (RFC 1928).
        yield relay_host, bound_port
    finally:
        tcp.close()


def _pack_socks5_udp(dst_ip: str, dst_port: int, payload: bytes) -> bytes:
    return b"\x00\x00\x00" + _encode_socks5_address(dst_ip, dst_port) + payload


def _unpack_socks5_udp(packet: bytes):
    if len(packet) < 10 or packet[2] != 0:
        return None
    atyp = packet[3]
    if atyp == 1:
        if len(packet) < 10:
            return None
        src_host = socket.inet_ntop(socket.AF_INET, packet[4:8])
        offset = 8
    elif atyp == 4:
        if len(packet) < 22:
            return None
        addr = ipaddress.IPv6Address(packet[4:20])
        src_host = str(addr.ipv4_mapped or addr)
        offset = 20
    elif atyp == 3:
        length = packet[4]
        if len(packet) < 7 + length:
            return None
        src_host = packet[5 : 5 + length].decode("ascii", errors="replace")
        offset = 5 + length
    else:
        return None
    src_port = struct.unpack("!H", packet[offset : offset + 2])[0]
    return src_host, src_port, packet[offset + 2 :]


def check_socks():
    from boxsteward.context import context

    prefix = context.require("SOCKS_PROFILE").upper() + "_SOCKS"
    e = context
    user, password = e[prefix + "_USER"], e[prefix + "_PASS"]
    user_bytes, pass_bytes = user.encode(), password.encode()
    if (user_bytes or pass_bytes) and not (
        1 <= len(user_bytes) <= 255 and 1 <= len(pass_bytes) <= 255
    ):
        sys.exit("SOCKS5 username/password must each contain 1-255 UTF-8 bytes.")
    try:
        sock, _ = _socks5_connect(
            e[prefix + "_HOST"], int(e[prefix + "_PORT"]), user, password, "example.com", 443, 10.0
        )
        sock.close()
    except _SocksReplyError as exc:
        sys.exit(f"SOCKS5 check failed: CONNECT failed ({exc})")
    except (OSError, ValueError) as exc:
        sys.exit(f"SOCKS5 check failed: {exc}")


def _prepare_https_outbound(outbound: dict):
    """Validate an HTTPS outbound and build its TLS context without connecting."""
    host, port = outbound.get("server"), outbound.get("server_port")
    tls = outbound.get("tls") or {}
    user, password = outbound.get("username", ""), outbound.get("password", "")
    if not isinstance(host, str) or not host or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("HTTPS proxy address or port is invalid.")
    if any(not isinstance(value, str) or "\0" in value for value in (host, user, password)):
        raise ValueError("HTTPS proxy contains an invalid string.")
    if ":" in user:
        raise ValueError("HTTPS Basic authorization username cannot contain a colon.")
    if not isinstance(tls, dict) or tls.get("enabled") is not True:
        raise ValueError("HTTPS proxy requires enabled TLS.")
    supported = {
        "enabled",
        "server_name",
        "insecure",
        "certificate_path",
        "certificate",
        "alpn",
        "min_version",
        "max_version",
        "handshake_timeout",
    }
    unsupported = [
        key
        for key, value in tls.items()
        if key not in supported and value not in (None, False, "", [], {})
    ]
    if unsupported:
        raise _UnsupportedProbeError(
            "HTTPS probe cannot reproduce these TLS settings: " + ", ".join(sorted(unsupported))
        )
    if outbound.get("version") not in (None, 0, 1):
        raise _UnsupportedProbeError(
            "HTTPS probe only supports HTTP/1.1 CONNECT; configured HTTP version requires manual verification."
        )
    if outbound.get("path") or outbound.get("headers"):
        raise _UnsupportedProbeError(
            "HTTPS probe cannot reproduce custom CONNECT path/headers; verify this proxy manually."
        )
    name = tls.get("server_name") or host
    if not isinstance(name, str) or not name or any(char in name for char in ("\0", "\r", "\n")):
        raise ValueError("HTTPS proxy TLS server_name is invalid.")
    if "insecure" in tls and type(tls["insecure"]) is not bool:
        raise ValueError("HTTPS proxy TLS insecure must be a boolean.")
    if tls.get("alpn") not in (None, [], ["http/1.1"]):
        raise _UnsupportedProbeError(
            "HTTPS probe only supports HTTP/1.1 ALPN; configured ALPN requires manual verification."
        )
    timeout = 10.0
    if tls.get("handshake_timeout"):
        duration = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)(ms|s|m)", str(tls["handshake_timeout"]))
        if not duration:
            raise ValueError("HTTPS proxy TLS handshake_timeout is unsupported.")
        timeout = float(duration[1]) * {"ms": 0.001, "s": 1, "m": 60}[duration[2]]
        if timeout <= 0:
            raise ValueError("HTTPS proxy TLS handshake_timeout must be positive.")

    certificate = tls.get("certificate")
    # sing-box replaces its root pool when custom CA material is provided.
    ssl_ctx = (
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if certificate or tls.get("certificate_path")
        else ssl.create_default_context()
    )
    if tls.get("insecure"):
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE
    if certificate:
        if isinstance(certificate, list) and all(isinstance(line, str) for line in certificate):
            certificate = "\n".join(certificate)
        if not isinstance(certificate, str):
            raise ValueError("invalid inline CA certificate")
        ssl_ctx.load_verify_locations(cadata=certificate)
    elif tls.get("certificate_path"):
        ssl_ctx.load_verify_locations(cafile=tls["certificate_path"])
    versions = {
        "1.0": ssl.TLSVersion.TLSv1,
        "1.1": ssl.TLSVersion.TLSv1_1,
        "1.2": ssl.TLSVersion.TLSv1_2,
        "1.3": ssl.TLSVersion.TLSv1_3,
    }
    for key, attribute in (
        ("min_version", "minimum_version"),
        ("max_version", "maximum_version"),
    ):
        if tls.get(key):
            if tls[key] not in versions:
                raise ValueError("unsupported TLS version")
            setattr(ssl_ctx, attribute, versions[tls[key]])
    ssl_ctx.set_alpn_protocols(["http/1.1"])
    return host, port, name, user, password, timeout, ssl_ctx


def _read_connect_status(sock) -> int:
    """Read an HTTP/1.x CONNECT response header block without buffering past CRLFCRLF."""
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(1)
        if not chunk:
            raise http.client.HTTPException("closed")
        buf.extend(chunk)
        if len(buf) > 16384:
            raise http.client.HTTPException("header too large")
    status_line = bytes(buf).split(b"\r\n", 1)[0]
    match = re.match(rb"^HTTP/1\.[01]\s+([1-5][0-9]{2})(?:\s|$)", status_line)
    if not match:
        raise http.client.HTTPException("invalid status line")
    return int(match.group(1))


def _https_connect(
    host, port, name, user, password, handshake_timeout, ssl_ctx, target_host, target_port, io_timeout=10.0
):
    authority = f"[{target_host}]:{target_port}" if ":" in target_host else f"{target_host}:{target_port}"
    request = f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
    if user or password:
        token = base64.b64encode((user + ":" + password).encode()).decode("ascii")
        request += "Proxy-Authorization: Basic " + token + "\r\n"
    request += "\r\n"
    started = time.monotonic()
    raw = socket.create_connection((host, port), timeout=io_timeout)
    sock = None
    try:
        raw.settimeout(handshake_timeout)
        sock = ssl_ctx.wrap_socket(raw, server_hostname=name)
        sock.settimeout(io_timeout)
        sock.sendall(request.encode("ascii"))
        status = _read_connect_status(sock)
        if not 200 <= status < 300:
            raise _HttpConnectStatusError(status)
    except BaseException:
        if sock is not None:
            sock.close()
        else:
            raw.close()
        raise
    return sock, round((time.monotonic() - started) * 1000, 1)


def check_https(outbound: dict):
    """Verify the configured TLS proxy and perform an authenticated HTTP/1.1 CONNECT."""
    try:
        host, port, name, user, password, timeout, ssl_ctx = _prepare_https_outbound(outbound)
    except _UnsupportedProbeError as error:
        sys.exit(str(error))
    except (ValueError, TypeError) as error:
        message = str(error)
        if message.startswith("HTTPS "):
            sys.exit(message)
        sys.exit(
            "HTTPS proxy connection/TLS check failed; check reachability, CA files and TLS settings."
        )
    except OSError:
        sys.exit(
            "HTTPS proxy connection/TLS check failed; check reachability, CA files and TLS settings."
        )
    try:
        sock, _ = _https_connect(
            host, port, name, user, password, timeout, ssl_ctx, "example.com", 443, 10.0
        )
        sock.close()
    except _HttpConnectStatusError as error:
        sys.exit("HTTPS CONNECT failed: HTTP " + str(error.status) + ".")
    except ssl.SSLCertVerificationError as error:
        sys.exit(
            "HTTPS proxy TLS certificate verification failed (code " + str(error.verify_code) + ")."
        )
    except http.client.HTTPException:
        # A proxy may echo credentials in a malformed status line; never print that response.
        sys.exit("HTTPS CONNECT response is invalid or prematurely closed.")
    except (OSError, ValueError, TypeError):
        sys.exit(
            "HTTPS proxy connection/TLS check failed; check reachability, CA files and TLS settings."
        )


def check_proxy():
    """Use the protocol chosen for a profile while preserving legacy SOCKS variables."""
    from boxsteward.context import context

    profile = context.require("SOCKS_PROFILE").upper()
    protocol = context.get(profile + "_PROXY_PROTOCOL", "socks5")
    if protocol == "socks5":
        check_socks()
        return
    if protocol != "https":
        sys.exit("Unsupported proxy protocol; choose socks5 or https.")
    prefix = profile + "_SOCKS"
    try:
        tls = json.loads(context.get(profile + "_PROXY_TLS") or "{}")
        if not isinstance(tls, dict):
            raise ValueError("TLS settings must be an object")
        tls = {**tls, "enabled": True}
        http = json.loads(context.get(profile + "_PROXY_HTTP") or "{}")
        if not isinstance(http, dict):
            sys.exit("HTTPS proxy HTTP settings must be a JSON object.")
        if set(http) - {"path", "headers", "version"}:
            sys.exit(
                "Unsupported HTTPS proxy HTTP setting; allowed fields are path, headers and version."
            )
        name = context.get(profile + "_PROXY_SNI")
        if name:
            tls["server_name"] = name
        outbound = {
            "type": "http",
            "server": context.require(prefix + "_HOST"),
            "server_port": int(context.require(prefix + "_PORT")),
            "username": context.require(prefix + "_USER"),
            "password": context.require(prefix + "_PASS"),
            "tls": tls,
            **http,
        }
    except (ValueError, KeyError):
        sys.exit("HTTPS proxy profile contains invalid address/TLS/HTTP settings.")
    check_https(outbound)


def public_ipv4():
    from boxsteward.context import context

    try:
        ip = ipaddress.IPv4Address(context.require("SERVER_IP"))
        if not ip.is_global:
            raise ValueError("not public")
    except Exception as e:
        sys.exit(
            f"Cannot identify public IPv4 ({e}); set SERVER_IP=<your server public IP> and retry."
        )


def connection_probes():
    config = json.loads(pathlib.Path(sys.argv[1]).read_text())
    probes = []
    for outbound in config.get("outbounds", []):
        if outbound.get("type") == "http":
            label = json.dumps(outbound.get("tag", "未命名"), ensure_ascii=False)
            if (outbound.get("tls") or {}).get("enabled"):
                warning = https_insecure_warning(outbound)
                if warning:
                    print("⚠ " + warning, file=sys.stderr)
                print("检查 HTTPS 出口：" + label, file=sys.stderr)
                check_https(outbound)
            else:
                print("非 TLS HTTP 出口跳过 HTTPS 探测：" + label, file=sys.stderr)
            continue
        if outbound.get("type") != "socks":
            continue
        if str(outbound.get("version", "5")) != "5":
            print(
                "非 SOCKS5 出站跳过协议探测："
                + json.dumps(outbound.get("tag", "未命名"), ensure_ascii=False),
                file=sys.stderr,
            )
            continue
        host, port = outbound.get("server"), outbound.get("server_port")
        user, password = outbound.get("username", ""), outbound.get("password", "")
        if not isinstance(host, str) or not host or type(port) is not int or not 1 <= port <= 65535:
            sys.exit("SOCKS5 出站地址或端口无效。")
        if any(not isinstance(value, str) or "\0" in value for value in (host, user, password)):
            sys.exit("SOCKS5 出站包含无效字符串。")
        label = json.dumps(outbound.get("tag", "未命名"), ensure_ascii=False)
        probes.append((label, host, str(port), user, password))
    if not probes:
        print("未配置 SOCKS5 出站，跳过 SOCKS5 连通性探测。", file=sys.stderr)
    reality_count = 0
    for inbound in config.get("inbounds", []):
        label = json.dumps(inbound.get("tag", inbound.get("type", "未命名")), ensure_ascii=False)
        tls = inbound.get("tls") or {}
        if not tls.get("enabled"):
            continue
        reality = tls.get("reality") or {}
        if reality.get("enabled"):
            reality_count += 1
            handshake = reality.get("handshake") or {}
            host, port = handshake.get("server"), handshake.get("server_port")
            if (
                not isinstance(host, str)
                or not host
                or type(port) is not int
                or not 1 <= port <= 65535
            ):
                sys.exit("Reality 握手目标地址或端口无效。")
            name = tls.get("server_name") or host
            endpoint = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
            args = [
                "openssl",
                "s_client",
                "-connect",
                endpoint,
                "-tls1_3",
                "-verify_return_error",
                "-brief",
            ]
            try:
                ipaddress.ip_address(name)
            except ValueError:
                args += ["-servername", name, "-verify_hostname", name]
            else:
                args += ["-verify_ip", name]
            print("检查 Reality 握手目标 " + label + "：" + endpoint, file=sys.stderr)
            try:
                result = subprocess.run(args, input="", text=True, capture_output=True, timeout=12)
            except (OSError, subprocess.TimeoutExpired):
                sys.exit("Reality 握手目标检查无法完成或超时。")
            if result.returncode:
                sys.stderr.write(result.stderr)
                sys.exit("Reality 目标 TLS 1.3/证书校验失败。")
            continue
        cert_path = tls.get("certificate_path")
        cert = tls.get("certificate")
        if cert_path:
            args = ["openssl", "x509", "-in", str(cert_path), "-noout", "-dates", "-checkend", "0"]
            data = ""
        elif cert:
            data = "\n".join(cert) if isinstance(cert, list) else cert
            if not isinstance(data, str):
                sys.exit("TLS 内嵌证书格式无效。")
            args = ["openssl", "x509", "-noout", "-dates", "-checkend", "0"]
        else:
            print(
                "TLS 入站 "
                + label
                + " 未提供静态证书，跳过离线到期检查；动态证书需在服务运行时核实。",
                file=sys.stderr,
            )
            continue
        print("检查 TLS 静态证书到期时间：" + label, file=sys.stderr)
        try:
            result = subprocess.run(args, input=data, text=True, capture_output=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            sys.exit("TLS 证书检查无法完成或超时。")
        if result.returncode:
            sys.stderr.write(result.stderr)
            sys.exit("TLS 证书无效、无法读取或已经到期。")
        sys.stderr.write(result.stdout)
    if not reality_count:
        print("未配置 Reality 入站，跳过握手目标检查。", file=sys.stderr)
    for row in probes:
        for value in row:
            sys.stdout.write(value + "\0")
    sys.stdout.write("READY\0")


# ---------------------------------------------------------------------------
# Functional diagnostics: DNS, Reality (TLS 1.3 + h2), egress IPs, STUN NAT.
# ---------------------------------------------------------------------------


def _decode_chunked(data: bytes):
    out = bytearray()
    pos = 0
    while True:
        end = data.find(b"\r\n", pos)
        if end == -1:
            return None
        size_token = data[pos:end].split(b";", 1)[0].strip()
        try:
            size = int(size_token, 16)
        except ValueError:
            return None
        pos = end + 2
        if size == 0:
            if data[pos : pos + 2] == b"\r\n" or b"\r\n\r\n" in data[pos:]:
                return bytes(out)
            return None
        if pos + size + 2 > len(data) or data[pos + size : pos + size + 2] != b"\r\n":
            return None
        out.extend(data[pos : pos + size])
        pos += size + 2


def _parse_http_response(raw: bytes):
    """Return (complete, body_or_None) for an HTTP/1.x 2xx response."""
    header_end = raw.find(b"\r\n\r\n")
    if header_end == -1:
        return False, None
    header_lines = raw[:header_end].split(b"\r\n")
    match = re.match(rb"^HTTP/1\.[01]\s+([1-5][0-9]{2})(?:\s|$)", header_lines[0])
    if not match:
        raise ValueError("invalid HTTP response")
    status = int(match.group(1))
    if not 200 <= status < 300:
        raise ValueError(f"HTTP {status}")
    headers = {}
    for line in header_lines[1:]:
        if b":" not in line:
            continue
        key, value = line.split(b":", 1)
        headers[key.strip().lower()] = value.strip().lower()
    body = raw[header_end + 4 :]
    if b"chunked" in headers.get(b"transfer-encoding", b""):
        decoded = _decode_chunked(body)
        if decoded is None:
            return False, None
        return True, decoded
    if b"content-length" in headers:
        try:
            expected = int(headers[b"content-length"])
        except ValueError:
            raise ValueError("invalid Content-Length") from None
        if len(body) < expected:
            return False, None
        return True, body[:expected]
    return False, body


def _https_get_over_stream(transport, target_host: str, path: str = "/", timeout: float = 5.0):
    """Perform HTTPS GET over any byte stream (raw TCP socket or outer SSLSocket)."""
    ctx = ssl.create_default_context()
    incoming = ssl.MemoryBIO()
    outgoing = ssl.MemoryBIO()
    tls = ctx.wrap_bio(incoming, outgoing, server_hostname=target_host)
    transport.settimeout(timeout)

    def flush():
        data = outgoing.read()
        if data:
            transport.sendall(data)

    def pump():
        flush()
        chunk = transport.recv(4096)
        if not chunk:
            incoming.write_eof()
            return False
        incoming.write(chunk)
        return True

    while True:
        try:
            tls.do_handshake()
            break
        except ssl.SSLWantReadError:
            if not pump():
                raise OSError("TLS peer closed during handshake") from None
        except ssl.SSLWantWriteError:
            flush()
    flush()

    request = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {target_host}\r\n"
        "User-Agent: boxsteward\r\n"
        "Accept: text/plain\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    view = memoryview(request)
    sent = 0
    while sent < len(request):
        try:
            sent += tls.write(view[sent:])
            flush()
        except ssl.SSLWantWriteError:
            flush()
        except ssl.SSLWantReadError:
            if not pump():
                raise OSError("TLS peer closed while sending request") from None

    raw = bytearray()
    while len(raw) < 16384:
        try:
            chunk = tls.read(4096)
            if not chunk:
                break
            raw.extend(chunk)
            complete, body = _parse_http_response(bytes(raw))
            if complete:
                return body
        except ssl.SSLZeroReturnError:
            break
        except ssl.SSLWantReadError:
            if not pump():
                break
        except ssl.SSLWantWriteError:
            flush()
    _, body = _parse_http_response(bytes(raw))
    if body is None:
        raise ValueError("incomplete HTTP response")
    return body


def _parse_ip_body(body: bytes, version: int) -> str:
    text = body.decode("ascii", errors="strict").strip()
    address = ipaddress.ip_address(text)
    if address.version != version:
        raise ValueError(f"expected IPv{version}")
    return str(address)


def _connect_family(host: str, port: int, family: int, timeout: float = 5.0):
    infos = socket.getaddrinfo(host, port, family, socket.SOCK_STREAM)
    last_error = None
    for af, socktype, proto, _, sockaddr in infos:
        sock = socket.socket(af, socktype, proto)
        try:
            sock.settimeout(timeout)
            sock.connect(sockaddr)
            return sock
        except OSError as error:
            last_error = error
            sock.close()
    raise last_error or OSError(f"cannot connect to {host}:{port}")


def _build_stun_request(change_flags: int = 0):
    tid = os.urandom(12)
    attrs = (
        struct.pack("!HHI", _STUN_ATTR_CHANGE_REQUEST, 4, change_flags) if change_flags else b""
    )
    header = struct.pack("!HHI", _STUN_BINDING_REQUEST, len(attrs), _STUN_MAGIC) + tid
    return tid, header + attrs


def _decode_stun_ipv4_attr(value: bytes, xor_cookie: bool = False):
    if len(value) < 8 or value[1] != 0x01:
        return None
    port = struct.unpack("!H", value[2:4])[0]
    raw_ip = struct.unpack("!I", value[4:8])[0]
    if xor_cookie:
        port ^= _STUN_MAGIC >> 16
        raw_ip ^= _STUN_MAGIC
    return socket.inet_ntoa(struct.pack("!I", raw_ip)), port


def _parse_stun_message(data: bytes, expected_tid: bytes):
    if len(data) < 20:
        return None
    msg_type, msg_len, magic = struct.unpack("!HHI", data[:8])
    if magic != _STUN_MAGIC or data[8:20] != expected_tid:
        return None
    end = 20 + msg_len
    if end > len(data):
        return None
    if msg_type == _STUN_BINDING_ERROR:
        return {"error": True}
    if msg_type != _STUN_BINDING_RESPONSE:
        return None
    mapped = xor_mapped = other = changed = response_origin = source_addr = None
    offset = 20
    while offset + 4 <= end:
        attr_type, attr_len = struct.unpack("!HH", data[offset : offset + 4])
        val_start = offset + 4
        val_end = val_start + attr_len
        if val_end > end:
            break
        value = data[val_start:val_end]
        if attr_type == _STUN_ATTR_XOR_MAPPED_ADDRESS:
            xor_mapped = _decode_stun_ipv4_attr(value, xor_cookie=True)
        elif attr_type == _STUN_ATTR_MAPPED_ADDRESS:
            mapped = _decode_stun_ipv4_attr(value, xor_cookie=False)
        elif attr_type == _STUN_ATTR_OTHER_ADDRESS:
            other = _decode_stun_ipv4_attr(value, xor_cookie=False)
        elif attr_type == _STUN_ATTR_CHANGED_ADDRESS:
            changed = _decode_stun_ipv4_attr(value, xor_cookie=False)
        elif attr_type == _STUN_ATTR_RESPONSE_ORIGIN:
            response_origin = _decode_stun_ipv4_attr(value, xor_cookie=False)
        elif attr_type == _STUN_ATTR_SOURCE_ADDRESS:
            source_addr = _decode_stun_ipv4_attr(value, xor_cookie=False)
        offset = val_start + ((attr_len + 3) & ~3)
    resolved_mapped = xor_mapped or mapped
    if not resolved_mapped:
        return None
    return {
        "error": False,
        "mapped": resolved_mapped,
        "other": other or changed,
        "origin": response_origin or source_addr,
    }


def _local_ipv4_for(target_ip: str, target_port: int):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect((target_ip, target_port))
            return probe.getsockname()[0]
    except OSError:
        return None


def _stun_exchange(
    send_fn, recv_fn, target_ip: str, target_port: int, change_flags: int = 0, attempts: int = 2, timeout: float = 1.0
):
    for _ in range(attempts):
        tid, packet = _build_stun_request(change_flags)
        started = time.monotonic()
        try:
            send_fn(target_ip, target_port, packet)
        except OSError:
            return None
        deadline = started + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                received = recv_fn(remaining)
            except TimeoutError:
                break
            except OSError:
                return None
            if not received:
                continue
            src_ip, src_port, raw = received
            parsed = _parse_stun_message(raw, tid)
            if parsed is None:
                continue
            parsed["sender"] = (src_ip, src_port)
            parsed["rtt_ms"] = round((time.monotonic() - started) * 1000, 1)
            return parsed
    return None


def _classify_nat(is_direct_ip: bool, mapping: str, filtering: str):
    """Map RFC 5780 behaviors + direct-IP check to (level, label, detail)."""
    mapping_names = {
        "endpoint_independent": "独立",
        "address_dependent": "地址相关",
        "address_and_port_dependent": "地址与端口相关",
        "symmetric_unknown": "对称（端口变化）",
        "unknown": "未确认",
    }
    filtering_names = {
        "endpoint_independent": "独立",
        "address_dependent": "地址相关",
        "address_and_port_dependent": "地址与端口相关",
    }
    detail = f"映射={mapping_names[mapping]} / 过滤={filtering_names[filtering]}"
    if is_direct_ip:
        if filtering == "endpoint_independent":
            return "success", "Open Internet（直连公网，等同 Full Cone）", detail
        return "warning", "Symmetric UDP Firewall（直连公网，但受状态防火墙过滤）", detail
    if mapping == "endpoint_independent":
        if filtering == "endpoint_independent":
            return "success", "Full Cone NAT（NAT1）", detail
        if filtering == "address_dependent":
            return "warning", "Restricted Cone NAT（NAT2）", detail
        return "warning", "Port Restricted Cone NAT（NAT3）", detail
    if mapping in ("address_dependent", "address_and_port_dependent", "symmetric_unknown"):
        return "warning", "Symmetric NAT（NAT4）", detail
    return "warning", "UDP 可用，但 STUN 备用地址不可达，无法完整判定 NAT 类型", detail


def _detect_nat_on_socket(
    send_fn,
    recv_fn,
    primary_ip: str,
    primary_port: int,
    local_endpoint=None,
    timeout: float = 1.0,
    allow_stun_origin: bool = False,
):
    """Run RFC 5780 discovery (filtering before mapping to avoid pinhole contamination)."""
    test1 = _stun_exchange(send_fn, recv_fn, primary_ip, primary_port, 0, attempts=2, timeout=timeout)
    if not test1 or test1["error"]:
        return {"status": "blocked"}
    mapped_1 = test1["mapped"]
    other = test1["other"]
    rtt_ms = test1["rtt_ms"]
    primary_origin = test1["origin"] or (primary_ip, primary_port)
    if not other or other[0] == primary_ip or other[1] == primary_port:
        return {"status": "no_other", "mapped": mapped_1, "rtt_ms": rtt_ms}
    alt_ip, alt_port = other

    def _changed_ip_and_port(resp):
        sender = resp["sender"]
        if sender[0] != primary_ip and sender[1] != primary_port:
            return True
        if allow_stun_origin and resp["origin"]:
            return resp["origin"][0] != primary_origin[0] and resp["origin"][1] != primary_origin[1]
        return False

    def _changed_port(resp):
        if resp["sender"][1] != primary_port:
            return True
        if allow_stun_origin and resp["origin"]:
            return resp["origin"][1] != primary_origin[1]
        return False

    # Filtering tests MUST run before sending any packet to alt_ip so we do not open a pinhole.
    filter2 = _stun_exchange(
        send_fn, recv_fn, primary_ip, primary_port, _STUN_CHANGE_IP_PORT, attempts=2, timeout=timeout
    )
    if filter2:
        if filter2["error"] or not _changed_ip_and_port(filter2):
            return {"status": "unsupported_change", "mapped": mapped_1, "rtt_ms": rtt_ms}
        filtering = "endpoint_independent"
    else:
        filter3 = _stun_exchange(
            send_fn, recv_fn, primary_ip, primary_port, _STUN_CHANGE_PORT, attempts=2, timeout=timeout
        )
        if filter3:
            if filter3["error"] or not _changed_port(filter3):
                return {"status": "unsupported_change", "mapped": mapped_1, "rtt_ms": rtt_ms}
            filtering = "address_dependent"
        else:
            filtering = "address_and_port_dependent"

    is_direct_ip = local_endpoint is not None and local_endpoint == mapped_1
    if is_direct_ip:
        mapping = "endpoint_independent"
    else:
        map2 = _stun_exchange(send_fn, recv_fn, alt_ip, primary_port, 0, attempts=2, timeout=timeout)
        if map2 and not map2["error"]:
            if map2["mapped"] == mapped_1:
                mapping = "endpoint_independent"
            else:
                map3 = _stun_exchange(
                    send_fn, recv_fn, alt_ip, alt_port, 0, attempts=2, timeout=timeout
                )
                if map3 and not map3["error"]:
                    mapping = (
                        "address_dependent"
                        if map3["mapped"] == map2["mapped"]
                        else "address_and_port_dependent"
                    )
                else:
                    mapping = "symmetric_unknown"
        else:
            # Legacy RFC 3489 servers may only listen on (alt_ip, alt_port).
            map3 = _stun_exchange(send_fn, recv_fn, alt_ip, alt_port, 0, attempts=2, timeout=timeout)
            if map3 and not map3["error"]:
                mapping = "endpoint_independent" if map3["mapped"] == mapped_1 else "symmetric_unknown"
            else:
                mapping = "unknown"

    level, label, detail = _classify_nat(is_direct_ip, mapping, filtering)
    return {
        "status": "ok",
        "level": level,
        "label": label,
        "detail": detail,
        "mapping": mapping,
        "filtering": filtering,
        "is_direct_ip": is_direct_ip,
        "mapped": mapped_1,
        "rtt_ms": rtt_ms,
    }


def _probe_stun_nat(stun_servers, socks5_relay=None, timeout: float = 1.0):
    """Try candidate RFC 5780 STUN servers directly or over a SOCKS5 UDP relay."""
    relay_family = relay_sockaddr = None
    if socks5_relay is not None:
        relay_infos = socket.getaddrinfo(
            socks5_relay[0], socks5_relay[1], 0, socket.SOCK_DGRAM
        )
        relay_family = relay_infos[0][0]
        relay_sockaddr = relay_infos[0][4]

    fallback = None
    for host, port in stun_servers:
        try:
            infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
        except OSError:
            continue
        primary_ip = infos[0][4][0]
        if socks5_relay is None:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.bind(("", 0))
                local_ip = _local_ipv4_for(primary_ip, port)
                local_ep = (local_ip, udp.getsockname()[1]) if local_ip else None

                def send_direct(dst_ip, dst_port, data, sock=udp):
                    sock.sendto(data, (dst_ip, dst_port))

                def recv_direct(wait, sock=udp):
                    sock.settimeout(wait)
                    raw, (src_ip, src_port) = sock.recvfrom(2048)
                    return src_ip, src_port, raw

                result = _detect_nat_on_socket(
                    send_direct, recv_direct, primary_ip, port, local_ep, timeout=timeout
                )
        else:
            with socket.socket(relay_family, socket.SOCK_DGRAM) as udp:
                udp.bind(("", 0))

                def send_relay(dst_ip, dst_port, data, sock=udp):
                    sock.sendto(_pack_socks5_udp(dst_ip, dst_port, data), relay_sockaddr)

                def recv_relay(wait, sock=udp):
                    sock.settimeout(wait)
                    raw, _ = sock.recvfrom(4096)
                    return _unpack_socks5_udp(raw)

                result = _detect_nat_on_socket(
                    send_relay,
                    recv_relay,
                    primary_ip,
                    port,
                    None,
                    timeout=timeout,
                    allow_stun_origin=True,
                )

        if result["status"] == "ok":
            result["server"] = f"{host}:{port}"
            return result
        if result["status"] in ("no_other", "unsupported_change") and fallback is None:
            fallback = {**result, "server": f"{host}:{port}"}

    if fallback is not None:
        return fallback
    return {"status": "blocked"}


def _format_nat_result(result: dict):
    status = result["status"]
    if status == "ok":
        ip, port = result["mapped"]
        return (
            result["level"],
            f"UDP / NAT：{result['label']} [{result['detail']}，公网映射 {ip}:{port}，STUN {result['rtt_ms']} ms]",
        )
    if status == "no_other":
        ip, port = result["mapped"]
        server = result.get("server")
        suffix = f"（{server}）" if server else ""
        return (
            "warning",
            f"UDP / NAT：UDP 可用（公网映射 {ip}:{port}，STUN {result['rtt_ms']} ms），但 STUN 服务器{suffix}未返回 OTHER-ADDRESS，无法判定 NAT 类型",
        )
    if status == "unsupported_change":
        ip, port = result["mapped"]
        server = result.get("server")
        suffix = f"（{server}）" if server else ""
        return (
            "warning",
            f"UDP / NAT：UDP 可用（公网映射 {ip}:{port}，STUN {result['rtt_ms']} ms），但 CHANGE-REQUEST 响应源地址未变化{suffix}（STUN 服务器不支持或 SOCKS5 中继未透传源地址），无法判定 NAT 类型",
        )
    return "warning", "UDP / NAT：UDP Blocked（所有 STUN 服务器均无响应或 UDP 被拦截）"


def _parse_stun_servers(raw: str):
    if not raw or not raw.strip():
        return list(_DEFAULT_STUN_SERVERS)
    servers = []
    for entry in raw.split(","):
        item = entry.strip()
        if not item or any(ch in item for ch in ("\0", "\r", "\n", " ", "\t")):
            raise ValueError("STUN_SERVER 格式无效；示例：stun.hot-chilli.net:3478")
        if ":" in item:
            host, port_text = item.rsplit(":", 1)
            if not host or ":" in host or not port_text.isdigit():
                raise ValueError("STUN_SERVER 必须是 IPv4 主机名或地址，可选 :端口。")
            port = int(port_text)
            if not 1 <= port <= 65535:
                raise ValueError("STUN_SERVER 端口必须在 1-65535 之间。")
        else:
            host, port = item, 3478
        servers.append((host, port))
    return servers


def _diagnose_dns(config: dict, emit):
    emit("muted", "  ├─ DNS 本地解析")
    dns = config.get("dns") or {}
    strategy = dns.get("strategy") or "默认"
    servers = dns.get("servers") or []
    server_labels = [
        f"{item.get('tag', '未命名')}({item.get('type', '未知')})"
        for item in servers
        if isinstance(item, dict)
    ]
    emit(
        "info",
        "  │  配置策略："
        + str(strategy)
        + ("    服务器：" + ", ".join(server_labels) if server_labels else ""),
    )
    if any(isinstance(item, dict) and item.get("type") != "local" for item in servers):
        emit("info", "  │  注：此处验证系统本地解析器；非 local 上游 DNS 服务器未单独直连探测。")

    resolved_domain = None
    v4_addrs = []
    v4_ms = 0.0
    for domain in _DNS_PROBE_DOMAINS:
        started = time.monotonic()
        try:
            infos = socket.getaddrinfo(domain, 443, socket.AF_INET, socket.SOCK_STREAM)
        except OSError:
            continue
        addrs = list(dict.fromkeys(info[4][0] for info in infos))
        if addrs:
            resolved_domain = domain
            v4_addrs = addrs
            v4_ms = round((time.monotonic() - started) * 1000, 1)
            break

    if not v4_addrs:
        emit(
            "error",
            "  │  本地 DNS 无法解析 IPv4 地址（已尝试 " + ", ".join(_DNS_PROBE_DOMAINS) + "）。",
        )
        return

    v6_ok = False
    try:
        v6_infos = socket.getaddrinfo(resolved_domain, 443, socket.AF_INET6, socket.SOCK_STREAM)
        v6_ok = bool(v6_infos)
    except OSError:
        v6_ok = False
    v6_text = "IPv6：可解析" if v6_ok else "IPv6：无 AAAA 或不可用"

    non_global = [addr for addr in v4_addrs if not ipaddress.IPv4Address(addr).is_global]
    if non_global:
        emit(
            "warning",
            f"  │  IPv4 解析返回非公网地址（{resolved_domain} → {v4_addrs[0]}，{v4_ms} ms）；ip_is_private 规则会拦截此类地址；{v6_text}",
        )
    else:
        emit(
            "success",
            f"  │  IPv4 解析正常（{resolved_domain} → {v4_addrs[0]}，{v4_ms} ms）；{v6_text}",
        )


def _diagnose_reality(config: dict, emit):
    emit("muted", "  ├─ Reality 握手目标（TLS 1.3 + h2）")
    count = 0
    for inbound in config.get("inbounds", []):
        tls = inbound.get("tls") or {}
        if not tls.get("enabled"):
            continue
        reality = tls.get("reality") or {}
        if not reality.get("enabled"):
            continue
        count += 1
        label = json.dumps(inbound.get("tag", inbound.get("type", "未命名")), ensure_ascii=False)
        handshake = reality.get("handshake") or {}
        host, port = handshake.get("server"), handshake.get("server_port")
        if not isinstance(host, str) or not host or type(port) is not int or not 1 <= port <= 65535:
            emit("error", f"  │  {label}：Reality 握手目标地址或端口无效。")
            continue
        name = tls.get("server_name") or host
        endpoint = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        args = [
            "openssl",
            "s_client",
            "-connect",
            endpoint,
            "-tls1_3",
            "-alpn",
            "h2,http/1.1",
            "-verify_return_error",
        ]
        try:
            ipaddress.ip_address(name)
        except ValueError:
            args += ["-servername", name, "-verify_hostname", name]
        else:
            args += ["-verify_ip", name]
        started = time.monotonic()
        try:
            result = subprocess.run(args, input="", text=True, capture_output=True, timeout=12)
        except (OSError, subprocess.TimeoutExpired):
            emit("error", f"  │  {label}（{endpoint}）：Reality 握手检查无法完成或超时。")
            continue
        elapsed_ms = round((time.monotonic() - started) * 1000, 1)
        combined = result.stdout + "\n" + result.stderr
        if result.returncode:
            lowered = combined.lower()
            if "no application protocol" in lowered or "alert number 120" in lowered:
                emit("error", f"  │  {label}（{endpoint}）：目标不支持 ALPN h2（no application protocol）。")
            else:
                emit("error", f"  │  {label}（{endpoint}）：TLS 1.3 或证书校验失败。")
            continue
        alpn_match = re.search(r"ALPN(?:\s+protocol)?\s*:\s*([^\s]+)", combined, re.IGNORECASE)
        negotiated = alpn_match.group(1) if alpn_match else ""
        if negotiated.lower() != "h2":
            detail = f"（实际协商：{negotiated}）" if negotiated else ""
            emit("error", f"  │  {label}（{endpoint}）：TLS 1.3 握手成功，但未协商 ALPN h2{detail}。")
            continue
        emit("success", f"  │  {label}（{endpoint}）：TLS 1.3 + h2 + 证书校验通过（{elapsed_ms} ms）")
    if not count:
        emit("info", "  │  未配置 Reality 入站，跳过握手目标检查。")


def _format_ip_note(ip_text: str) -> str:
    if ipaddress.ip_address(ip_text).is_global:
        return ip_text
    return ip_text + "（非公网地址）"


def _diagnose_direct(tag: str, heading: str, stun_servers, emit):
    emit("item", f"  │  [{heading}]")
    ipv4 = ipv6 = None
    v4_ms = None
    for echo_host, echo_port, echo_path in _IPV4_ECHO_TARGETS:
        started = time.monotonic()
        try:
            with _connect_family(echo_host, echo_port, socket.AF_INET, timeout=5.0) as sock:
                body = _https_get_over_stream(sock, echo_host, echo_path, timeout=5.0)
                ipv4 = _parse_ip_body(body, 4)
                v4_ms = round((time.monotonic() - started) * 1000, 1)
                break
        except (OSError, ValueError):
            continue
    for echo_host, echo_port, echo_path in _IPV6_ECHO_TARGETS:
        try:
            with _connect_family(echo_host, echo_port, socket.AF_INET6, timeout=4.0) as sock:
                body = _https_get_over_stream(sock, echo_host, echo_path, timeout=4.0)
                ipv6 = _parse_ip_body(body, 6)
                break
        except (OSError, ValueError):
            continue

    v6_text = _format_ip_note(ipv6) if ipv6 else "不可用"
    if ipv4:
        emit("success", f"  │    IPv4：{_format_ip_note(ipv4)}（{v4_ms} ms）    IPv6：{v6_text}")
    else:
        emit("error", f"  │    IPv4：不可达（所有探测源均失败）    IPv6：{v6_text}")

    nat_level, nat_line = _format_nat_result(_probe_stun_nat(stun_servers))
    emit(nat_level, "  │    " + nat_line)
    return tag, ipv4, ipv6


def _diagnose_socks(outbound: dict, tag: str, heading: str, stun_servers, emit):
    emit("item", f"  │  [{heading}]")
    if str(outbound.get("version", "5")) != "5":
        emit("info", "  │    非 SOCKS5 出站，跳过协议探测。")
        return tag, None, None
    host, port = outbound.get("server"), outbound.get("server_port")
    user, password = outbound.get("username", ""), outbound.get("password", "")
    if not isinstance(host, str) or not host or type(port) is not int or not 1 <= port <= 65535:
        emit("error", "  │    SOCKS5 出站地址或端口无效。")
        return tag, None, None
    if any(not isinstance(value, str) or "\0" in value for value in (host, user, password)):
        emit("error", "  │    SOCKS5 出站包含无效字符串。")
        return tag, None, None

    connect_ok = False
    connect_ms = None
    ipv4 = ipv6 = None
    last_reply = None
    for echo_host, echo_port, echo_path in _IPV4_ECHO_TARGETS:
        try:
            sock, ms = _socks5_connect(host, port, user, password, echo_host, echo_port, 5.0)
        except _SocksReplyError as error:
            last_reply = error
            continue
        except (OSError, ValueError) as error:
            emit("error", f"  │    TCP / 认证失败：{error}")
            return tag, None, None
        connect_ok = True
        if connect_ms is None:
            connect_ms = ms
        with sock:
            try:
                body = _https_get_over_stream(sock, echo_host, echo_path, timeout=5.0)
                ipv4 = _parse_ip_body(body, 4)
                break
            except (OSError, ValueError):
                continue

    if not connect_ok:
        try:
            sock, connect_ms = _socks5_connect(host, port, user, password, "example.com", 443, 5.0)
            sock.close()
        except _SocksReplyError as error:
            emit("error", f"  │    SOCKS5 CONNECT 失败（{error}）。")
            return tag, None, None
        except (OSError, ValueError) as error:
            emit("error", f"  │    SOCKS5 连接失败：{error}")
            return tag, None, None

    for echo_host, echo_port, echo_path in _IPV6_ECHO_TARGETS:
        try:
            sock, _ = _socks5_connect(host, port, user, password, echo_host, echo_port, 4.0)
        except (_SocksReplyError, OSError, ValueError):
            continue
        with sock:
            try:
                body = _https_get_over_stream(sock, echo_host, echo_path, timeout=4.0)
                ipv6 = _parse_ip_body(body, 6)
                break
            except (OSError, ValueError):
                continue

    v6_text = _format_ip_note(ipv6) if ipv6 else "不可用"
    if ipv4:
        emit(
            "success",
            f"  │    TCP CONNECT：正常（{connect_ms} ms）    IPv4：{_format_ip_note(ipv4)}    IPv6：{v6_text}",
        )
    else:
        reason = f"（{last_reply}）" if last_reply else ""
        emit(
            "warning",
            f"  │    TCP CONNECT：正常（{connect_ms} ms）    IPv4：未能获取出口 IP{reason}    IPv6：{v6_text}",
        )

    try:
        with _socks5_udp_associate(host, port, user, password, timeout=5.0) as relay:
            nat_level, nat_line = _format_nat_result(_probe_stun_nat(stun_servers, relay))
            emit(nat_level, "  │    " + nat_line)
    except _SocksReplyError as error:
        emit("warning", f"  │    UDP / NAT：SOCKS5 不支持或拒绝 UDP ASSOCIATE（{error}）")
    except (OSError, ValueError) as error:
        emit("warning", f"  │    UDP / NAT：SOCKS5 UDP ASSOCIATE 建立失败（{error}）")
    return tag, ipv4, ipv6


def _diagnose_https(outbound: dict, tag: str, heading: str, emit):
    emit("item", f"  │  [{heading}]")
    if not (outbound.get("tls") or {}).get("enabled"):
        emit("info", "  │    非 TLS HTTP 出口，跳过 HTTPS 探测。")
        return tag, None, None
    warning = https_insecure_warning(outbound)
    if warning:
        emit("warning", "  │    " + warning)
    try:
        host, port, name, user, password, timeout, ssl_ctx = _prepare_https_outbound(outbound)
    except _UnsupportedProbeError as error:
        emit("warning", "  │    跳过自动探测（请手动核实）：" + str(error))
        emit("info", "  │    UDP / NAT：HTTPS 代理不支持 UDP（已跳过 STUN）")
        return tag, None, None
    except (OSError, ValueError, TypeError) as error:
        message = str(error)
        if not message.startswith("HTTPS "):
            message = "HTTPS proxy connection/TLS check failed; check reachability, CA files and TLS settings."
        emit("error", "  │    " + message)
        return tag, None, None

    connect_ok = False
    connect_ms = None
    ipv4 = ipv6 = None
    last_status = None
    for echo_host, echo_port, echo_path in _IPV4_ECHO_TARGETS:
        try:
            sock, ms = _https_connect(
                host, port, name, user, password, timeout, ssl_ctx, echo_host, echo_port, 5.0
            )
        except _HttpConnectStatusError as error:
            if error.status in (401, 407):
                emit("error", f"  │    HTTPS 代理认证失败：HTTP {error.status}。")
                return tag, None, None
            last_status = error.status
            continue
        except ssl.SSLCertVerificationError as error:
            emit(
                "error",
                f"  │    HTTPS 代理 TLS 证书校验失败（code {error.verify_code}）。",
            )
            return tag, None, None
        except http.client.HTTPException:
            emit("error", "  │    HTTPS CONNECT 响应无效或连接提前关闭。")
            return tag, None, None
        except (OSError, ValueError, TypeError):
            emit("error", "  │    HTTPS 代理连接或 TLS 握手失败，请检查可达性、CA 与 TLS 配置。")
            return tag, None, None

        connect_ok = True
        if connect_ms is None:
            connect_ms = ms
        with sock:
            try:
                body = _https_get_over_stream(sock, echo_host, echo_path, timeout=5.0)
                ipv4 = _parse_ip_body(body, 4)
                break
            except (OSError, ValueError):
                continue

    if not connect_ok:
        try:
            sock, connect_ms = _https_connect(
                host, port, name, user, password, timeout, ssl_ctx, "example.com", 443, 5.0
            )
            sock.close()
        except _HttpConnectStatusError as error:
            emit("error", f"  │    HTTPS CONNECT 失败：HTTP {error.status}。")
            return tag, None, None
        except ssl.SSLCertVerificationError as error:
            emit(
                "error",
                f"  │    HTTPS 代理 TLS 证书校验失败（code {error.verify_code}）。",
            )
            return tag, None, None
        except http.client.HTTPException:
            emit("error", "  │    HTTPS CONNECT 响应无效或连接提前关闭。")
            return tag, None, None
        except (OSError, ValueError, TypeError):
            emit("error", "  │    HTTPS 代理连接或 TLS 握手失败，请检查可达性、CA 与 TLS 配置。")
            return tag, None, None

    for echo_host, echo_port, echo_path in _IPV6_ECHO_TARGETS:
        try:
            sock, _ = _https_connect(
                host, port, name, user, password, timeout, ssl_ctx, echo_host, echo_port, 4.0
            )
        except (_HttpConnectStatusError, http.client.HTTPException, OSError):
            continue
        with sock:
            try:
                body = _https_get_over_stream(sock, echo_host, echo_path, timeout=4.0)
                ipv6 = _parse_ip_body(body, 6)
                break
            except (OSError, ValueError):
                continue

    v6_text = _format_ip_note(ipv6) if ipv6 else "不可用"
    if ipv4:
        emit(
            "success",
            f"  │    TCP CONNECT：正常（{connect_ms} ms）    IPv4：{_format_ip_note(ipv4)}    IPv6：{v6_text}",
        )
    else:
        reason = f"（HTTP {last_status}）" if last_status else ""
        emit(
            "warning",
            f"  │    TCP CONNECT：正常（{connect_ms} ms）    IPv4：未能获取出口 IP{reason}    IPv6：{v6_text}",
        )
    emit("info", "  │    UDP / NAT：HTTPS 代理不支持 UDP（已跳过 STUN）")
    return tag, ipv4, ipv6


def _diagnose_consistency(egress_records, emit):
    emit("muted", "  ├─ 出口一致性与边界说明")
    by_v4 = {}
    by_v6 = {}
    for tag, ipv4, ipv6 in egress_records:
        if ipv4:
            by_v4.setdefault(ipv4, []).append(tag)
        if ipv6:
            by_v6.setdefault(ipv6, []).append(tag)
    dup_v4 = [(ip, tags) for ip, tags in by_v4.items() if len(tags) > 1]
    dup_v6 = [(ip, tags) for ip, tags in by_v6.items() if len(tags) > 1]
    if dup_v4:
        for ip, tags in dup_v4:
            names = "、".join(json.dumps(t, ensure_ascii=False) for t in tags)
            emit(
                "warning",
                f"  │  出口 {names} 当前共用 IPv4（{ip}），请确认是否串线或刻意共用上游。",
            )
    elif len(by_v4) >= 2:
        emit("success", "  │  各出口 IPv4 互不重复，未发现串线。")
    elif by_v4:
        emit("info", "  │  当前仅获取到 1 个出口 IPv4，跳过跨出口串线对比。")
    else:
        emit("info", "  │  未获取到出口 IPv4，无法对比跨出口一致性。")
    for ip, tags in dup_v6:
        names = "、".join(json.dumps(t, ensure_ascii=False) for t in tags)
        emit(
            "warning",
            f"  │  出口 {names} 当前共用 IPv6（{ip}），请确认是否串线或刻意共用上游。",
        )
    emit(
        "info",
        "  │  注：以上检测反映服务端出口侧能力；客户端实际 NAT 类型还取决于隧道协议、客户端配置及云安全组。",
    )


def diagnose():
    """Run functional connectivity diagnostics and stream NUL-delimited (level, line) records."""
    from boxsteward import identities
    from boxsteward.context import context

    def emit(level: str, text: str):
        sys.stdout.write(level + "\0" + text + "\0")
        sys.stdout.flush()

    try:
        config = json.loads(pathlib.Path(sys.argv[1]).read_text())
    except (OSError, ValueError, IndexError) as error:
        emit("error", f"  ├─ 无法读取配置文件：{error}")
        sys.stdout.write("READY\0")
        sys.stdout.flush()
        return

    try:
        stun_servers = _parse_stun_servers(context.get("STUN_SERVER", ""))
    except ValueError as error:
        emit("error", "  ├─ " + str(error))
        sys.stdout.write("READY\0")
        sys.stdout.flush()
        return

    _diagnose_dns(config, emit)
    _diagnose_reality(config, emit)

    emit("muted", "  ├─ 出口功能性探测（连通性 / 出口 IP / UDP / NAT）")
    managed = identities.managed(config)
    role_hints = (
        {"direct": "native 原生出口", "google-socks": "google", "ai-socks": "ai", "other-socks": "other"}
        if managed
        else {}
    )
    egress_records = []
    probed = 0
    for outbound in config.get("outbounds", []):
        kind = outbound.get("type")
        if kind not in ("direct", "socks", "http"):
            continue
        probed += 1
        tag = outbound.get("tag") or "未命名"
        role = role_hints.get(tag)
        if kind == "direct":
            heading = f"{tag} · {role}" if role else f"{tag} · 直连出口"
            egress_records.append(_diagnose_direct(tag, heading, stun_servers, emit))
        elif kind == "socks":
            heading = f"{tag} · SOCKS5 · {role}" if role else f"{tag} · SOCKS5"
            egress_records.append(_diagnose_socks(outbound, tag, heading, stun_servers, emit))
        else:
            proto = "HTTPS" if (outbound.get("tls") or {}).get("enabled") else "HTTP"
            heading = f"{tag} · {proto} · {role}" if role else f"{tag} · {proto}"
            egress_records.append(_diagnose_https(outbound, tag, heading, emit))

    if not probed:
        emit("info", "  │  配置中未发现可探测的 direct / SOCKS5 / HTTPS 出口。")
    else:
        _diagnose_consistency(egress_records, emit)

    sys.stdout.write("READY\0")
    sys.stdout.flush()
