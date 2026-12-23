"""Exercise 16 real sing-box tunnels against loopback-only test endpoints."""

import argparse
import json
import shlex
import socket
import socketserver
import subprocess
import threading
import time
from contextlib import ExitStack

import test_deploy

HOST = "127.0.0.1"


def port():
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


class Probe(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(4)
        if self.server.label != "native":
            version, count = self.rfile.read(2)
            assert version == 5
            self.rfile.read(count)
            self.wfile.write(bytes([5, 0]))
            assert self.rfile.read(4) == bytes([5, 1, 0, 1])
            address = self.rfile.read(6)
            self.wfile.write(bytes([5, 0, 0, 1]) + address)
        if self.rfile.readline().startswith(b"GET "):
            while self.rfile.readline().strip():
                pass
            self.wfile.write(b"HTTP/1.0 200 OK\r\n\r\n" + self.server.label.encode())


def main(binary, check_only):
    t = test_deploy.DeployTests()
    t.setUp()
    with ExitStack() as stack:
        stack.callback(t.doCleanups)
        t.setup_firewall("none")
        r = t.run_bash(t.isolated_install_body() + "fresh_install", **t.install_environment())
        assert r.returncode == 0, r.stderr
        subprocess.run([binary, "check", "-c", str(t.config)], check=True)
        config = json.loads(t.config.read_text())
        config["route"]["auto_detect_interface"] = False
        manifest = json.loads((t.app / "client/boxforge.json").read_text())
        assert len(manifest["nodes"]) == 16
        client_path = t.root / "export.json"
        client_path.write_text(
            json.dumps({"outbounds": [n["outbound"] for n in manifest["nodes"]]})
        )
        subprocess.run([binary, "check", "-c", str(client_path)], check=True)
        print("PASS: server and 16 client outbounds", flush=True)
        # Check the actual compatibility rules, including the main-only guard.
        r = t.run_bash(
            "python3 "
            + shlex.quote(str(test_deploy.SCRIPT.parent / "tests/legacy.py"))
            + ' "$CONFIG" "$APP"\nstage_changes change_identity migrate'
        )
        assert r.returncode == 0, r.stderr
        for label in ("google", "ai", "youtube"):
            src = t.root / (label + ".json")
            src.write_text(json.dumps({"version": 3, "rules": [{"domain": [label + ".example"]}]}))
            subprocess.run(
                [
                    binary,
                    "rule-set",
                    "compile",
                    str(src),
                    "-o",
                    str(t.app / "rules" / (label + ".srs")),
                ],
                check=True,
            )
        subprocess.run([binary, "check", "-c", str(t.app / "pending/config.json")], check=True)
        print("PASS: legacy migration", flush=True)
        if check_only:
            return

        def start(*args):
            proc = subprocess.Popen(args, stdout=subprocess.DEVNULL)
            stack.callback(proc.wait)
            stack.callback(proc.terminate)
            return proc

        tls_port = port()
        start(
            "openssl",
            "s_server",
            "-quiet",
            "-accept",
            f"{HOST}:{tls_port}",
            "-cert",
            str(t.app / "tls/hy2.crt"),
            "-key",
            str(t.app / "tls/hy2.key"),
            "-tls1_3",
            "-alpn",
            "h2",
            "-www",
        )
        for item in config["inbounds"]:
            item["listen"] = HOST
            item["listen_port"] = port()
            if item["type"] == "vless":
                item["tls"]["reality"]["handshake"].update(server=HOST, server_port=tls_port)
        # Allow only our probe through the private-address guard in this test copy.
        for rule in config["route"]["rules"]:
            if rule.get("ip_is_private"):
                rule.update(
                    type="logical",
                    mode="and",
                    rules=[{"ip_is_private": True}, {"ip_cidr": ["127.0.0.1/32"], "invert": True}],
                )
                del rule["ip_is_private"]
        for out in config["outbounds"]:
            server = stack.enter_context(socketserver.ThreadingTCPServer((HOST, 0), Probe))
            server.label = out["tag"].split("-")[0]
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
            if out["type"] == "direct":
                target = server.server_address[1]
            else:
                out.update(
                    server=HOST, server_port=server.server_address[1], username="", password=""
                )
        client = {"inbounds": [], "outbounds": [], "route": {"rules": []}}
        checks = {}
        for entry in manifest["nodes"]:
            out = entry["outbound"]
            tag = out["tag"]
            out.update(
                server=HOST,
                server_port=next(
                    i["listen_port"] for i in config["inbounds"] if i["type"] == out["type"]
                ),
            )
            local = port()
            checks[tag] = (local, entry["identity"])
            client["inbounds"].append(dict(type="socks", tag=tag, listen=HOST, listen_port=local))
            client["outbounds"].append(out)
            client["route"]["rules"].append(dict(inbound=[tag], action="route", outbound=tag))
        for name, data in (("server", config), ("client", client)):
            path = t.root / (name + ".json")
            path.write_text(json.dumps(data))
            proc = start(binary, "run", "-c", str(path))
            time.sleep(0.35)
            assert proc.poll() is None
        for tag, (local, expected) in checks.items():
            response = subprocess.check_output(
                [
                    "curl",
                    "-q",
                    "--noproxy",
                    "",
                    "-fsS",
                    "--max-time",
                    "6",
                    "--socks5-hostname",
                    f"{HOST}:{local}",
                    f"http://{HOST}:{target}/",
                ]
            )
            assert response.decode() == expected, tag
            print("PASS", tag, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args()
    main(args.binary, args.check_only)
