"""Reconstruct the pre-migration route and main users for lifecycle fixtures."""

import json
import sys
from pathlib import Path


def main():
    path = Path(sys.argv[1])
    p = Path(sys.argv[2])
    config = json.loads(path.read_text())
    for inbound in config["inbounds"]:
        user = next(u for u in inbound["users"] if u["name"] == "other")
        inbound["users"] = [dict(user, name="main")]
    e = {
        k + "_URL": "https://example.org/" + k.lower() + ".srs" for k in ("AI", "GOOGLE", "YOUTUBE")
    }

    def ruleset(tag, url):
        return {
            "type": "remote",
            "tag": tag,
            "format": "binary",
            "url": url,
            "initial_path": str(p / "rules" / f"{tag}.srs"),
            "http_client": {"engine": "go", "detour": "direct"},
            "update_interval": "1d",
        }

    config["route"].update(
        {
            "rules": [
                {"action": "sniff", "sniffer": ["http", "tls", "quic"], "timeout": "500ms"},
                {"ip_is_private": True, "action": "reject"},
                # Google first: Gemini/Google AI routes to the Google proxy when both rules match.
                {"rule_set": ["google", "youtube"], "action": "route", "outbound": "google-socks"},
                {"rule_set": ["ai"], "action": "route", "outbound": "ai-socks"},
                {"action": "resolve", "server": "local", "strategy": "ipv4_only", "timeout": "3s"},
                {"ip_is_private": True, "action": "reject"},
            ],
            "rule_set": [
                ruleset("ai", e["AI_URL"]),
                ruleset("google", e["GOOGLE_URL"]),
                ruleset("youtube", e["YOUTUBE_URL"]),
            ],
            "final": "other-socks",
        }
    )
    path.write_text(json.dumps(config, indent=2) + "\n")


if __name__ == "__main__":
    main()
