"""Fixed exits shared by installation, migration, credential management and export."""

import base64
import secrets
import uuid

EXITS = {"google": "google-socks", "ai": "ai-socks", "other": "other-socks", "native": "direct"}
PROTOCOLS = ("vless", "hysteria2", "anytls", "tuic")
PRIVATE = {"ip_is_private": True, "action": "reject"}
RESOLVE = {"action": "resolve", "server": "local", "strategy": "ipv4_only", "timeout": "3s"}


def managed(config):
    # A custom route matching a single user is not a managed deployment.
    rules = config.get("route", {}).get("rules", [])
    return any(
        r.get("auth_user") == list(EXITS) and r.get("action") == "resolve" for r in rules
    ) or any(
        set(EXITS).issubset(u.get("name") for u in item.get("users") or [])
        for item in config.get("inbounds", [])
    )


def prefix(compat):
    rules = [PRIVATE, {**RESOLVE, "auth_user": list(EXITS)}, PRIVATE]
    rules.extend(
        {"auth_user": [name], "action": "route", "outbound": tag} for name, tag in EXITS.items()
    )
    rules.append(
        {"action": "reject", **({"auth_user": ["main"], "invert": True} if compat else {})}
    )
    return rules


def renew(kind, user):
    if kind in ("vless", "tuic"):
        user["uuid"] = str(uuid.uuid4())
    if kind != "vless":
        user["password"] = base64.b64encode(secrets.token_bytes(32)).decode()


def populate(item, compat=False):
    (seed,) = item["users"]
    item["users"] = [seed] if compat else []
    for name in EXITS:
        user = dict(seed, name=name)
        if compat or name != "other":
            renew(item["type"], user)
        item["users"].append(user)


def validate(config):
    route = config["route"]
    rules = route["rules"]
    compat = rules[: len(prefix(True))] == prefix(True)
    if not compat and rules != prefix(False):
        raise SystemExit("固定身份路由不完整或已被修改。")
    if compat and route.get("final") != "other-socks":
        raise SystemExit("兼容模式需要原有的 other-socks 默认出口。")
    if not compat and route.get("final"):
        raise SystemExit("固定身份模式不应设置默认出口。")
    for tag in EXITS.values():
        matches = [o for o in config["outbounds"] if o.get("tag") == tag]
        if len(matches) != 1:
            raise SystemExit(f"出口缺失或重复：{tag}")
        out = matches[0]
        if tag == "direct":
            valid = out["type"] == "direct"
        else:
            valid = out["type"] == "socks" or (
                out["type"] == "http" and (out.get("tls") or {}).get("enabled")
            )
        if not valid or out.get("detour"):
            raise SystemExit(f"出口类型或转发链异常：{tag}")
    expected = set(EXITS) | ({"main"} if compat else set())
    seen = set()
    for item in config["inbounds"]:
        kind = item.get("type")
        users = item.get("users", [])
        if kind not in PROTOCOLS or kind in seen:
            raise SystemExit("固定身份仅支持每种受管协议一个入站。")
        seen.add(kind)
        if len(users) != len(expected) or {u.get("name") for u in users} != expected:
            raise SystemExit(f"{kind} 身份缺失、重复或未授权。")
        key = "uuid" if kind in ("vless", "tuic") else "password"
        keys = set()
        for user in users:
            value = user.get(key)
            if key == "uuid":
                try:
                    value = str(uuid.UUID(str(value)))
                except ValueError:
                    raise SystemExit(f"{kind} UUID 无效。") from None
            if not value or value in keys or (kind == "tuic" and not user.get("password")):
                raise SystemExit(f"{kind} 认证凭据缺失或重复。")
            keys.add(value)
    if not seen:
        raise SystemExit("没有可用入站。")
    return compat


def migrate(config):
    if managed(config):
        validate(config)
        return
    route = config.get("route", {})
    legacy = [
        {"action": "sniff", "sniffer": ["http", "tls", "quic"], "timeout": "500ms"},
        PRIVATE,
        {"rule_set": ["google", "youtube"], "action": "route", "outbound": "google-socks"},
        {"rule_set": ["ai"], "action": "route", "outbound": "ai-socks"},
        RESOLVE,
        PRIVATE,
    ]
    if route.get("rules") != legacy or route.get("final") != "other-socks":
        raise SystemExit("仅支持标准三出口旧配置，拒绝覆盖自定义路由。")
    if not config.get("inbounds"):
        raise SystemExit("没有可迁移的入站。")
    for item in config["inbounds"]:
        users = item.get("users") or []
        if len(users) != 1 or users[0].get("name") != "main":
            raise SystemExit("旧入站必须仅包含 main，拒绝覆盖自定义用户。")
        populate(item, compat=True)
    route["rules"] = prefix(True) + legacy
    validate(config)
