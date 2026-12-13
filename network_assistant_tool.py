"""
title: Network Assistant (read-only)
author: cakgoz
author_url: https://github.com/cakgoz
git_url: https://github.com/cakgoz/openwebui-network-assistant
description: Let the model look at your switches and firewalls over SSH, with read-only commands only. Juniper (show), Huawei (display), Palo Alto (show), Cisco/Arista (show). Every command is checked against an allowlist before it is sent.
version: 0.1.0
license: MIT
requirements: netmiko
"""

# Network Assistant for Open WebUI
#
# A single-file Open WebUI Tool. Paste this file into
# Workspace -> Tools -> "+" and fill in the Valves.
#
# Safety model (two layers, use both):
#   1. On the device: give this tool an account that can only read
#      (Junos "read-only" class, Huawei level 1, Palo Alto "superreader",
#      Cisco privilege 1). This is the real protection.
#   2. In this tool: every command must start with the platform's read verb
#      ("show" or "display"), may only use harmless pipe filters, and may not
#      contain shell or redirection characters. Anything else is refused
#      before an SSH connection is even opened.

import asyncio
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional

from pydantic import BaseModel, Field

EventEmitter = Optional[Callable[[dict], Awaitable[None]]]

# ---------------------------------------------------------------------------
# Platform rules
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PlatformRule:
    family: str
    read_verb: str
    pipe_filters: frozenset
    hint: str


JUNOS = PlatformRule(
    family="junos",
    read_verb="show",
    pipe_filters=frozenset({"count", "except", "find", "last", "match", "no-more", "display", "trim", "resolve"}),
    hint="Juniper Junos: operational 'show ...' commands, e.g. 'show interfaces terse', 'show ethernet-switching table | match ge-0/0/1'.",
)
HUAWEI = PlatformRule(
    family="huawei",
    read_verb="display",
    pipe_filters=frozenset({"include", "exclude", "begin", "count", "no-more"}),
    hint="Huawei VRP: 'display ...' commands, e.g. 'display interface brief', 'display mac-address | include 0011-2233'.",
)
PANOS = PlatformRule(
    family="panos",
    read_verb="show",
    pipe_filters=frozenset({"match", "except"}),
    hint="Palo Alto PAN-OS: operational 'show ...' commands, e.g. 'show system info', 'show session all filter destination 192.0.2.10'.",
)
IOS = PlatformRule(
    family="ios",
    read_verb="show",
    pipe_filters=frozenset({"include", "exclude", "begin", "section", "count"}),
    hint="Cisco IOS/NX-OS, Arista EOS: 'show ...' commands, e.g. 'show ip interface brief', 'show mac address-table | include 0011.2233'.",
)

# netmiko device_type -> rule
PLATFORMS: dict = {
    "juniper": JUNOS,
    "juniper_junos": JUNOS,
    "huawei": HUAWEI,
    "huawei_vrpv8": HUAWEI,
    "paloalto_panos": PANOS,
    "cisco_ios": IOS,
    "cisco_xe": IOS,
    "cisco_nxos": IOS,
    "arista_eos": IOS,
}

# Characters that never appear in a harmless show/display command but are used
# for chaining, redirection or escaping on some platforms.
FORBIDDEN_CHARS = set(";&`$<>\\\n\r\t\x00{}")


class CommandRejected(ValueError):
    """The command is not allowed. The message explains why, in plain words."""


def check_command(
    platform: str,
    command: str,
    blocked_words: Optional[list] = None,
    max_length: int = 200,
) -> str:
    """Return the normalised command if it is a read-only command for this platform, else raise CommandRejected."""
    rule = PLATFORMS.get((platform or "").strip().lower())
    if rule is None:
        raise CommandRejected(f"Unknown platform '{platform}'. Supported: {', '.join(sorted(PLATFORMS))}.")
    if not isinstance(command, str) or not command.strip():
        raise CommandRejected("Empty command.")
    if len(command) > max_length:
        raise CommandRejected(f"Command is longer than {max_length} characters.")
    bad = sorted({c for c in command if c in FORBIDDEN_CHARS or (ord(c) < 32)})
    if bad:
        shown = " ".join(repr(c) for c in bad)
        raise CommandRejected(f"Command contains characters that are not allowed: {shown}.")
    if any(ord(c) > 126 for c in command):
        raise CommandRejected("Command must use plain ASCII characters.")

    segments = [s.strip() for s in command.split("|")]
    head = segments[0].split()
    if not head:
        raise CommandRejected("Empty command before '|'.")
    if head[0].lower() != rule.read_verb:
        raise CommandRejected(
            f"Only '{rule.read_verb} ...' commands are allowed on {rule.family} devices "
            f"(the full word, no abbreviations)."
        )
    if len(head) < 2:
        raise CommandRejected(f"Say what to {rule.read_verb}, e.g. '{rule.read_verb} version'.")

    for seg in segments[1:]:
        words = seg.split()
        if not words:
            raise CommandRejected("Empty filter after '|'.")
        if words[0].lower() not in rule.pipe_filters:
            raise CommandRejected(
                f"Filter '| {words[0]}' is not allowed on {rule.family}. Allowed filters: {', '.join(sorted(rule.pipe_filters))}."
            )

    normalised = " | ".join(" ".join(seg.split()) for seg in segments)
    lowered = normalised.lower()
    for word in blocked_words or []:
        w = word.strip().lower()
        if w and re.search(r"(?<![\w-])" + re.escape(w) + r"(?![\w-])", lowered):
            raise CommandRejected(f"'{word.strip()}' is blocked by the administrator.")
    return normalised


# ---------------------------------------------------------------------------
# Secret redaction
# ---------------------------------------------------------------------------

_SECRET_WORDS = (
    "secret",
    "password",
    "passwd",
    "pre-shared-key",
    "psk",
    "community",
    "cipher",
    "irreversible-cipher",
    "authentication-key",
    "encrypted-password",
    "phash",
    "key-string",
    "private-key",
    "md5",
    "sha256-key",
)
_SECRET_RE = re.compile(
    r"(?i)(?<![\w-])(" + "|".join(re.escape(w) for w in _SECRET_WORDS) + r")(?![\w-])(\s*[:=]\s*|\s+|>)(\S[^\n]*)"
)
REDACTED = "<redacted>"


def redact(text: str) -> str:
    """Mask whatever follows a secret-looking keyword up to the end of the line."""
    return _SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)


# ---------------------------------------------------------------------------
# Inventory
# ---------------------------------------------------------------------------


@dataclass
class Device:
    name: str
    host: str
    platform: str
    port: int = 22
    description: str = ""
    extra: dict = field(default_factory=dict)


def parse_inventory(raw: str) -> dict:
    """Parse the devices Valve (a JSON list) into {lowercase name: Device}."""
    raw = (raw or "").strip()
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"The devices setting is not valid JSON: {exc.msg} (line {exc.lineno}).") from exc
    if not isinstance(data, list):
        raise ValueError("The devices setting must be a JSON list of objects.")
    devices: dict = {}
    for i, item in enumerate(data, 1):
        if not isinstance(item, dict):
            raise ValueError(f"Device #{i} is not an object.")
        missing = [k for k in ("name", "host", "platform") if not str(item.get(k, "")).strip()]
        if missing:
            raise ValueError(f"Device #{i} is missing: {', '.join(missing)}.")
        platform = str(item["platform"]).strip().lower()
        if platform not in PLATFORMS:
            raise ValueError(
                f"Device '{item['name']}' has unknown platform '{platform}'. Supported: {', '.join(sorted(PLATFORMS))}."
            )
        name = str(item["name"]).strip()
        if name.lower() in devices:
            raise ValueError(f"Device name '{name}' appears twice.")
        known = {"name", "host", "platform", "port", "description"}
        devices[name.lower()] = Device(
            name=name,
            host=str(item["host"]).strip(),
            platform=platform,
            port=int(item.get("port", 22)),
            description=str(item.get("description", "")),
            extra={k: v for k, v in item.items() if k not in known},
        )
    return devices


# ---------------------------------------------------------------------------
# SSH (netmiko). Kept in one small function so tests can replace it.
# ---------------------------------------------------------------------------


def netmiko_run(device: Device, command: str, settings: dict) -> str:
    """Open an SSH session with netmiko, run one command and close the session."""
    from netmiko import ConnectHandler  # imported here so the module loads without netmiko

    params: dict = {
        "device_type": device.platform,
        "host": device.host,
        "port": device.port,
        "username": settings["username"],
        "conn_timeout": settings["timeout"],
        "auth_timeout": settings["timeout"],
        "banner_timeout": settings["timeout"],
        "fast_cli": False,
    }
    if settings.get("password"):
        params["password"] = settings["password"]
    if settings.get("key_file"):
        params["use_keys"] = True
        params["key_file"] = settings["key_file"]
    else:
        params["use_keys"] = False
        params["allow_agent"] = False
    if settings.get("ssh_strict"):
        params["ssh_strict"] = True
        params["system_host_keys"] = True
    with ConnectHandler(**params) as conn:
        return conn.send_command(command, read_timeout=settings["timeout"])


# ---------------------------------------------------------------------------
# The tool
# ---------------------------------------------------------------------------


class Tools:
    class Valves(BaseModel):
        devices: str = Field(
            "[]",
            description='Devices as a JSON list: [{"name": "core-sw1", "host": "192.0.2.10", "platform": "juniper_junos", "description": "core switch"}]. Platforms: juniper_junos, huawei, huawei_vrpv8, paloalto_panos, cisco_ios, cisco_xe, cisco_nxos, arista_eos. Optional "port".',
        )
        username: str = Field("", description="SSH user. Use an account that can only read on every device.")
        password: str = Field("", description="SSH password (leave empty when using a key).")
        key_file: str = Field("", description="Optional path to a private SSH key on the Open WebUI server.")
        ssh_strict: bool = Field(
            False,
            description="Refuse hosts whose key is not in the server's known_hosts. Recommended once your hosts are known.",
        )
        timeout_seconds: int = Field(30, description="Connect and read timeout per device.")
        max_devices_per_call: int = Field(5, description="How many devices one tool call may touch.")
        max_parallel: int = Field(5, description="How many SSH sessions run at the same time.")
        max_output_chars: int = Field(
            12000, description="Longer output is cut (the model reads it all, so keep this modest)."
        )
        blocked_words: str = Field(
            "tech-support",
            description="Comma-separated words that are refused even inside a show/display command (e.g. heavy commands).",
        )
        redact_secrets: bool = Field(
            True,
            description="Mask values after words like password, secret, community, cipher, pre-shared-key in the output.",
        )
        allowed_users: str = Field(
            "",
            description="Optional comma-separated e-mails of Open WebUI users allowed to use this tool. Empty = anyone who can see the tool.",
        )
        audit_log_path: str = Field(
            "",
            description="Optional file on the server; every command (who, device, command, result) is appended as one JSON line.",
        )

    def __init__(self):
        self.valves = self.Valves()
        # Replaced in tests; signature: (Device, command, settings) -> str
        self._runner: Callable[[Device, str, dict], str] = netmiko_run

    # ----- public tool methods (the model sees these) -----

    async def list_network_devices(self, __user__: Optional[dict] = None) -> str:
        """
        List the network devices you can query, with their platform and the kind of commands each accepts.
        Call this first if you do not know the device names.
        """
        denied = self._user_denied(__user__)
        if denied:
            return denied
        try:
            devices = parse_inventory(self.valves.devices)
        except ValueError as exc:
            return f"Configuration error: {exc}"
        if not devices:
            return "No devices are configured. An administrator adds them in the tool's settings (devices)."
        lines = ["Devices you can query (read-only):"]
        for d in devices.values():
            rule = PLATFORMS[d.platform]
            desc = f" - {d.description}" if d.description else ""
            lines.append(f"- {d.name} ({d.platform}, commands start with '{rule.read_verb}'){desc}")
        lines.append("")
        lines.append("Command style per platform:")
        for rule in sorted({PLATFORMS[d.platform] for d in devices.values()}, key=lambda r: r.family):
            lines.append(f"- {rule.hint} Filters after '|': {', '.join(sorted(rule.pipe_filters))}.")
        return "\n".join(lines)

    async def run_show_command(
        self,
        devices: str,
        command: str,
        __user__: Optional[dict] = None,
        __event_emitter__: EventEmitter = None,
    ) -> str:
        """
        Run one read-only command on one or more network devices and return the output.
        Only 'show ...' (Juniper, Palo Alto, Cisco, Arista) or 'display ...' (Huawei) commands are accepted, with simple '|' filters.
        Never invent output: if a command is refused or fails, say so.
        :param devices: Device name, or several names separated by commas, exactly as listed by list_network_devices.
        :param command: The full command, e.g. "show interfaces terse" or "display interface brief".
        :return: The command output for each device.
        """
        denied = self._user_denied(__user__)
        if denied:
            return denied
        try:
            inventory = parse_inventory(self.valves.devices)
        except ValueError as exc:
            return f"Configuration error: {exc}"
        if not self.valves.username.strip():
            return "Configuration error: no SSH username is set in the tool's settings."

        names = [n.strip() for n in (devices or "").split(",") if n.strip()]
        names = list(dict.fromkeys(names))
        if not names:
            return "Name at least one device. Use list_network_devices to see them."
        if len(names) > self.valves.max_devices_per_call:
            return f"Too many devices in one call ({len(names)}); the limit is {self.valves.max_devices_per_call}."
        unknown = [n for n in names if n.lower() not in inventory]
        if unknown:
            known = ", ".join(d.name for d in inventory.values()) or "none"
            return f"Unknown device(s): {', '.join(unknown)}. Known devices: {known}."

        blocked = [w for w in self.valves.blocked_words.split(",") if w.strip()]
        jobs: list = []
        refusals: list = []
        for n in names:
            dev = inventory[n.lower()]
            try:
                jobs.append((dev, check_command(dev.platform, command, blocked)))
            except CommandRejected as exc:
                refusals.append(f"### {dev.name}\nRefused, nothing was sent: {exc}")
                self._audit(__user__, dev, command, "refused", str(exc))

        settings = {
            "username": self.valves.username.strip(),
            "password": self.valves.password,
            "key_file": self.valves.key_file.strip(),
            "ssh_strict": self.valves.ssh_strict,
            "timeout": max(5, int(self.valves.timeout_seconds)),
        }
        sem = asyncio.Semaphore(max(1, int(self.valves.max_parallel)))

        async def one(dev: Device, cmd: str) -> str:
            async with sem:
                await self._status(__event_emitter__, f"{dev.name}: {cmd}")
                started = time.monotonic()
                try:
                    out = await asyncio.to_thread(self._runner, dev, cmd, settings)
                except Exception as exc:  # netmiko raises many kinds; report them plainly
                    reason = _friendly_error(exc)
                    self._audit(__user__, dev, cmd, "error", reason)
                    return f"### {dev.name}\n`{cmd}` failed: {reason}"
                out = out or ""
                if self.valves.redact_secrets:
                    out = redact(out)
                limit = max(500, int(self.valves.max_output_chars))
                note = ""
                if len(out) > limit:
                    note = f"\n[output cut at {limit} of {len(out)} characters; use a '|' filter to narrow it]"
                    out = out[:limit]
                self._audit(__user__, dev, cmd, "ok", f"{len(out)} chars in {time.monotonic() - started:.1f}s")
                return f"### {dev.name}\n`{cmd}`\n```\n{out.rstrip()}\n```{note}"

        results = await asyncio.gather(*(one(d, c) for d, c in jobs)) if jobs else []
        await self._status(__event_emitter__, "Done", done=True)
        return "\n\n".join([*results, *refusals])

    # ----- helpers -----

    def _user_denied(self, user: Optional[dict]) -> str:
        allowed = {e.strip().lower() for e in self.valves.allowed_users.split(",") if e.strip()}
        if not allowed:
            return ""
        email = str((user or {}).get("email", "")).strip().lower()
        if email in allowed:
            return ""
        return "You are not allowed to use the network assistant. Ask an administrator."

    def _audit(self, user: Optional[dict], dev: Device, command: str, result: str, detail: str) -> None:
        path = self.valves.audit_log_path.strip()
        if not path:
            return
        entry = {
            "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "user": (user or {}).get("email") or (user or {}).get("name") or "",
            "device": dev.name,
            "host": dev.host,
            "command": command,
            "result": result,
            "detail": detail,
        }
        try:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass  # auditing must never break the answer

    @staticmethod
    async def _status(emitter: EventEmitter, text: str, done: bool = False) -> None:
        if emitter:
            await emitter({"type": "status", "data": {"description": text, "done": done}})


def _friendly_error(exc: Exception) -> str:
    name = type(exc).__name__
    text = str(exc).strip().splitlines()[0] if str(exc).strip() else ""
    if "Authentication" in name:
        return "login failed (check user, password or key)"
    if "Timeout" in name or "timed out" in text.lower():
        return "the device did not answer in time"
    if "ModuleNotFoundError" in name or "No module named" in text:
        return "netmiko is not installed on the Open WebUI server"
    return f"{name}: {text}"[:300] if text else name


def tool_metadata() -> Any:  # pragma: no cover - convenience for people reading the code
    return {"platforms": sorted(PLATFORMS)}
