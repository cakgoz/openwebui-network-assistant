import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import network_assistant_tool as nat  # noqa: E402
from network_assistant_tool import CommandRejected, Tools, check_command, parse_inventory, redact  # noqa: E402

INVENTORY = json.dumps(
    [
        {"name": "core-sw1", "host": "192.0.2.10", "platform": "juniper_junos", "description": "core"},
        {"name": "edge-sw2", "host": "192.0.2.11", "platform": "huawei"},
        {"name": "fw1", "host": "192.0.2.1", "platform": "paloalto_panos"},
        {"name": "lab-r1", "host": "192.0.2.20", "platform": "cisco_ios", "port": 2222},
    ]
)


# ---------------------------------------------------------------- allowlist


@pytest.mark.parametrize(
    "platform,command,expected",
    [
        ("juniper_junos", "show interfaces terse", "show interfaces terse"),
        ("juniper_junos", "  SHOW   version  ", "SHOW version"),
        (
            "juniper_junos",
            "show ethernet-switching table | match ge-0/0/1",
            "show ethernet-switching table | match ge-0/0/1",
        ),
        (
            "juniper_junos",
            "show configuration | display set | match vlan",
            "show configuration | display set | match vlan",
        ),
        ("huawei", "display interface brief", "display interface brief"),
        ("huawei_vrpv8", "display mac-address | include 0011-2233", "display mac-address | include 0011-2233"),
        ("paloalto_panos", "show system info", "show system info"),
        (
            "paloalto_panos",
            "show session all filter destination 192.0.2.10",
            "show session all filter destination 192.0.2.10",
        ),
        ("cisco_ios", "show ip interface brief | include up", "show ip interface brief | include up"),
        ("arista_eos", "show mac address-table | section Vlan", "show mac address-table | section Vlan"),
    ],
)
def test_allowed(platform, command, expected):
    assert check_command(platform, command) == expected


@pytest.mark.parametrize(
    "platform,command,reason",
    [
        ("juniper_junos", "configure", "Only 'show"),
        ("juniper_junos", "request system reboot", "Only 'show"),
        ("juniper_junos", "sh version", "Only 'show"),
        ("juniper_junos", "start shell", "Only 'show"),
        ("juniper_junos", "show", "Say what"),
        ("juniper_junos", "show configuration | save /var/tmp/x", "Filter '| save'"),
        ("juniper_junos", "show version; request system reboot", "not allowed"),
        ("juniper_junos", "show version && reboot", "not allowed"),
        ("juniper_junos", "show version\nrequest system halt", "not allowed"),
        ("juniper_junos", "show version |", "Empty filter"),
        ("juniper_junos", "show log messages > /tmp/x", "not allowed"),
        ("huawei", "show interface", "Only 'display"),
        ("huawei", "dis int brief", "Only 'display"),
        ("huawei", "system-view", "Only 'display"),
        ("huawei", "display current-configuration | redirect file", "Filter '| redirect'"),
        ("paloalto_panos", "set cli pager off", "Only 'show"),
        ("paloalto_panos", "request restart system", "Only 'show"),
        ("paloalto_panos", "debug software restart process mgmt", "Only 'show"),
        ("cisco_ios", "show running-config | redirect flash:x", "Filter '| redirect'"),
        ("cisco_ios", "show running-config | tee flash:x", "Filter '| tee'"),
        ("cisco_ios", "copy running-config tftp:", "Only 'show"),
        ("arista_eos", "show running-config > flash:x", "not allowed"),
        ("cisco_ios", "show `reload`", "not allowed"),
        ("cisco_ios", "show version $(reload)", "not allowed"),
        ("cisco_ios", "show versión", "ASCII"),
        ("cisco_ios", "", "Empty"),
        ("plan9", "show version", "Unknown platform"),
    ],
)
def test_refused(platform, command, reason):
    with pytest.raises(CommandRejected) as err:
        check_command(platform, command)
    assert reason in str(err.value)


def test_blocked_words():
    with pytest.raises(CommandRejected):
        check_command("cisco_ios", "show tech-support", blocked_words=["tech-support"])
    # a word only matches as a whole word
    assert check_command("cisco_ios", "show tech-supportive", blocked_words=["tech-support"])


def test_length_limit():
    with pytest.raises(CommandRejected):
        check_command("cisco_ios", "show " + "a" * 300)


# ---------------------------------------------------------------- redaction


def test_redact_common_secret_lines():
    text = "\n".join(
        [
            'set system root-authentication encrypted-password "$6$abc"',
            "set snmp community public authorization read-only",
            " local-user admin password irreversible-cipher $1c$XYZ$",
            " snmp-agent community read cipher %^%#abc%^%#",
            "enable secret 9 $9$xyz",
            "username netops privilege 1 secret 9 $9$qqq",
            "<phash>$1$hash</phash>",
            "interface ge-0/0/1 is up",
        ]
    )
    out = redact(text)
    assert "$6$abc" not in out and "$1c$XYZ$" not in out and "%^%#abc" not in out
    assert "$9$xyz" not in out and "$9$qqq" not in out and "$1$hash" not in out
    assert "public" not in out
    assert "interface ge-0/0/1 is up" in out
    assert out.count("<redacted>") == 7


# ---------------------------------------------------------------- inventory


def test_parse_inventory():
    inv = parse_inventory(INVENTORY)
    assert set(inv) == {"core-sw1", "edge-sw2", "fw1", "lab-r1"}
    assert inv["lab-r1"].port == 2222


@pytest.mark.parametrize(
    "raw,msg",
    [
        ("{", "not valid JSON"),
        ('{"name": "x"}', "JSON list"),
        ('[{"name": "x", "host": "h"}]', "missing: platform"),
        ('[{"name": "x", "host": "h", "platform": "toaster"}]', "unknown platform"),
        (
            '[{"name": "x", "host": "h", "platform": "huawei"}, {"name": "X", "host": "i", "platform": "huawei"}]',
            "twice",
        ),
    ],
)
def test_parse_inventory_errors(raw, msg):
    with pytest.raises(ValueError) as err:
        parse_inventory(raw)
    assert msg in str(err.value)


# ---------------------------------------------------------------- tool


def make_tool(tmp_path, **valves):
    tool = Tools()
    tool.valves = Tools.Valves(devices=INVENTORY, username="reader", password="pw", **valves)
    calls = []

    def fake_runner(dev, cmd, settings):
        calls.append((dev.name, cmd, settings))
        if dev.name == "edge-sw2" and "fail" in cmd:
            raise TimeoutError("timed out")
        return f"output of {cmd} on {dev.name}\n snmp-agent community read cipher SECRET"

    tool._runner = fake_runner
    return tool, calls


async def test_list_devices(tmp_path):
    tool, _ = make_tool(tmp_path)
    out = await tool.list_network_devices()
    assert "core-sw1 (juniper_junos" in out and "'display'" in out and "192.0.2.11" not in out


async def test_run_one_device(tmp_path):
    tool, calls = make_tool(tmp_path)
    events = []

    async def emit(e):
        events.append(e)

    out = await tool.run_show_command("core-sw1", "show interfaces terse", __event_emitter__=emit)
    assert calls[0][:2] == ("core-sw1", "show interfaces terse")
    assert calls[0][2]["username"] == "reader"
    assert "output of show interfaces terse on core-sw1" in out
    assert "SECRET" not in out and "<redacted>" in out
    assert events[-1]["data"]["done"] is True


async def test_refused_command_is_never_sent(tmp_path):
    tool, calls = make_tool(tmp_path)
    out = await tool.run_show_command("core-sw1", "request system reboot")
    assert calls == []
    assert "Refused, nothing was sent" in out


async def test_mixed_platforms_each_checked(tmp_path):
    tool, calls = make_tool(tmp_path)
    out = await tool.run_show_command("core-sw1, edge-sw2", "show version")
    # 'show' is fine on Junos but refused on Huawei
    assert [c[0] for c in calls] == ["core-sw1"]
    assert "edge-sw2" in out and "Only 'display" in out


async def test_errors_are_reported(tmp_path):
    tool, _ = make_tool(tmp_path)
    out = await tool.run_show_command("edge-sw2", "display fail")
    assert "did not answer in time" in out


async def test_unknown_and_too_many_devices(tmp_path):
    tool, calls = make_tool(tmp_path, max_devices_per_call=2)
    assert "Unknown device" in await tool.run_show_command("nope", "show version")
    assert "Too many devices" in await tool.run_show_command("core-sw1,fw1,lab-r1", "show version")
    assert calls == []


async def test_output_is_cut(tmp_path):
    tool, _ = make_tool(tmp_path, max_output_chars=500, redact_secrets=False)
    tool._runner = lambda d, c, s: "x" * 2000
    out = await tool.run_show_command("fw1", "show system info")
    assert "output cut at 500 of 2000" in out


async def test_allowed_users_and_audit(tmp_path):
    log = tmp_path / "audit.jsonl"
    tool, calls = make_tool(tmp_path, allowed_users="ops@example.com", audit_log_path=str(log))
    out = await tool.run_show_command("fw1", "show system info", __user__={"email": "guest@example.com"})
    assert "not allowed" in out and calls == []
    await tool.run_show_command("fw1", "show system info", __user__={"email": "OPS@example.com"})
    await tool.run_show_command("fw1", "request restart system", __user__={"email": "ops@example.com"})
    entries = [json.loads(line) for line in log.read_text().splitlines()]
    assert [e["result"] for e in entries] == ["ok", "refused"]
    assert entries[0]["user"].lower() == "ops@example.com" and entries[0]["device"] == "fw1"


async def test_missing_username(tmp_path):
    tool, _ = make_tool(tmp_path)
    tool.valves.username = ""
    assert "no SSH username" in await tool.run_show_command("fw1", "show system info")


def test_friendly_errors():
    class NetmikoAuthenticationException(Exception):
        pass

    assert "login failed" in nat._friendly_error(NetmikoAuthenticationException("x"))
    assert "netmiko is not installed" in nat._friendly_error(ModuleNotFoundError("No module named 'netmiko'"))
