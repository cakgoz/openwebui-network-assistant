"""End-to-end: the real netmiko code path against a fake SSH device."""

import json
import sys
from pathlib import Path

import pytest

pytest.importorskip("netmiko")
pytest.importorskip("paramiko")

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fake_device import FakeDevice  # noqa: E402
from network_assistant_tool import Tools  # noqa: E402

JUNOS_OUT = """Interface               Admin Link Proto    Local                 Remote
ge-0/0/0                up    up
ge-0/0/1                up    down"""


def tool_for(dev, platform, password="pw"):
    tool = Tools()
    tool.valves = Tools.Valves(
        devices=json.dumps([{"name": "lab-sw", "host": "127.0.0.1", "port": dev.port, "platform": platform}]),
        username="reader",
        password=password,
        timeout_seconds=10,
    )
    return tool


@pytest.mark.parametrize(
    "platform,command,output",
    [
        ("juniper_junos", "show interfaces terse", JUNOS_OUT),
        ("huawei", "display version", "Huawei Versatile Routing Platform Software\nVRP (R) software, Version 5.170"),
        ("cisco_ios", "show version", "Cisco IOS Software, lab image"),
    ],
)
async def test_netmiko_against_fake_device(platform, command, output):
    with FakeDevice(platform=platform, responses={command: output}) as dev:
        out = await tool_for(dev, platform).run_show_command("lab-sw", command)
    assert output.splitlines()[-1].strip() in out, out
    assert command in dev.received
    # Only the read command, netmiko's own session settings (paging, width) and its logout were sent.
    for line in dev.received:
        assert line.split()[0].lower() in {
            "show",
            "display",
            "set",
            "screen-length",
            "terminal",
            "screen-width",
            "exit",
            "quit",
        }, line


async def test_wrong_password_is_reported():
    with FakeDevice(platform="cisco_ios") as dev:
        out = await tool_for(dev, "cisco_ios", password="wrong").run_show_command("lab-sw", "show version")
    assert "login failed" in out


async def test_refused_command_opens_no_session():
    with FakeDevice(platform="juniper_junos") as dev:
        out = await tool_for(dev, "juniper_junos").run_show_command("lab-sw", "request system reboot")
    assert "Refused" in out
    assert dev.received == []
