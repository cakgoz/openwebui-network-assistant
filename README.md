# Network Assistant for Open WebUI (read-only)

[![tests](https://github.com/cakgoz/openwebui-network-assistant/actions/workflows/ci.yml/badge.svg)](https://github.com/cakgoz/openwebui-network-assistant/actions/workflows/ci.yml)

Ask your local LLM about your network in plain language. The model looks at your
switches and firewalls over SSH, using **read-only commands only**, and answers from
what the devices actually say.

> "Is ge-0/0/12 on core-sw1 up, and which VLAN is it in?"
> "Which interfaces on edge-sw2 have errors?"
> "Show the active sessions on fw1 towards 192.0.2.50."

Türkçe özet: [README.tr.md](README.tr.md)

| Platform | netmiko `platform` | Commands the model may run |
|---|---|---|
| Juniper Junos | `juniper_junos` | `show ...` |
| Huawei VRP | `huawei`, `huawei_vrpv8` | `display ...` |
| Palo Alto PAN-OS | `paloalto_panos` | `show ...` |
| Cisco IOS / IOS-XE / NX-OS | `cisco_ios`, `cisco_xe`, `cisco_nxos` | `show ...` |
| Arista EOS | `arista_eos` | `show ...` |

It is a single-file [Open WebUI](https://github.com/open-webui/open-webui) Tool built on
[netmiko](https://github.com/ktbyers/netmiko). It works with any model that can call tools
(llama.cpp, Ollama, vLLM, or a hosted API).

## Safety model

Giving an LLM a shell on network gear deserves care. This tool uses two layers and you
should use both.

1. **A read-only account on every device. This is the real protection.**
   Even if everything else failed, the account could not change anything.
   - Junos: `set system login user ai-reader class read-only`
   - Huawei VRP: a local user at privilege level 1 (monitoring) with `service-type ssh`
   - PAN-OS: an administrator with the built-in `superreader` role
   - Cisco IOS: a user at `privilege 1`
2. **An allowlist in the tool.** Before an SSH session is opened, every command is checked:
   - It must start with the platform's read verb, as a full word (`show`, or `display` on Huawei).
     Abbreviations such as `sh` or `dis` are refused, so nothing can be mistaken for another verb.
   - After `|` only harmless filters are accepted, per platform
     (for example `match`, `except`, `count`, `display` on Junos; `include`, `exclude`, `begin` on Huawei and Cisco).
     Filters that write files, like Junos `| save` or Cisco `| redirect` and `| tee`, are refused.
   - Characters used for chaining or redirection (``; & $ ` < > \ { }``, new lines) are refused.
   - Words you list in `blocked_words` are refused (default: `tech-support`).

   A refused command is never sent; the model is told why, in plain words.

Also built in:

- **Secret masking**: values after `password`, `secret`, `community`, `cipher`,
  `pre-shared-key`, `encrypted-password` and similar words are replaced with `<redacted>`
  before the output reaches the model.
- **Who may use it**: Open WebUI's own tool permissions, plus an optional `allowed_users` list of e-mails.
- **Audit log**: optional JSON-lines file with time, user, device, command and result for every call,
  including refused ones.
- **Limits**: devices per call, parallel sessions, timeout and output length.

When netmiko logs in it sends its own session settings (Junos `set cli screen-length 0`,
Huawei `screen-length 0 temporary`, PAN-OS `set cli pager off`, Cisco `terminal length 0`). These only affect the
current SSH session and change no configuration.

## Install

1. In Open WebUI go to **Workspace → Tools → +** and paste the content of
   [`network_assistant_tool.py`](network_assistant_tool.py). Open WebUI installs netmiko
   from the `requirements:` line the first time (or run `pip install netmiko` in its environment).
2. Open the tool's **Valves** (gear icon) and fill in at least `devices` and `username`, plus `password` or `key_file`.
3. Enable the tool for a model (Workspace → Models → Tools), or per chat with the `+` button.
   Models with native function calling work best.

Example `devices` value:

```json
[
  {"name": "core-sw1", "host": "192.0.2.10", "platform": "juniper_junos", "description": "core switch"},
  {"name": "edge-sw2", "host": "192.0.2.11", "platform": "huawei"},
  {"name": "fw1", "host": "192.0.2.1", "platform": "paloalto_panos"},
  {"name": "lab-r1", "host": "192.0.2.20", "platform": "cisco_ios", "port": 2222}
]
```

## Valves

| Valve | Default | What it does |
|---|---|---|
| `devices` | `[]` | JSON list of devices: `name`, `host`, `platform`, optional `port` and `description`. |
| `username` | | SSH user (read-only account). |
| `password` | | SSH password, empty when using a key. |
| `key_file` | | Path to a private key on the Open WebUI server. |
| `ssh_strict` | `false` | Refuse hosts not in the server's `known_hosts`. Turn on once hosts are known. |
| `timeout_seconds` | `30` | Connect and read timeout per device. |
| `max_devices_per_call` | `5` | Devices one call may touch. |
| `max_parallel` | `5` | SSH sessions at the same time. |
| `max_output_chars` | `12000` | Longer output is cut; the model is told to narrow it with a filter. |
| `blocked_words` | `tech-support` | Comma-separated words refused even inside show/display commands. |
| `redact_secrets` | `true` | Mask secret values in output. |
| `allowed_users` | | Comma-separated e-mails allowed to use the tool; empty means everyone who can see it. |
| `audit_log_path` | | File where every call is appended as one JSON line. |

## What the model sees

Two tools:

- `list_network_devices()` lists device names, platforms and the command style each accepts
  (host addresses are not shown to the model).
- `run_show_command(devices, command)` runs one command on one or more devices (comma-separated)
  and returns the output per device, or the reason it was refused or failed.

## Development

```bash
pip install pydantic netmiko paramiko pytest pytest-asyncio ruff
python -m pytest -q
ruff check . && ruff format --check .
```

The tests cover the allowlist (allowed and refused commands per platform), secret masking,
inventory parsing, limits, per-user access, the audit log, and an end-to-end path where real
netmiko logs in to a small fake SSH device (`tests/fake_device.py`) and the test checks every
line the device received.

The tool has not yet been run against every listed platform and software version in the field.
If a device needs a different netmiko `platform` or a filter is missing, please open an issue.

## License

MIT
