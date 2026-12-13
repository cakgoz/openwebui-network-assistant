# Changelog

## 0.1.0

- First release: `list_network_devices` and `run_show_command` tools.
- Read-only allowlist for Juniper Junos, Huawei VRP, Palo Alto PAN-OS, Cisco IOS/IOS-XE/NX-OS and Arista EOS.
- Secret masking in output, per-user allow list, JSON-lines audit log.
- Tests: allowlist and redaction unit tests, end-to-end tests with netmiko against a fake SSH device.
