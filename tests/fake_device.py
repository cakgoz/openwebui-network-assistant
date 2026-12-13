"""A tiny SSH server that behaves like a network device CLI, for end-to-end tests.

It answers a few commands with canned text, prints a prompt after every line
and records every line it received, so tests can check exactly what was sent.
"""

import socket
import threading

import paramiko

PROMPTS = {
    "juniper_junos": "reader@lab-sw> ",
    "huawei": "<lab-sw>",
    "cisco_ios": "lab-r1>",
}


# What a real device prints for the session settings netmiko sends on login.
SESSION_REPLIES = {
    "juniper_junos": {
        "set cli screen-width 511": "Screen width set to 511",
        "set cli screen-length 0": "Screen length set to 0",
        "set cli complete-on-space off": "Disabling complete-on-space",
    },
    "huawei": {
        "screen-length 0 temporary": "Info: The configuration takes effect on the current user terminal interface only.",
    },
    "cisco_ios": {},
}


class _Server(paramiko.ServerInterface):
    def __init__(self, username, password):
        self.username = username
        self.password = password
        self.shell_ready = threading.Event()

    def check_auth_password(self, username, password):
        if username == self.username and password == self.password:
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, *args):
        return True

    def check_channel_shell_request(self, channel):
        self.shell_ready.set()
        return True


class FakeDevice:
    def __init__(self, platform="juniper_junos", username="reader", password="pw", responses=None):
        self.platform = platform
        self.prompt = PROMPTS[platform]
        self.username = username
        self.password = password
        self.responses = {**SESSION_REPLIES[platform], **(responses or {})}
        self.received: list = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(5)
        self.port = self._sock.getsockname()[1]
        self._key = paramiko.RSAKey.generate(2048)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._sock.close()

    def _serve(self):
        while not self._stop.is_set():
            try:
                client, _ = self._sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _handle(self, client):
        transport = paramiko.Transport(client)
        transport.add_server_key(self._key)
        server = _Server(self.username, self.password)
        try:
            transport.start_server(server=server)
        except Exception:
            return
        chan = transport.accept(10)
        if chan is None:
            return
        server.shell_ready.wait(10)
        buf = ""
        try:
            chan.send(f"\r\nWelcome to the lab\r\n{self.prompt}")
            while not self._stop.is_set():
                data = chan.recv(1024)
                if not data:
                    break
                buf += data.decode(errors="replace")
                while "\n" in buf or "\r" in buf:
                    idx = min(i for i in (buf.find("\n"), buf.find("\r")) if i >= 0)
                    line, buf = buf[:idx], buf[idx + 1 :]
                    line = line.strip()
                    if line:
                        self.received.append(line)
                    out = self.responses.get(line, "")
                    text = f"{line}\r\n"
                    if out:
                        text += out.replace("\n", "\r\n") + "\r\n"
                    chan.send(text + self.prompt)
        except (EOFError, OSError):
            pass  # the client hung up
        finally:
            try:
                chan.close()
                transport.close()
            except (EOFError, OSError):
                pass
