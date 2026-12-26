"""VPN supervisor: runs openconnect on a tun device (configured by net.py), answers its login prompts, and
reconnects when the connection drops."""
import asyncio
import collections
import logging
import os
import re
import shlex
import signal
import time

import bark
import config
import schools
import sso
import totp
from net import NetError, net
from browser import BrowserLoginError
from schools import LoginRejected

log = logging.getLogger("vpn")

TUNSCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tunscript.sh")
STABLE_SECONDS = 60  # a drop after this long counts as a fresh drop and resets the failure count
IP_RE = re.compile(r"(?:Connected as|Configured as) ([0-9a-fA-F.:]+)")


class FatalError(Exception):
    """An error that retrying will not fix (wrong password, untrusted certificate...). Stop at once so the
    account does not get locked."""


class VPNManager:
    def __init__(self, broadcast, browser):
        self.broadcast = broadcast
        self.browser = browser
        self.state = "idle"
        self.desired = False
        self.ip = None
        self.connected_since = None
        self.failures = 0
        self.last_error = ""
        self.logs = collections.deque(maxlen=500)
        self._task = None
        self._proc = None
        self._sso = None  # (settings it was made with, server, cookie) of the last web login, to reconnect without a new one
        self.last_totp = None  # servers usually refuse a code that was already used

    # ---------- status and log ----------
    def status(self):
        cfg = config.get()
        return {
            "type": "status", "state": self.state, "desired": self.desired, "ip": self.ip,
            "connected_since": self.connected_since, "failures": self.failures,
            "max_retries": cfg["max_retries"], "last_error": self.last_error,
            "auth_mode": cfg["auth_mode"], "server": cfg["server"], "fallback_direct": cfg["fallback_direct"],
            "net_error": net.error, "bypass_codes_left": len(config.bypass_codes()),
        }

    async def _set(self, state, **kw):
        self.state = state
        for k, v in kw.items():
            setattr(self, k, v)
        await self.broadcast(self.status())

    async def log(self, msg):
        entry = {"type": "log", "ts": time.time(), "msg": msg}
        self.logs.append(entry)
        log.info("%s", msg)
        await self.broadcast(entry)

    async def notify(self, title, body):
        url = config.get()["bark_url"]
        if not url:
            return
        try:
            await bark.push(url, title, body)
            await self.log(f"Bark push sent: {title}")
        except Exception as e:
            await self.log(f"Bark push failed: {e}")

    # ---------- control ----------
    async def start(self):
        cfg = config.get()
        if not cfg["server"]:
            raise ValueError("Set the server address first")
        if cfg["auth_mode"] == "password" and not cfg["username"]:
            raise ValueError("Password login needs a username")
        if not net.ready:
            raise ValueError(net.error or "Network setup is not ready")
        if self._task and not self._task.done():
            return
        self.desired = True
        self.failures = 0
        self.last_error = ""
        self._task = asyncio.create_task(self._run())

    async def stop(self):
        self.desired = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):
                pass
            self._task = None
        await self._kill()
        self._sso = None
        await net.tun_down()
        await self.browser.close()
        await self._set("idle", ip=None, connected_since=None)
        await self.log("Disconnected")

    async def _kill(self):
        p = self._proc
        if not p or p.returncode is not None:
            return
        self._sso = None  # logged out below, so the cookie is of no more use
        try:
            os.killpg(p.pid, signal.SIGTERM)  # on SIGTERM openconnect logs the session out
            await asyncio.wait_for(p.wait(), 8)
        except (ProcessLookupError, asyncio.TimeoutError):
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    # ---------- reconnect loop ----------
    async def _run(self):
        try:
            while self.desired:
                cfg = config.get()
                connected_for, fatal = 0, False
                try:
                    connected_for, last_line = await self._attempt(cfg)
                    err = (f"VPN connection dropped after {int(connected_for)} s" if connected_for
                           else f"could not connect: {last_line or 'openconnect exited'}")
                except (FatalError, LoginRejected) as e:
                    err, fatal = str(e), True
                except (sso.SSOError, BrowserLoginError, OSError) as e:
                    err = str(e)
                except Exception as e:
                    log.exception("connection error")
                    err = f"{type(e).__name__}: {e}"
                await self._kill()
                if not self.desired:
                    break
                if connected_for >= STABLE_SECONDS:
                    self.failures = 0
                self.failures += 1
                self.last_error = err
                await self.log(f"Failed: {err}")
                if fatal or self.failures > cfg["max_retries"]:
                    self.desired = False
                    await self.browser.close()
                    await self._set("failed", ip=None, connected_since=None)
                    why = "Error that retrying will not fix" if fatal else f"{self.failures} failed attempt{'s' if self.failures != 1 else ''} in a row"
                    await self.log(f"Stopped retrying: {why}")
                    await self.notify("cisco2proxy: VPN is down", f"Stopped retrying: {why}. Last error: {err}")
                    break
                await self._set("reconnecting", ip=None, connected_since=None)
                wait = cfg["retry_interval"]
                await self.log(f"Retry {self.failures}/{cfg['max_retries']} in {wait} s")
                await asyncio.sleep(wait)
        except asyncio.CancelledError:
            raise

    async def _attempt(self, cfg):
        """Connect once. Returns (seconds the tunnel was up, 0 if never; openconnect's last output line)."""
        cmd = ["openconnect", "--protocol=anyconnect", "--interface", "tun0", "--script", TUNSCRIPT]
        cookie, reused = None, False
        server = cfg["server"]
        if cfg["auth_mode"] == "sso":
            made_with = (cfg["server"], cfg["group"], cfg["username"])
            reused = self._sso is not None and self._sso[0] == made_with
            if reused:
                await self.log("SSO: reconnecting with the previous VPN session")
            else:
                await self._set("authenticating")
                self._sso = (made_with, *await sso.authenticate(cfg["server"], cfg["group"], self._browser_login, self.log))
            _, server, cookie = self._sso
            cmd += ["--cookie-on-stdin", "--useragent", sso.USER_AGENT]
        else:
            cmd += ["--user", cfg["username"]]
            if cfg["group"]:
                cmd += ["--authgroup", cfg["group"]]
        cmd += shlex.split(cfg["extra_args"]) + [server]

        await self._set("connecting")
        await self.log(f"Starting openconnect for {server}")
        self._proc = proc = await asyncio.create_subprocess_exec(
            "stdbuf", "-o0", "-e0", *cmd, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT, start_new_session=True,
        )
        if cookie:
            proc.stdin.write(cookie.encode() + b"\n")
            await proc.stdin.drain()

        session = _Session(self, cfg, proc)
        try:
            await session.read_output()
            await proc.wait()
        finally:
            await net.tun_down()
        if session.fatal:
            raise FatalError(session.fatal)
        connected_for = time.time() - self.connected_since if self.connected_since else 0
        await self.log(f"openconnect exited (code {proc.returncode})")
        self.connected_since = None
        if session.reached_server and connected_for < STABLE_SECONDS:  # not a network problem: don't rely on this session
            self._sso = None
            if reused and not connected_for:
                await self.log("SSO: the server no longer accepts the previous session, logging in again")
                return await self._attempt(cfg)
        return connected_for, session.last_line

    async def _tun_event(self, info):
        """A line from tunscript.sh: the tunnel came up or went away."""
        if info["reason"] == "connect":
            try:
                await net.tun_up(info)
            except NetError as e:
                await self.log(f"Could not set up the tunnel: {e}")
                return await self._kill()
            self.ip = info["ip"] or self.ip
            await self._set("connected", connected_since=time.time(), last_error="")
            dns = ", ".join(info["dns"]) or "none"
            await self.log(f"Connected, VPN address {self.ip or 'unknown'}, DNS {dns}. Proxy and WireGuard are ready")
        elif info["reason"] == "disconnect":
            await net.tun_down()
            if self.state == "connected":
                await self._set("connecting")  # connected_since is still needed to tell how long it was up

    async def _browser_login(self, login_url, final_url, names, err_name):
        await self._set("waiting_login")
        await self.log("SSO: opening the web login (finishes by itself if the IdP session is still valid)")

        cfg = config.get()
        school = schools.for_server(cfg["server"])
        autofill = school(cfg["username"], cfg["password"], self.log) if school else None

        async def manual(push):
            if push:
                await self.log("Duo: approve the push on your phone")
                return await self.notify("cisco2proxy: approve the Duo push",
                                         "The VPN is logging in. If Duo asks for a number, it is on the admin page")
            await self.log("SSO: log in by hand in the admin page")
            await self.notify("cisco2proxy: login needed", "Open the admin page to finish the VPN login")

        return await self.browser.login(login_url, final_url, names, err_name,
                                        cfg["sso_login_timeout"], manual, autofill)


class _Session:
    """Reads openconnect's output, spots interactive prompts and answers them."""

    def __init__(self, mgr, cfg, proc):
        self.mgr, self.cfg, self.proc = mgr, cfg, proc
        self.fatal = None
        self.password_sent = False
        self.answers = 0
        self.reached_server = False
        self.last_line = ""

    async def read_output(self):
        out, partial = self.proc.stdout, ""
        while True:
            try:
                # a partial line with no more output for 0.5 s is a prompt waiting for input
                chunk = await asyncio.wait_for(out.read(4096), 0.5 if partial else None)
            except asyncio.TimeoutError:
                prompt, partial = partial.strip(), ""
                await self.mgr.log(f"[openconnect] {prompt}")
                if prompt.endswith((":", "?")):
                    await self._answer(prompt)
                continue
            if not chunk:
                break
            partial += chunk.decode(errors="replace").replace("\r", "")
            *lines, partial = partial.split("\n")
            for line in lines:
                await self._line(line)

    async def _line(self, line):
        if not line.strip():
            return
        if line.startswith("c2p-tun "):
            return await self.mgr._tun_event(_parse_tun(line))
        await self.mgr.log(f"[openconnect] {line}")
        if not line.startswith(("Failed to complete authentication", "Failed to open HTTPS connection")):
            self.last_line = line.strip()  # keep the specific reason, not openconnect's generic last words
        if line.startswith("Connected to HTTPS on"):
            self.reached_server = True
        if m := IP_RE.search(line):
            self.mgr.ip = m.group(1)
        if "Login failed" in line or "Authentication failed" in line:
            await self._abort("The server rejected the login (wrong username, password or code?). Not retrying, so the account does not get locked")

    async def _abort(self, reason):
        if not self.fatal:
            self.fatal = reason
        await self.mgr._kill()

    async def _send(self, text):
        self.answers += 1
        self.proc.stdin.write(text.encode() + b"\n")
        await self.proc.stdin.drain()

    async def _answer(self, prompt):
        low, cfg = prompt.lower(), self.cfg
        if self.answers >= 6:
            return await self._abort(f"Server keeps asking for input, giving up: {prompt}")
        if "enter 'yes'" in low:
            await self._send("no")
            return await self._abort("Server certificate is not trusted. If you trust it, copy the --servercert pin-sha256:... value from the log into Extra openconnect arguments")
        if "group" in low:
            if cfg["group"]:
                return await self._send(cfg["group"])
            return await self._abort(f"Server wants a group; set Group in the settings: {prompt}")
        if "username" in low or "user name" in low:
            return await self._send(cfg["username"])
        if not self.password_sent and cfg["auth_mode"] == "password":
            self.password_sent = True
            await self.mgr.log("Sent the password")
            return await self._send(cfg["password"])
        if cfg["totp_secret"]:
            code, remaining, _ = totp.now(cfg["totp_secret"])
            if remaining < 3 or code == self.mgr.last_totp:  # about to expire, or already used: wait for the next one
                await self.mgr.log(f"Waiting {remaining} s for a fresh TOTP code")
                await asyncio.sleep(remaining + 0.5)
                code, _, _ = totp.now(cfg["totp_secret"])
            self.mgr.last_totp = code
            await self.mgr.log("Sent the TOTP code")
            return await self._send(code)
        await self._abort(f"Server asks for more input but no TOTP secret is set: {prompt}")


def _parse_tun(line):
    """c2p-tun reason=... dev=... ip=... mtu=... gw=... dns=a,b domain=rest of the line"""
    head, _, domain = line.partition(" domain=")
    info = dict(kv.split("=", 1) for kv in head.split()[1:] if "=" in kv)
    info["dns"] = [d for d in info.get("dns", "").split(",") if d]
    info["domain"] = domain.strip()
    return info
