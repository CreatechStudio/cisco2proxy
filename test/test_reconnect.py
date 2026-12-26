"""Drops a real tunnel to the test ocserv and checks when the VPN session is reused. See README for how to run it.
Start a fresh c2p-ocserv for each run: it only accepts two one-time code logins.

ocserv has no web login, so sso.authenticate is replaced with `openconnect --authenticate`.
"""
import asyncio
import os
import re
import signal
import sys
import tempfile
import time

os.environ["DATA_DIR"] = tempfile.mkdtemp()
sys.path.insert(0, "/app")
import config
import sso
import totp
import vpn
from net import net

SERVER = "c2p-ocserv"
SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
vpn.STABLE_SECONDS = 5
logins = []
used_codes = set()


async def openconnect(*args, stdin=""):
    p = await asyncio.create_subprocess_exec("openconnect", *args, SERVER, stdin=asyncio.subprocess.PIPE,
                                             stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    return (await p.communicate(stdin.encode()))[0].decode()


async def fake_authenticate(server, group, run_browser_login, log):
    while (code := totp.now(SECRET)[0]) in used_codes:
        await asyncio.sleep(1)
    used_codes.add(code)
    out = await openconnect("--authenticate", "--user", "alice", "--passwd-on-stdin", "--servercert", PIN,
                            stdin=f"secret\n{code}\n")
    logins.append(time.time())
    return SERVER, re.search(r"COOKIE='?([^'\n]+)", out)[1]


class FakeBrowser:
    async def close(self):
        pass


async def until(check, timeout=90):
    end = time.time() + timeout
    while not check():
        assert time.time() < end, "timed out"
        await asyncio.sleep(0.2)


async def main():
    global PIN
    PIN = re.search(r"pin-sha256:\S+", await openconnect("--authenticate", "--non-inter"))[0]
    sso.authenticate = fake_authenticate
    config.load()
    config.update({"server": SERVER, "auth_mode": "sso", "extra_args": f"--servercert {PIN}", "retry_interval": 1})
    await net.init()

    async def broadcast(msg):
        if msg["type"] == "log":
            print("   ", msg["msg"])

    m = vpn.VPNManager(broadcast, FakeBrowser())

    async def drop(sig):
        since = m.connected_since
        os.killpg(m._proc.pid, sig)
        await until(lambda: m.state == "connected" and m.connected_since != since)

    await m.start()
    await until(lambda: m.state == "connected")
    assert len(logins) == 1
    await asyncio.sleep(6)
    for sig in (signal.SIGKILL, signal.SIGHUP):  # a crash, and an exit that keeps the session and runs the script
        await drop(sig)
        assert len(logins) == 1 and m.failures == 1, (logins, m.failures)
        await asyncio.sleep(6)
    print("ok  drops reuse the session, and the failure count restarts after a stable connection")

    await drop(signal.SIGTERM)  # openconnect logs out, so the server forgets the session
    assert len(logins) == 2, logins
    print("ok  a session the server refuses leads to one new login")

    await m.stop()
    assert m._sso is None  # not checked with another login: this ocserv refuses the third one-time code
    print("ok  Disconnect ends the session")


asyncio.run(main())
