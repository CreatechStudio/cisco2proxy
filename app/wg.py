"""WireGuard server: wg0 in the container, its clients (peers) and a DNS forwarder for them.

Clients get AllowedIPs 0.0.0.0/0: all their IPv4 traffic, TCP and UDP, goes through wg0 and is NATed out
of the VPN's tun device (see net.py). Keys and peers are kept in /data/wireguard.json.
"""
import asyncio
import ipaddress
import json
import logging
import os
import secrets
import tempfile
import threading

import segno

import config
from net import RUN_DIR, WG_DEV, WG_RESOLV, NetError, net, sh

log = logging.getLogger("wg")

PATH = os.path.join(config.DATA_DIR, "wireguard.json")
LISTEN_PORT = 51820
SUBNET = ipaddress.ip_network(os.environ.get("WG_SUBNET", "10.13.13.0/24"))
SERVER_IP = str(next(SUBNET.hosts()))
CLIENT_MTU = 1280

_lock = threading.Lock()


class WireGuard:
    def __init__(self):
        self.running = False
        self.error = ""
        self._dns = None

    # ---------- stored keys and peers ----------
    def _load(self):
        if os.path.exists(PATH):
            with open(PATH, encoding="utf-8") as f:
                return json.load(f)
        return {"private_key": "", "peers": []}

    def _save(self, data):
        with _lock:
            os.makedirs(config.DATA_DIR, exist_ok=True)
            tmp = PATH + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
            os.chmod(tmp, 0o600)
            os.replace(tmp, PATH)

    async def _server_keys(self):
        data = self._load()
        if not data["private_key"]:
            data["private_key"] = await sh("wg", "genkey")
            self._save(data)
        return data

    # ---------- wg0 ----------
    async def apply(self):
        """Bring wg0 up or down to match the wg_enabled setting."""
        if config.get()["wg_enabled"]:
            await self.start()
        else:
            await self.stop()

    async def start(self):
        if not net.ready:
            self.error = net.error
            return
        try:
            data = await self._server_keys()
            if not await sh("ip", "link", "show", WG_DEV, ok_only=True):
                out = await sh("ip", "link", "add", WG_DEV, "type", "wireguard", check=False)
                if not await sh("ip", "link", "show", WG_DEV, ok_only=True):
                    raise NetError(f"cannot create {WG_DEV} ({out}). Is the wireguard kernel module available on the host?")
            await sh("ip", "addr", "replace", f"{SERVER_IP}/{SUBNET.prefixlen}", "dev", WG_DEV)
            await self._sync(data)
            await sh("ip", "link", "set", WG_DEV, "up")
            if not self._dns or self._dns.returncode is not None:
                self._dns = await asyncio.create_subprocess_exec(
                    "dnsmasq", "--keep-in-foreground", "--conf-file=/dev/null", "--no-hosts", "--user=root",
                    "--bind-interfaces", f"--listen-address={SERVER_IP}", f"--resolv-file={WG_RESOLV}",
                    "--pid-file", stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
            net.wg_subnet = str(SUBNET)
            await net.apply()
            if not self.running:
                log.info("WireGuard listening on UDP %s, subnet %s", LISTEN_PORT, SUBNET)
            self.running, self.error = True, ""
        except (NetError, OSError) as e:
            self.error = str(e)
            log.error("WireGuard: %s", e)

    async def stop(self):
        if self._dns and self._dns.returncode is None:
            self._dns.terminate()
            await self._dns.wait()
        self._dns = None
        if net.ready:
            await sh("ip", "link", "del", WG_DEV, check=False)
            net.wg_subnet = None
            await net.apply()
        self.running, self.error = False, ""

    async def _sync(self, data):
        lines = ["[Interface]", f"PrivateKey = {data['private_key']}", f"ListenPort = {LISTEN_PORT}",
                 "FwMark = 0x1"]  # encrypted packets go back out of eth0 (net.py's routing table)
        for p in data["peers"]:
            lines += ["", "[Peer]", f"PublicKey = {p['public_key']}", f"PresharedKey = {p['preshared_key']}",
                      f"AllowedIPs = {p['ip']}/32"]
        fd, path = tempfile.mkstemp(dir=RUN_DIR)
        try:
            with os.fdopen(fd, "w") as f:
                f.write("\n".join(lines) + "\n")
            await sh("wg", "syncconf", WG_DEV, path)
        finally:
            os.unlink(path)

    # ---------- peers ----------
    async def add_peer(self, name):
        name = name.strip() or "client"
        data = await self._server_keys()
        used = {p["ip"] for p in data["peers"]} | {SERVER_IP}
        ip = next((str(h) for h in SUBNET.hosts() if str(h) not in used), None)
        if not ip:
            raise ValueError("No free addresses left in the WireGuard subnet")
        priv = await sh("wg", "genkey")
        peer = {"id": secrets.token_hex(4), "name": name, "ip": ip, "private_key": priv,
                "public_key": await _pubkey(priv), "preshared_key": await sh("wg", "genpsk")}
        data["peers"].append(peer)
        self._save(data)
        if self.running:
            await self._sync(data)
        return peer["id"]

    async def delete_peer(self, peer_id):
        data = self._load()
        data["peers"] = [p for p in data["peers"] if p["id"] != peer_id]
        self._save(data)
        if self.running:
            await self._sync(data)

    async def client_config(self, peer_id, default_host):
        data = await self._server_keys()
        p = next((p for p in data["peers"] if p["id"] == peer_id), None)
        if not p:
            raise KeyError(peer_id)
        endpoint = config.get()["wg_endpoint"] or f"{default_host}:{LISTEN_PORT}"
        text = "\n".join([
            "[Interface]", f"PrivateKey = {p['private_key']}", f"Address = {p['ip']}/32",
            f"DNS = {SERVER_IP}", f"MTU = {CLIENT_MTU}", "",
            "[Peer]", f"PublicKey = {await _pubkey(data['private_key'])}", f"PresharedKey = {p['preshared_key']}",
            "AllowedIPs = 0.0.0.0/0", f"Endpoint = {endpoint}", "PersistentKeepalive = 25", ""])
        return {"name": p["name"], "config": text,
                "qr_svg": segno.make(text, micro=False).svg_inline(scale=4, border=2)}

    async def status(self):
        live = {}
        if self.running:
            # wg show dump, peer lines: pubkey psk endpoint allowed-ips latest-handshake rx tx keepalive
            for line in (await sh("wg", "show", WG_DEV, "dump", check=False)).splitlines()[1:]:
                f = line.split("\t")
                if len(f) >= 7:
                    live[f[0]] = {"endpoint": None if f[2] == "(none)" else f[2],
                                  "handshake": int(f[4]), "rx": int(f[5]), "tx": int(f[6])}
        peers = [{"id": p["id"], "name": p["name"], "ip": p["ip"], **live.get(p["public_key"], {})}
                 for p in self._load()["peers"]]
        return {"enabled": config.get()["wg_enabled"], "running": self.running, "error": self.error,
                "subnet": str(SUBNET), "port": LISTEN_PORT, "peers": peers}


async def _pubkey(private_key):
    p = await asyncio.create_subprocess_exec("wg", "pubkey", stdin=asyncio.subprocess.PIPE,
                                             stdout=asyncio.subprocess.PIPE)
    out, _ = await p.communicate(private_key.encode() + b"\n")
    return out.decode().strip()


wireguard = WireGuard()
