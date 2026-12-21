"""Container networking: the VPN's tun device, routes, DNS and the firewall that keeps WireGuard clients
inside the VPN.

openconnect brings up a real tun device and runs tunscript.sh, which only reports the tunnel's settings.
This module applies them:

- default route through the tun device (everything goes through the VPN, like ocproxy did), with a host
  route to the VPN server through eth0;
- replies to connections that came in on eth0 (admin page, proxies, WireGuard) are marked and routed back
  through eth0, so publishing ports keeps working while the default route points into the VPN;
- /etc/resolv.conf uses the VPN's DNS servers while connected;
- WireGuard clients are NATed out of the tun device. Out of eth0 only when "connect directly" is on.
"""
import asyncio
import logging
import os

log = logging.getLogger("net")

MARK = "0x1"
TABLE = "100"
RUN_DIR = "/run/c2p"
WG_RESOLV = os.path.join(RUN_DIR, "wg-resolv.conf")  # upstream DNS for WireGuard clients (dnsmasq)
WG_DEV = "wg0"


class NetError(Exception):
    pass


class Net:
    def __init__(self):
        self.ready = False
        self.error = ""
        self.gw = None          # eth0 default gateway
        self.dev = "eth0"
        self.orig_resolv = ""
        self.orig_dns = []
        self.tun = None         # {"dev", "ip", "dns", "domain", "gw"} while the tunnel is up
        self.wg_subnet = None   # set by wg.py while WireGuard runs
        self.fallback_direct = False

    async def init(self):
        """Run once at startup. Needs NET_ADMIN; without it, record why and leave the rest off."""
        os.makedirs(RUN_DIR, exist_ok=True)
        try:
            out = await sh("ip", "-4", "route", "show", "default")
            parts = out.split()
            if "via" in parts:
                self.gw = parts[parts.index("via") + 1]
            if "dev" in parts:
                self.dev = parts[parts.index("dev") + 1]
            with open("/etc/resolv.conf") as f:
                self.orig_resolv = f.read()
            self.orig_dns = [l.split()[1] for l in self.orig_resolv.splitlines()
                             if l.startswith("nameserver") and len(l.split()) > 1]

            # replies to connections that arrived on eth0 go back out of eth0
            await sh("ip", "rule", "del", "fwmark", MARK, "lookup", TABLE, check=False)
            await sh("ip", "rule", "add", "fwmark", MARK, "lookup", TABLE, "priority", "100")
            await sh("ip", "route", "flush", "table", TABLE, check=False)
            for line in (await sh("ip", "-4", "route", "show", "dev", self.dev, "scope", "link")).splitlines():
                if line.strip():
                    await sh("ip", "route", "replace", *line.split()[:1], "dev", self.dev, "table", TABLE)
            if self.gw:
                await sh("ip", "route", "replace", "default", "via", self.gw, "dev", self.dev, "table", TABLE)

            await chain("mangle", "PREROUTING", "C2P_PRE", [
                ["-i", self.dev, "-m", "conntrack", "--ctstate", "NEW", "-j", "CONNMARK", "--set-mark", MARK]])
            await chain("mangle", "OUTPUT", "C2P_OUT", [
                ["-m", "connmark", "--mark", MARK, "-j", "MARK", "--set-mark", MARK]])
            await chain("mangle", "FORWARD", "C2P_MSS", [
                ["-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"]])
            self.ready = True
        except (NetError, OSError) as e:
            self.error = (f"Network setup failed ({e}). The container needs NET_ADMIN and /dev/net/tun: "
                          "see docker-compose.yml")
            log.error("%s", self.error)
            return
        await self.apply()

    async def tun_up(self, info):
        """openconnect's script reported reason=connect."""
        dev, ip, mtu = info["dev"], info["ip"], info.get("mtu") or "1400"
        await sh("ip", "link", "set", "dev", dev, "up", "mtu", mtu)
        await sh("ip", "addr", "replace", f"{ip}/32", "dev", dev)
        if info.get("gw") and self.gw:
            await sh("ip", "route", "replace", info["gw"], "via", self.gw, "dev", self.dev)
        await sh("ip", "route", "replace", "default", "dev", dev)
        self.tun = info
        if info["dns"]:
            lines = [f"nameserver {d}" for d in info["dns"]]
            if info.get("domain"):
                lines.insert(0, f"search {info['domain']}")
            _write("/etc/resolv.conf", "\n".join(lines) + "\n")
        await self.apply()

    async def tun_down(self):
        """The tunnel is gone (or never came up): restore the direct route and DNS."""
        if not self.ready:
            return
        if self.tun:
            await sh("ip", "link", "del", self.tun["dev"], check=False)  # usually gone already
        self.tun = None
        if self.gw:
            await sh("ip", "route", "replace", "default", "via", self.gw, "dev", self.dev, check=False)
        _write("/etc/resolv.conf", self.orig_resolv)
        await self.apply()

    async def set_fallback(self, on):
        self.fallback_direct = bool(on)
        await self.apply()

    async def apply(self):
        """Rebuild the WireGuard forwarding / NAT rules and its DNS upstreams from the current state."""
        if not self.ready:
            return
        if self.tun:
            dns = self.tun["dns"] or self.orig_dns
        else:
            dns = self.orig_dns if self.fallback_direct else []  # VPN down, blocked: no DNS either
        _write(WG_RESOLV, "".join(f"nameserver {d}\n" for d in dns))

        fwd, nat = [], []
        if self.wg_subnet:
            fwd = [["-i", WG_DEV, "-o", "tun+", "-j", "ACCEPT"]]
            if self.fallback_direct:
                fwd.append(["-i", WG_DEV, "-o", self.dev, "-j", "ACCEPT"])
            fwd += [["-i", WG_DEV, "-j", "REJECT", "--reject-with", "icmp-net-unreachable"],
                    ["-o", WG_DEV, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"],
                    ["-o", WG_DEV, "-j", "DROP"]]
            nat = [["-s", self.wg_subnet, "-o", "tun+", "-j", "MASQUERADE"],
                   ["-s", self.wg_subnet, "-o", self.dev, "-j", "MASQUERADE"]]
        await chain("filter", "FORWARD", "C2P_FWD", fwd)
        await chain("nat", "POSTROUTING", "C2P_NAT", nat)


async def chain(table, parent, name, rules):
    """Create or flush our own chain, hook it into parent once, and fill it."""
    await sh("iptables", "-t", table, "-N", name, check=False)
    await sh("iptables", "-t", table, "-F", name)
    if not await sh("iptables", "-t", table, "-C", parent, "-j", name, check=False, ok_only=True):
        await sh("iptables", "-t", table, "-I", parent, "1", "-j", name)
    for r in rules:
        await sh("iptables", "-t", table, "-A", name, *r)


async def sh(*cmd, check=True, ok_only=False):
    p = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE,
                                             stderr=asyncio.subprocess.STDOUT)
    out = (await p.communicate())[0].decode(errors="replace").strip()
    if ok_only:
        return p.returncode == 0
    if p.returncode and check:
        raise NetError(f"{' '.join(cmd)}: {out}")
    return out


def _write(path, text):
    # write in place: /etc/resolv.conf is a bind mount, so it cannot be replaced by a rename
    with open(path, "w") as f:
        f.write(text)


net = Net()
