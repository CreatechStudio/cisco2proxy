"""Public HTTP / SOCKS5 proxy (optional username/password). Every connection is handed to ocproxy's
SOCKS5 port inside the VPN.

Hostnames are not resolved locally: they are passed to ocproxy as-is and resolved with the DNS servers
the VPN pushes, so internal names work too.

While the VPN is down, connections are refused, or with the fallback_direct setting made directly from the
container (resolved with the container's own DNS, so internal names will not work).
"""
import asyncio
import base64
import hmac
import ipaddress
import logging
import struct

log = logging.getLogger("proxy")

UPSTREAM = ("127.0.0.1", 11080)  # ocproxy -D 11080
BUF = 65536


class UpstreamError(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code  # SOCKS5 reply code


async def open_upstream(host, port, fallback_direct=False):
    """Connect to host:port through ocproxy and return (reader, writer). If ocproxy is not running (the VPN
    is down), connect directly when fallback_direct is set, otherwise refuse."""
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(*UPSTREAM), 5)
    except (OSError, asyncio.TimeoutError):
        if fallback_direct:
            return await open_direct(host, port)
        raise UpstreamError(1, "VPN is not connected, and direct connections are turned off")
    try:
        w.write(b"\x05\x01\x00")
        await w.drain()
        if await r.readexactly(2) != b"\x05\x00":
            raise UpstreamError(1, "upstream SOCKS handshake failed")
        try:
            ip = ipaddress.ip_address(host)
            addr = (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
        except ValueError:
            hb = host.encode("idna")
            addr = b"\x03" + bytes([len(hb)]) + hb
        w.write(b"\x05\x01\x00" + addr + struct.pack(">H", port))
        await w.drain()
        head = await asyncio.wait_for(r.readexactly(4), 30)
        if head[1] != 0:
            raise UpstreamError(head[1], f"connect to {host}:{port} failed (SOCKS reply {head[1]})")
        atyp = head[3]
        n = {1: 4, 4: 16}.get(atyp)
        if n is None:
            n = (await r.readexactly(1))[0]
        await r.readexactly(n + 2)
        return r, w
    except (asyncio.IncompleteReadError, asyncio.TimeoutError, OSError) as e:
        w.close()
        raise UpstreamError(1, f"connect to {host}:{port} failed: {e!r}")
    except UpstreamError:
        w.close()
        raise


async def open_direct(host, port):
    try:
        return await asyncio.wait_for(asyncio.open_connection(host, port), 30)
    except (OSError, asyncio.TimeoutError) as e:
        code = 5 if isinstance(e, ConnectionRefusedError) else 4  # SOCKS: refused / host unreachable
        raise UpstreamError(code, f"direct connect to {host}:{port} failed: {e!r}")


async def pipe(r1, w1, r2, w2):
    async def copy(src, dst):
        try:
            while data := await src.read(BUF):
                dst.write(data)
                await dst.drain()
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            try:
                if dst.can_write_eof():
                    dst.write_eof()
            except OSError:
                pass

    tasks = {asyncio.create_task(copy(r1, w2)), asyncio.create_task(copy(r2, w1))}
    try:
        _, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        if pending:  # one side half-closed; give the other side time to finish
            _, pending = await asyncio.wait(pending, timeout=300)
    finally:
        for t in tasks:
            t.cancel()
        for w in (w1, w2):
            w.close()


def _check(cfg, user, pw):
    return hmac.compare_digest(user.encode(), cfg["proxy_user"].encode()) and \
        hmac.compare_digest(pw.encode(), cfg["proxy_pass"].encode())


class ProxyServer:
    def __init__(self, get_config):
        self.get_config = get_config

    async def start(self, http_port, socks_port, host="0.0.0.0"):
        await asyncio.start_server(self._http, host, http_port)
        await asyncio.start_server(self._socks, host, socks_port)
        log.info("proxy listening: HTTP %s, SOCKS5 %s", http_port, socks_port)

    # ---------------- SOCKS5 ----------------
    async def _socks(self, r, w):
        try:
            await self._socks_inner(r, w)
        except (asyncio.IncompleteReadError, ConnectionError, OSError, asyncio.TimeoutError):
            w.close()

    async def _socks_inner(self, r, w):
        cfg = self.get_config()
        ver, n = await asyncio.wait_for(r.readexactly(2), 30)
        if ver != 5:
            w.close()
            return
        methods = await r.readexactly(n)
        need_auth = cfg["proxy_auth"]
        want = 2 if need_auth else 0
        if want not in methods:
            w.write(b"\x05\xff")
            await w.drain()
            w.close()
            return
        w.write(bytes([5, want]))
        if need_auth:  # RFC 1929
            _, ulen = await r.readexactly(2)
            user = (await r.readexactly(ulen)).decode(errors="replace")
            plen = (await r.readexactly(1))[0]
            pw = (await r.readexactly(plen)).decode(errors="replace")
            ok = _check(cfg, user, pw)
            w.write(b"\x01\x00" if ok else b"\x01\x01")
            await w.drain()
            if not ok:
                w.close()
                return
        _, cmd, _, atyp = await r.readexactly(4)
        if atyp == 1:
            host = str(ipaddress.IPv4Address(await r.readexactly(4)))
        elif atyp == 4:
            host = str(ipaddress.IPv6Address(await r.readexactly(16)))
        elif atyp == 3:
            host = (await r.readexactly((await r.readexactly(1))[0])).decode("idna")
        else:
            w.write(b"\x05\x08\x00\x01" + b"\0" * 6)
            w.close()
            return
        port = struct.unpack(">H", await r.readexactly(2))[0]
        if cmd != 1:  # only CONNECT is supported
            w.write(b"\x05\x07\x00\x01" + b"\0" * 6)
            w.close()
            return
        try:
            ur, uw = await open_upstream(host, port, cfg["fallback_direct"])
        except UpstreamError as e:
            log.debug("%s", e)
            w.write(bytes([5, e.code, 0, 1]) + b"\0" * 6)
            await w.drain()
            w.close()
            return
        w.write(b"\x05\x00\x00\x01" + b"\0" * 6)
        await w.drain()
        await pipe(r, w, ur, uw)

    # ---------------- HTTP ----------------
    async def _http(self, r, w):
        try:
            await self._http_inner(r, w)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, OSError,
                asyncio.TimeoutError, ValueError):
            w.close()

    async def _http_inner(self, r, w):
        cfg = self.get_config()
        head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 30)
        lines = head.decode("latin-1").split("\r\n")
        method, target, version = lines[0].split(" ", 2)
        headers = [l for l in lines[1:] if l]

        if cfg["proxy_auth"]:
            ok = False
            for h in headers:
                k, _, v = h.partition(":")
                if k.strip().lower() == "proxy-authorization" and v.strip().lower().startswith("basic "):
                    try:
                        user, _, pw = base64.b64decode(v.strip()[6:]).decode().partition(":")
                        ok = _check(cfg, user, pw)
                    except ValueError:
                        pass
            if not ok:
                w.write(b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                        b"Proxy-Authenticate: Basic realm=\"cisco2proxy\"\r\nContent-Length: 0\r\n"
                        b"Connection: close\r\n\r\n")
                await w.drain()
                w.close()
                return

        if method.upper() == "CONNECT":
            host, port = _split_hostport(target, 443)
            prefix = None
        else:
            if not target.lower().startswith("http://"):
                w.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await w.drain()
                w.close()
                return
            rest = target[7:]
            hostport, slash, path = rest.partition("/")
            host, port = _split_hostport(hostport, 80)
            keep = [h for h in headers if h.split(":", 1)[0].strip().lower() not in
                    ("proxy-authorization", "proxy-connection", "connection", "keep-alive")]
            # one request per connection, so a reused client connection cannot reach the wrong host
            prefix = (f"{method} /{path if slash else ''} {version}\r\n" + "\r\n".join(keep) +
                      "\r\nConnection: close\r\n\r\n").encode("latin-1")

        try:
            ur, uw = await open_upstream(host, port, cfg["fallback_direct"])
        except UpstreamError as e:
            body = str(e).encode()
            w.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\n"
                    b"Content-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
            await w.drain()
            w.close()
            return
        if prefix is None:
            w.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await w.drain()
        else:
            uw.write(prefix)
            await uw.drain()
        await pipe(r, w, ur, uw)


def _split_hostport(s, default_port):
    if s.startswith("["):  # [IPv6]:port
        host, _, rest = s[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") else default_port
        return host, port
    if s.count(":") == 1:
        host, port = s.split(":")
        return host, int(port)
    return s, default_port
