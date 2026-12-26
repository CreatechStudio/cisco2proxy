# cisco2proxy

Put a Cisco AnyConnect / Secure Client VPN in a Docker container and use it as an **HTTP or SOCKS5 proxy**,
or as a **WireGuard server**, instead of letting it take over all of your machine's traffic.

Typical use: you need your university's or company's VPN to reach lab machines or internal sites, but the
VPN is full-tunnel and makes everything else slow. With cisco2proxy, only the apps you point at the proxy
go through the VPN. Everything else stays on your normal connection. WireGuard carries UDP too, which the
proxies cannot.

## Features

- **Any AnyConnect server**, through [openconnect](https://www.infradead.org/openconnect/).
- **Username and password login**, with optional group and **two-factor codes generated from your TOTP secret**.
  You never have to type a code.
- **Web login (SSO)** for servers that send you to a sign-in page. A real Chromium runs in the container,
  and its window is streamed to the admin page. You log in there as in a normal browser, so it works with
  any identity provider, including custom in-house ones, Duo prompts and so on.
- **University of Toronto (UTORvpn) login without you**: fills in the UTORid and password, and passes Duo with
  a stored bypass code or a push to your phone.
- **Automatic reconnect** with a retry limit. When it gives up, or when a web login needs you, it sends a
  **[Bark](https://github.com/Finb/Bark) push notification** to your phone.
- **HTTP and SOCKS5 proxies**, with optional username and password. Hostnames are resolved by the VPN's DNS,
  so internal names work. While the VPN is down, the proxy either blocks connections or, if you allow it,
  connects directly.
- **Admin web page** for settings, status, logs and the web login, protected by a password.
- **WireGuard server.** Add clients on the admin page and scan the QR code or download the `.conf`. Their
  IPv4 traffic, TCP and UDP, goes through the VPN, with the VPN's DNS.

## Quick start

```bash
git clone https://github.com/createchstudio/cisco2proxy.git
cd cisco2proxy
cp .env.example .env   # then set ADMIN_PASSWORD in .env
docker compose up -d --build
```

Open <http://localhost:8000>, sign in with `ADMIN_PASSWORD`, fill in the server and login details, and
click **Connect**.

Then point your apps at the proxy:

| Proxy  | Address                    |
|--------|----------------------------|
| HTTP   | `http://localhost:8080`    |
| SOCKS5 | `socks5h://localhost:1080` |
| WireGuard | UDP port `51820`, see below |

```bash
curl -x socks5h://localhost:1080 http://intranet.example.edu/
ssh -o ProxyCommand="nc -X 5 -x localhost:1080 %h %p" you@lab-machine.example.edu
```

Use `socks5h://` (not `socks5://`) where you can, so names are resolved inside the VPN.

To route only some sites through the VPN in your browser, use a PAC file or an extension such as
FoxyProxy or SwitchyOmega.

## WireGuard

Tick **Run a WireGuard server** on the admin page, save, then **Add client** for each device. The page
shows a QR code for the WireGuard mobile apps and a `.conf` file for the desktop apps.

- Clients get `AllowedIPs = 0.0.0.0/0`: all of their IPv4 traffic, TCP and UDP, goes through the VPN.
  To send only some networks through it, edit `AllowedIPs` in the client's config.
- Their DNS is `10.13.13.1`, the container, which forwards to the VPN's DNS servers, so internal names work.
- **Address clients connect to** is written into each client's config as its `Endpoint`. Left empty, it is
  the host name you opened the admin page with, port 51820. Set it when devices reach this machine by
  another name, through port forwarding, or when you change `WG_PORT`.
- "When the VPN is down, connect directly" applies here too: off, WireGuard clients can't reach anything
  (and get no DNS) while the VPN is down.
- The WireGuard port is published on all addresses by default (`WG_BIND_ADDRESS`), so that other devices
  can connect. Only clients you added, with their key, get in.
- The host needs the `wireguard` kernel module (Linux 5.6 and later, Docker Desktop and OrbStack have it).
- The client subnet is `10.13.13.0/24`. If that clashes with a network inside your VPN, set `WG_SUBNET`
  on the container. Changing it breaks existing client configs: add the clients again.

## Settings

Everything except the admin password is set on the admin page and stored in `./data/config.json`.

| Setting | Notes |
|---|---|
| Address | Pick your school if it is listed, or **Custom address**: `vpn.example.edu`, or a full URL with a group path such as `https://vpn.example.edu/staff` |
| Group | The login group, if the server asks you to pick one |
| Login | **Username and password**, or **Web login (SSO)** |
| Two-factor secret | A base32 TOTP secret, or an `otpauth://` link from the QR code. The page shows the current code so you can check it against your authenticator app |
| Extra openconnect arguments | Passed to openconnect as-is, for example `--servercert pin-sha256:...` for a self-signed server certificate, or `--useragent ...` |
| Retries before giving up / Seconds between retries | Consecutive failed attempts allowed before it stops and notifies you. A connection that stayed up for a minute or more resets the count |
| Connect when the container starts | Reconnects after a restart or reboot |
| When the VPN is down, connect directly | Off (default): while the VPN is not connected, the proxy refuses every connection, so nothing goes out outside the VPN. On: it connects straight from the host's own network instead. Internal names won't resolve then, and the traffic is not protected by the VPN. Takes effect at once |
| Proxy username and password | Applies to both the HTTP and SOCKS5 proxy |
| Bark URL | The address the Bark app shows, such as `https://api.day.app/yourkey`. Self-hosted Bark servers work too |

With Docker Compose, the rest comes from `.env` (see `.env.example`):

| Variable | Default | |
|---|---|---|
| `ADMIN_PASSWORD` | required | Password for the admin page |
| `BIND_ADDRESS` | `127.0.0.1` | Where the ports are published. `127.0.0.1` is this machine only, `0.0.0.0` is your whole network |
| `ADMIN_PORT` / `HTTP_PORT` / `SOCKS_PORT` | 8000 / 8080 / 1080 | Ports on your machine for the admin page and the two proxies |
| `WG_BIND_ADDRESS` / `WG_PORT` | `0.0.0.0` / 51820 | Where the WireGuard UDP port is published |

Running the image without Compose, give it what `docker-compose.yml` does:
`--cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv4.conf.all.rp_filter=2`.
Without `NET_ADMIN` and `/dev/net/tun` the VPN cannot connect, and the admin page says so.
`ADMIN_PASSWORD` is optional: if it is unset, a one-off password is
generated and printed in `docker logs`. The ports inside the container can be changed with `WEB_PORT`,
`HTTP_PROXY_PORT` and `SOCKS_PROXY_PORT` (defaults 8000, 8080, 1080).

## How the login works

**Username and password.** openconnect handles the server's login forms. cisco2proxy answers each prompt:
the username, then the password, then a fresh TOTP code for any later prompt (the second-factor step).
If a code is about to expire, or was already used, it waits for the next one.

If the server rejects the login, cisco2proxy **does not retry**, because retrying a wrong password is a good way
to get an account locked. Fix the setting and connect again.

**Web login (SSO).** cisco2proxy asks the server for its SAML login page, opens it in the container's
Chromium, and shows it on the admin page. When the server sets its login token in the browser,
cisco2proxy trades it for a VPN session and hands that to openconnect.

When the connection drops, cisco2proxy first reconnects with the same VPN session, which needs no login. Only
if the server refuses it (expired, or ended on the server) does it log in again. The session is kept in memory,
so **Disconnect** and restarting the container end it.

The browser profile is kept in `./data/browser-profile`. The browser only runs during the login and is
closed once the VPN session is obtained, so it takes no memory while the VPN is up; its session cookies are
kept and put back when it starts again. If the VPN drops and your identity provider still remembers you, the
login completes on its own. If it needs you, you get a Bark notification.

### University of Toronto

Pick **University of Toronto** as the address and fill in your UTORid and password. Any other server in
`utoronto.ca`, entered as a custom address with **Web login (SSO)**, gets the same login.
On each login, including after a drop when the old VPN session can't be reused, cisco2proxy signs in on U of T's page and then handles Duo:

- **With bypass codes** (from <https://bypass.utormfa.utoronto.ca>, one per line): it uses one and tells Duo to
  trust this browser. U of T remembers a trusted browser for 24 hours, so expect about one code per day of
  reconnecting. Each code works once. It is deleted from the settings just before it is sent.
- **Without codes**, or once they run out: Duo pushes to your phone and you get a Bark notification. Approve
  the push. If Duo asks for a number, it is shown on the admin page.

If the password or a code is refused, it stops and notifies you, so that retries don't lock the account or use
up the codes. The password is only typed into `idpz.utorauth.utoronto.ca`, and codes only into `duosecurity.com`.

U of T tells users not to save bypass codes on a computer: with the password and codes in one place, whoever
reads `./data/config.json` can log in as you. Leave the codes empty if that is not acceptable.

### Adding a school

Schools are defined in `app/schools.py`. Subclass `SchoolLogin` with the school's name, VPN address, domain,
sign-in host and the CSS selectors of its login form, and add the class to `SCHOOLS`. It then shows up in the
address list. The Duo step is shared.

## Security notes

- Your VPN password, TOTP secret, Duo bypass codes and proxy password are stored **in plain text** in `./data/config.json`,
  and the WireGuard keys, clients' private keys included, in `./data/wireguard.json` (both readable only by
  root in the container). Keep the `data` folder private.
- The container runs with `NET_ADMIN`, which it needs for the tun device, routes and NAT. It only
  affects the container's own network namespace.
- The admin page lets anyone who signs in see and use your VPN login. Set a strong `ADMIN_PASSWORD`.
- By default the ports are published on `127.0.0.1` only. If you set `BIND_ADDRESS=0.0.0.0` to use them from
  other devices, turn on proxy authentication, and put the admin page behind HTTPS (a reverse proxy) or
  keep it local.

## Limitations

- **The proxies are TCP only.** They support HTTP, HTTPS (`CONNECT`) and SOCKS5 `CONNECT`, but not SOCKS5
  UDP associate. Use WireGuard for UDP.
- **IPv4 only** inside the VPN, for the proxies and for WireGuard.
- Everything goes through the VPN, even if the server only pushes routes for some networks (split
  tunnel), as before. If the server drops traffic outside those networks, so will cisco2proxy.
- **Host scan / posture checks (CSD)** are not set up. openconnect's `--csd-wrapper` can be passed in the extra
  arguments if you supply a wrapper script.
- Two-factor codes must be **TOTP** (time-based). Counter-based HOTP tokens, such as Duo hardware tokens or
  Duo Mobile passcodes, are not supported. With Duo, use web login and approve the push in the browser window.

## How it works

```
your apps ──HTTP :8080 / SOCKS5 :1080──▶ proxy ──┐
                                                  ├─ default route ─▶ tun0 ══ openconnect ══▶ VPN server
WireGuard clients ──UDP :51820──▶ wg0 ── NAT ─────┘     (VPN DNS)
                                                  └─ VPN down: blocked, or out of eth0 to the internet
                                                     if "connect directly" is on
admin page :8000 ── settings, status, logs, streamed Chromium for web login
```

Replies to connections that came in on `eth0` (admin page, proxies, WireGuard) are marked and routed back
out of `eth0`, so the published ports keep working while the default route points into the VPN.

- `app/vpn.py`: runs openconnect, answers its prompts, watches the tunnel, reconnects, sends notifications
- `app/net.py`: the tun device's routes and DNS, policy routing, and the firewall / NAT rules for WireGuard
- `app/wg.py`: the WireGuard server, its clients and a DNS forwarder (dnsmasq) for them
- `app/sso.py`: the AnyConnect SAML (`sso-v2`) exchange
- `app/schools.py`: fills in the sign-in page and Duo for the schools it knows
- `app/browser.py`: the headless Chromium (Playwright), streamed over the Chrome DevTools screencast
- `app/proxy.py`: the HTTP and SOCKS5 front end
- `app/main.py`: the admin page, API and WebSocket

## Testing

`test/` contains two throwaway servers for trying changes without a real VPN:

```bash
docker build -t cisco2proxy .
docker network create c2p-test

# ocserv: username "alice", password "secret", TOTP secret GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ.
# Self-signed certificate: copy the --servercert pin from the first failed attempt into Extra openconnect arguments.
# Through the VPN you can reach http://192.168.99.1:9000/ and http://intranet.corp.test:9000/.
docker build -t c2p-ocserv test/ocserv
docker run -d --name c2p-ocserv --network c2p-test --cap-add NET_ADMIN --device /dev/net/tun c2p-ocserv

# Fake SAML server for the web-login flow (any username, password "pw"). It has no tunnel, so openconnect
# fails right after the login. That is expected.
docker run -d --name c2p-fake-sso --network c2p-test -v "$PWD/test:/test" cisco2proxy python /test/fake_sso.py

docker run -d --name c2p --network c2p-test -e ADMIN_PASSWORD=test \
  --cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv4.conf.all.rp_filter=2 \
  -p 8000:8000 -p 8080:8080 -p 1080:1080 -p 51820:51820/udp cisco2proxy
```

Use `c2p-ocserv` or `http://c2p-fake-sso:9000` as the server address.

`test/test_reconnect.py` checks drops and session reuse against `c2p-ocserv`:

```bash
docker run --rm --network c2p-test --cap-add NET_ADMIN --device /dev/net/tun \
  --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv4.conf.all.rp_filter=2 \
  -v "$PWD/test:/test" cisco2proxy python /test/test_reconnect.py
```

The school logins are tested against fake copies of the U of T and Duo pages, without network access:

```bash
docker run --rm --network none -v "$PWD/test:/test" cisco2proxy python /test/test_schools.py
```

## License

[MIT](LICENSE)
