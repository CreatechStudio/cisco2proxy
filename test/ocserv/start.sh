set -e
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=ocserv" \
  -keyout /etc/ocserv/key.pem -out /etc/ocserv/cert.pem 2>/dev/null
# user "alice", password "secret"; TOTP secret 12345678901234567890 = base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
printf 'secret\nsecret\n' | ocpasswd -c /etc/ocserv/ocpasswd alice
echo "HOTP/T30 alice - 3132333435363738393031323334353637383930" > /etc/ocserv/users.oath
mkdir -p /srv && echo "hello from inside the VPN" > /srv/index.html
# internal web server + an internal DNS name. 192.168.99.1 is only routable through the tunnel.
python3 -m http.server 9000 -d /srv >/dev/null 2>&1 &
dnsmasq --no-resolv --address=/intranet.corp.test/192.168.99.1 --bind-dynamic --except-interface=eth0 --except-interface=lo
exec ocserv -f -c /etc/ocserv/ocserv.conf
