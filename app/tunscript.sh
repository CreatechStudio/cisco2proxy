#!/bin/sh
# openconnect's --script. It only reports the tunnel's settings on one line of openconnect's output;
# net.py (in the main process) configures the tun device, routes and DNS.
dns=$(echo $INTERNAL_IP4_DNS | tr ' ' ',')
echo "c2p-tun reason=$reason dev=$TUNDEV ip=$INTERNAL_IP4_ADDRESS mtu=$INTERNAL_IP4_MTU gw=$VPNGATEWAY dns=$dns domain=$CISCO_DEF_DOMAIN"
exit 0
