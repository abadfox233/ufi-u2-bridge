#!/system/bin/sh
# off.sh - 一键还原出厂网络状态 (停守护+拆桥+还IP+清v4/v6规则)
MODDIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
if [ -f "$MODDIR/run.sh" ]; then
    sh "$MODDIR/run.sh" -k
    echo "restored to stock. reboot also works."
    exit 0
fi

BR=br0
BR_IP=192.168.88.1
WAN=sipa_eth0
RULE_PREF=21000

[ -f "$MODDIR/daemon.pid" ] && { kill "$(cat "$MODDIR/daemon.pid")" 2>/dev/null; rm -f "$MODDIR/daemon.pid"; }
if [ -f "$MODDIR/dnsmasq.pid" ]; then
    P=$(cat "$MODDIR/dnsmasq.pid" 2>/dev/null)
    [ -n "$P" ] && { kill "$P" 2>/dev/null; kill -9 "$P" 2>/dev/null; }
    rm -f "$MODDIR/dnsmasq.pid"
fi
iptables -t nat -D CLASH_DNS -d $BR_IP -p udp -m udp --dport 53 -j RETURN 2>/dev/null
iptables -t nat -D CLASH_DNS -d $BR_IP -p tcp -m tcp --dport 53 -j RETURN 2>/dev/null
iptables -t mangle -D PREROUTING -i $BR -j WG_ROUTE_wg0 2>/dev/null
echo 0 > /proc/sys/net/ipv6/conf/wlan0/disable_ipv6 2>/dev/null
echo 0 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6 2>/dev/null
ip -6 rule del pref $RULE_PREF iif $BR lookup $WAN 2>/dev/null
ip6tables -D FORWARD -i $BR -o $WAN -j ACCEPT 2>/dev/null
ip6tables -D FORWARD -i $WAN -o $BR -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null
ip link set wlan0 nomaster 2>/dev/null
ip link set eth0 nomaster 2>/dev/null
ip link del $BR 2>/dev/null
ip -4 addr show wlan0 2>/dev/null | grep -q "inet $BR_IP/" || ip addr add $BR_IP/24 dev wlan0 2>/dev/null
ip rule del pref $RULE_PREF iif $BR lookup $WAN 2>/dev/null
iptables -D tetherctrl_FORWARD -i $BR -o $WAN -j ACCEPT 2>/dev/null
iptables -D tetherctrl_FORWARD -i $WAN -o $BR -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null
echo "restored to stock. reboot also works."
