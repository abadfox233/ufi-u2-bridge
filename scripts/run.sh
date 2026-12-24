#!/system/bin/sh
# kano_bridge - FM_U20 wlan0+eth0 同网段桥接 (88.1/24)
# v1.4: + spinwatch (厂商 dns_tether dnsmasq 用户态自旋检测/击杀, 2026-10-13 耗电事故修复)
# v1.5: + monitor 自家 dnsmasq 自旋检测 kill -9 重拉; v6 前缀刷新 kill 硬化 TERM+KILL (防 REUSEPORT 双活→新实例自旋)
# v1.6: dnsmasq 存活检测改 cmdline 扫描(不依赖 pidfile) + 重拉失败 15s 自动重试 (修: 重拉失败→pidfile缺→永久无人重拉→RA停发v6黑洞)
# v1.7: + hotspot_guard 热点守护 (修: 蜂窝重拨拆 tethering 栈后热点永不复活, 2026-10-14 01:15 事故 8h 断网)
#       hostapd 消失 + 蜂窝在线 → 连续确认 → HotspotCtl restart (UFI Tools 同款 dex, 框架保存配置原样生效)
# v1.8: 运营商无关的蜂窝 v6 前缀 — 从 $WAN 的 SLAAC 地址推导 /64 前缀, 支持 KANO_V6_PREFIX 覆盖
# v1.9: v4 转发放行规则自愈 — monitor 补检 tetherctrl_FORWARD + ip rule 21000 + wlan0 幽灵 v4
# v1.10: 换基站断 WiFi + 有 IPv6 地址但不通 综合根治 (2026-12-24 电信现网日志实测复盘):
#   1) 修守护自杀 + 防双守护并发: 拆分 teardown_bridge() 与 stop(), 守护重建桥不再 kill 自身 $$; daemon 启动先清旧守护
#   2) wlan0/eth0 逃逸优先原地重新入桥(不拆 br0、不杀 dnsmasq、不断有线), 失败才回退完整重建
#   3) 统一 ensure_v6_dataplane(): 无论开机延迟拿到 v6 还是换基站切前缀, 一律同步刷新全部 5 张路由表
#      (main/sipa_eth0/local_network/legacy_system/legacy_network), 清除旧前缀路由并补检 ip6tables FORWARD 双向放行
#   4) 关 br0 accept_ra/autoconf + 清理 br0 全部陈旧/dynamic 全局 v6 地址 + 上游跳过 deprecated 前缀, 根治幽灵旧前缀死循环狂杀 dnsmasq
#   5) v6 地址统一规范化(展开 :: + 去前导零): 修复电信等含前导零前缀下 nf_conntrack proxy_ndp 100% 失配与压缩路由删除失配
#   6) 自旋检测改为跨轮次无阻塞采样(零 sleep 5 阻塞), 守护巡检周期缩短至 5s(KANO_POLL_SEC 可调), 换基站断网空窗从 ~25s 降至 <=5s
# 用法: run.sh -s|-k|-r|-t|-m|-d  (start/stop/restart/status/monitor/daemon)
# 依赖: bin/dnsmasq (2.90 armv7 static, Android-patched), bin/hotspotctl.dex (UFI Tools 提取), /system/bin/ip, iptables
# 全部内存态, stop 或重启即还原出厂

MODDIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
DM="$MODDIR/bin/dnsmasq"
HS_DEX="$MODDIR/bin/hotspotctl.dex"
CONF="$MODDIR/dnsmasq.conf"
PIDF="$MODDIR/dnsmasq.pid"
LOG_DIR="$MODDIR/logs"
BR=br0
WAN=sipa_eth0
BR_IP=192.168.88.1
BR_NET=192.168.88.0/24
RULE_PREF=21000
LOOP_INTERVAL="${KANO_POLL_SEC:-5}"
HS_CONFIRM="${KANO_HS_CONFIRM:-3}"
DAEMON_MODE=0

# 守护内无阻塞自旋采样状态 (纯内存, 零 eMMC 写入)
OWN_PREV_PID=""
OWN_PREV_T=""
OWN_PREV_V=""
OWN_PREV_R=""
OWN_PREV_UP=""
OWN_SPIN_HITS=0
VEN_PREV_PID=""
VEN_PREV_T=""
VEN_PREV_V=""
VEN_PREV_R=""
VEN_PREV_UP=""
VEN_SPIN_HITS=0
HS_HITS=0

mkdir -p "$LOG_DIR"
LOG="$LOG_DIR/bridge.log"

log() {
    now="$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)"
    [ -n "$now" ] || now="unknown-time"
    printf '%s %s\n' "$now" "$*" >> "$LOG"
    printf '%s\n' "$*"
}

uptime_sec() {
    u=$(cut -d. -f1 /proc/uptime 2>/dev/null)
    case "$u" in ''|*[!0-9]*) u=$(date +%s 2>/dev/null || echo 0) ;; esac
    printf '%s' "$u"
}

# ---------- 运营商无关的蜂窝 IPv6 规范化与前缀推导 (v1.8 -> v1.10) ----------
# 统一用 POSIX awk 展开 "::" 并去掉每段前导零(如 240e:0870:0000:4958 -> 240e:870:0:4958),
# 兼容 iproute2 压缩输出、/proc/net/nf_conntrack 补零输出、以及压缩写法的 KANO_V6_PREFIX。
V6LIB_AWK='
function norm_hex(h) {
    h = tolower(h)
    sub(/^0+/, "", h)
    return (h == "" ? "0" : h)
}
function canon8(a,   p, X, Y, L, R, i, n, H) {
    sub(/\/[0-9]+$/, "", a)
    a = tolower(a)
    if (a !~ /^[0-9a-f:]+$/ || a !~ /:/) return ""
    if (a ~ /::/) {
        if (split(a, p, "::") != 2) return ""
        L = (p[1] == "" ? 0 : split(p[1], X, ":"))
        R = (p[2] == "" ? 0 : split(p[2], Y, ":"))
        if (L + R > 8) return ""
        n = 0
        for (i = 1; i <= L; i++) H[++n] = norm_hex(X[i])
        for (i = 0; i < 8 - L - R; i++) H[++n] = "0"
        for (i = 1; i <= R; i++) H[++n] = norm_hex(Y[i])
    } else {
        n = split(a, X, ":")
        if (n != 8) return ""
        for (i = 1; i <= 8; i++) H[i] = norm_hex(X[i])
    }
    return H[1] ":" H[2] ":" H[3] ":" H[4] ":" H[5] ":" H[6] ":" H[7] ":" H[8]
}
function pfx4(a,   c, H, n) {
    c = canon8(a)
    if (c != "") {
        split(c, H, ":")
        return H[1] ":" H[2] ":" H[3] ":" H[4]
    }
    sub(/\/[0-9]+$/, "", a)
    a = tolower(a)
    if (a ~ /^[0-9a-f:]+$/ && a !~ /::/) {
        n = split(a, H, ":")
        if (n == 4) return norm_hex(H[1]) ":" norm_hex(H[2]) ":" norm_hex(H[3]) ":" norm_hex(H[4])
    }
    return ""
}
function is_global_pfx(p) {
    if (p == "") return 0
    if (p ~ /^fe[89ab][0-9a-f]:/ || p ~ /^f[cd][0-9a-f][0-9a-f]:/ || p ~ /^ff[0-9a-f][0-9a-f]:/) return 0
    if (p == "0:0:0:0") return 0
    return 1
}
'

# 从接口地址中取最优 /64 前缀:
# 优先级: 非 deprecated dynamic > 非 deprecated static > deprecated dynamic > deprecated static
v6_prefix_of() {   # $1 = 接口名
    ip -6 addr show dev "$1" 2>/dev/null | awk "$V6LIB_AWK"'
        /inet6/ && /scope global/ {
            p = pfx4($2)
            if (!is_global_pfx(p)) next
            dep = ($0 ~ /deprecated/ ? 1 : 0)
            dyn = ($0 ~ /dynamic/ ? 1 : 0)
            if (!dep && dyn) { if (p1 == "") p1 = p }
            else if (!dep)   { if (p2 == "") p2 = p }
            else if (dyn)    { if (p3 == "") p3 = p }
            else             { if (p4 == "") p4 = p }
        }
        END {
            if (p1 != "") print p1
            else if (p2 != "") print p2
            else if (p3 != "") print p3
            else if (p4 != "") print p4
        }
    '
}

v6_prefix_of_addr() {   # $1 = 地址或前缀字面量(支持 :: 压缩、前导零、/len) → 规范 4 段前缀
    printf '%s\n' "$1" | awk "$V6LIB_AWK"' { p = pfx4($0); if (is_global_pfx(p)) print p }'
}

cellular_v6_prefix() {   # 上游($WAN)前缀, 支持 KANO_V6_PREFIX 覆盖
    if [ -n "$KANO_V6_PREFIX" ]; then
        v6_prefix_of_addr "$KANO_V6_PREFIX"
        return 0
    fi
    v6_prefix_of "$WAN"
}

v6_in_prefix() {   # $1=地址 $2=/64 前缀; 规范化后比对
    a_p=$(v6_prefix_of_addr "$1")
    w_p=$(v6_prefix_of_addr "$2")
    [ -n "$a_p" ] && [ "$a_p" = "$w_p" ]
}

# ---------- 进程管理 (精确 PID, 绝不 pkill -f, 绝不自杀 $$) ----------
own_dnsmasq_pids() {
    {
        if [ -f "$PIDF" ]; then
            P=$(cat "$PIDF" 2>/dev/null)
            case "$P" in
                ''|*[!0-9]*) ;;
                *)
                    if kill -0 "$P" 2>/dev/null && tr '\0' ' ' < "/proc/$P/cmdline" 2>/dev/null | grep -q "dnsmasq"; then
                        echo "$P"
                    fi
                    ;;
            esac
        fi
        ps -A -o PID,ARGS 2>/dev/null | awk -v c="conf-file=$CONF" 'index($0, c) && !/awk/ {print $1}'
    } | awk '!seen[$1]++ && $1 ~ /^[0-9]+$/ {print $1}'
}

kill_own_dnsmasq() {
    PIDS=$(own_dnsmasq_pids)
    if [ -n "$PIDS" ]; then
        for P in $PIDS; do
            kill "$P" 2>/dev/null
        done
        # 仅当仍有存活进程时再等并补 -9 (自旋实例不响应 SIGTERM)
        ALIVE=0
        for P in $PIDS; do kill -0 "$P" 2>/dev/null && ALIVE=1; done
        if [ "$ALIVE" -eq 1 ]; then
            sleep 1
            for P in $PIDS; do
                kill -0 "$P" 2>/dev/null && kill -9 "$P" 2>/dev/null
            done
            ALIVE=0
            for P in $PIDS; do kill -0 "$P" 2>/dev/null && ALIVE=1; done
            [ "$ALIVE" -eq 1 ] && sleep 1
        fi
    fi
    rm -f "$PIDF"
}

start_own_dnsmasq() {
    [ -x "$DM" ] || { log "WARN: $DM missing or not executable, no DHCP/DNS"; return 1; }
    [ -f "$MODDIR/dnsmasq.hosts.conf" ] || echo "# 域名劫持条目: address=/域名/IP" > "$MODDIR/dnsmasq.hosts.conf"
    "$DM" --conf-file="$CONF" 2>>"$LOG"
}

DM_RESTARTED=0
restart_own_dnsmasq() {
    kill_own_dnsmasq
    if start_own_dnsmasq; then
        DM_RESTARTED=1
        return 0
    fi
    log "WARN: dnsmasq restart failed (EADDRINUSE?), will retry next round"
    return 1
}

kill_other_daemons() {
    if [ -f "$MODDIR/daemon.pid" ]; then
        DPID=$(cat "$MODDIR/daemon.pid" 2>/dev/null)
        case "$DPID" in
            ''|*[!0-9]*) ;;
            *)
                if [ "$DPID" != "$$" ] && kill -0 "$DPID" 2>/dev/null; then
                    tr '\0' ' ' < "/proc/$DPID/cmdline" 2>/dev/null | grep -q "run\.sh" && kill "$DPID" 2>/dev/null
                fi
                ;;
        esac
    fi
    for P in $(ps -A -o PID,PPID,ARGS 2>/dev/null | awk -v me="$$" '$1 != me && $2 != me && /run\.sh[ \t]+(-d|daemon)([ \t]|$)/ && !/awk/ {print $1}'); do
        kill "$P" 2>/dev/null
    done
}

# 等热点起来 (wlan0 有 IPv4 且 hostapd 在跑), 最多 120s
wait_hotspot() {
    i=0
    while [ $i -lt 60 ]; do
        if [ -n "$(pidof hostapd)" ] && ip -4 addr show wlan0 2>/dev/null | grep -q "inet $BR_IP"; then
            return 0
        fi
        sleep 2
        i=$((i+1))
    done
    return 1
}

# ---------- v1.7 -> v1.10 热点守护 ----------
hotspot_guard() {
    [ -f "$HS_DEX" ] || { [ "$DAEMON_MODE" -eq 0 ] && log "hsguard: WARN hotspotctl.dex missing, guard disabled"; return 0; }
    [ -f "$MODDIR/hsguard.off" ] && return 0

    if [ -n "$(pidof hostapd)" ]; then
        if [ "$DAEMON_MODE" -eq 1 ]; then
            HS_HITS=0
        else
            rm -f "$MODDIR/hsguard.hits" 2>/dev/null
        fi
        [ "$(cat "$MODDIR/hsguard.state" 2>/dev/null)" != "fails=0 lastts=0" ] && echo "fails=0 lastts=0" > "$MODDIR/hsguard.state"
        return 0
    fi
    # hostapd 不在: 蜂窝要有 IPv4 才动手 (飞行模式/无服务时拉热点无意义)
    ip -4 addr show "$WAN" 2>/dev/null | grep -q "inet " || return 0

    # 退避检查: 连续失败>=3次 → 5 分钟最多试一次 (兼容 NTP 校时回跳)
    fails=0; lastts=0
    [ -f "$MODDIR/hsguard.state" ] && eval "$(cat "$MODDIR/hsguard.state" 2>/dev/null)" 2>/dev/null
    FAILS=${fails:-0}
    LASTTS=${lastts:-0}
    NOW=$(date +%s 2>/dev/null || echo 0)
    if [ "$FAILS" -ge 3 ] && [ "$NOW" -ge "$LASTTS" ] && [ $((NOW - LASTTS)) -lt 300 ]; then
        return 0
    fi

    # 连续命中计数 (daemon 态放内存, 减少 eMMC 写入)
    if [ "$DAEMON_MODE" -eq 1 ]; then
        HS_HITS=$((HS_HITS + 1))
        HITS=$HS_HITS
    else
        HITS=$(cat "$MODDIR/hsguard.hits" 2>/dev/null || echo 0)
        case "$HITS" in ''|*[!0-9]*) HITS=0 ;; esac
        HITS=$((HITS + 1))
        echo "$HITS" > "$MODDIR/hsguard.hits"
    fi
    if [ "$HITS" -lt "$HS_CONFIRM" ]; then
        [ "$HITS" -eq 1 ] && log "hsguard: hostapd gone, cellular up — round $HITS/$HS_CONFIRM, waiting"
        return 0
    fi
    if [ "$DAEMON_MODE" -eq 1 ]; then HS_HITS=0; else echo 0 > "$MODDIR/hsguard.hits"; fi

    if [ -f "$MODDIR/hsguard.observe" ]; then
        log "hsguard: OBSERVE hostapd dead ${HITS} rounds, cellular up — would restart (observe mode)"
        return 0
    fi

    log "hsguard: hostapd dead (confirmed ${HITS} rounds), restarting hotspot via HotspotCtl"
    SS_PID=$(pidof system_server 2>/dev/null | awk '{print $1}')
    BCP=""
    [ -n "$SS_PID" ] && BCP=$(tr "\0" "\n" < "/proc/$SS_PID/environ" 2>/dev/null | grep "^BOOTCLASSPATH=" | head -1)
    [ -n "$BCP" ] || { log "hsguard: ERROR no BOOTCLASSPATH from system_server, try next round"; return 0; }
    export "$BCP" ANDROID_DATA=/data ANDROID_ROOT=/system \
        ANDROID_ART_ROOT=/apex/com.android.art ANDROID_I18N_ROOT=/apex/com.android.i18n \
        ANDROID_TZDATA_ROOT=/apex/com.android.tzdata
    export CLASSPATH="$HS_DEX"
    OUT=$(timeout 30 app_process / HotspotCtl restart 2>&1)
    RC=$?
    echo "$OUT" | head -3 >> "$LOG"
    if [ "$RC" -eq 0 ] && echo "$OUT" | grep -q "restarted and enabled"; then
        echo "fails=0 lastts=$NOW" > "$MODDIR/hsguard.state"
        log "hsguard: hotspot restart OK — framework config intact, daemon will re-attach wlan0"
    else
        NEWF=$((FAILS + 1))
        echo "fails=$NEWF lastts=$NOW" > "$MODDIR/hsguard.state"
        log "hsguard: WARN restart rc=$RC (fails=$NEWF) — $OUT"
    fi
    return 0
}

# ---------- IPv4 转发、分流与兼容规则统一确保 ----------
ensure_v4_dataplane() {
    mode="${1:-monitor}"

    # 桥口必须 UP 且持有 192.168.88.1/24
    ip -4 addr show "$BR" 2>/dev/null | grep -q "inet $BR_IP/" || {
        ip addr add "$BR_IP/24" dev "$BR" 2>/dev/null
        [ "$mode" = "monitor" ] && log "monitor: $BR missing $BR_IP/24, re-added"
    }
    ip link set "$BR" up 2>/dev/null

    # DNS 劫持豁免: 发往 br0 IP 的 53 查询直达本机 dnsmasq (仅当 CLASH_DNS 链存在)
    if iptables -t nat -L CLASH_DNS >/dev/null 2>&1; then
        iptables -t nat -C CLASH_DNS -d "$BR_IP" -p udp -m udp --dport 53 -j RETURN 2>/dev/null || \
            iptables -t nat -I CLASH_DNS 1 -d "$BR_IP" -p udp -m udp --dport 53 -j RETURN 2>/dev/null
        iptables -t nat -C CLASH_DNS -d "$BR_IP" -p tcp -m tcp --dport 53 -j RETURN 2>/dev/null || \
            iptables -t nat -I CLASH_DNS 1 -d "$BR_IP" -p tcp -m tcp --dport 53 -j RETURN 2>/dev/null
    fi

    # kano_wireguard 分流兼容 (仅当 WG_ROUTE_wg0 链存在)
    if iptables -t mangle -L WG_ROUTE_wg0 >/dev/null 2>&1; then
        iptables -t mangle -C PREROUTING -i "$BR" -j WG_ROUTE_wg0 2>/dev/null || \
            iptables -t mangle -I PREROUTING 1 -i "$BR" -j WG_ROUTE_wg0 2>/dev/null
    fi

    # v4 策略分流 (对齐 ip rule show 真实输出格式 "21000:\t...")
    if ! ip rule show 2>/dev/null | grep -q "^$RULE_PREF:.*iif $BR lookup $WAN"; then
        ip rule add pref "$RULE_PREF" iif "$BR" lookup "$WAN" 2>/dev/null
        [ "$mode" = "monitor" ] && log "monitor: ip rule $RULE_PREF re-added"
    fi

    # tetherctrl_FORWARD 双向放行
    if ! iptables -C tetherctrl_FORWARD -i "$BR" -o "$WAN" -j ACCEPT 2>/dev/null; then
        iptables -I tetherctrl_FORWARD 1 -i "$BR" -o "$WAN" -j ACCEPT 2>/dev/null
        [ "$mode" = "monitor" ] && log "monitor: tetherctrl v4 FORWARD rule re-added (framework rebuilt chain)"
    fi
    if ! iptables -C tetherctrl_FORWARD -i "$WAN" -o "$BR" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null; then
        iptables -I tetherctrl_FORWARD 1 -i "$WAN" -o "$BR" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null
        [ "$mode" = "monitor" ] && log "monitor: tetherctrl v4 return rule re-added"
    fi

    # 框架幽灵重配 wlan0 v4 清理
    if ip -4 addr show wlan0 2>/dev/null | grep -q "inet $BR_IP/"; then
        ip addr del "$BR_IP/24" dev wlan0 2>/dev/null
        [ "$mode" = "monitor" ] && log "monitor: ghost v4 on wlan0 removed"
    fi

    # local_network 表黑洞修复 (wlan0 残留 88.0/24 或缺失 br0 路由)
    if ip route show table local_network 2>/dev/null | grep -q "$BR_NET dev wlan0" || \
       ! ip route show table local_network 2>/dev/null | grep -q "$BR_NET dev $BR"; then
        ip route replace "$BR_NET" dev "$BR" table local_network 2>/dev/null
        [ "$mode" = "monitor" ] && log "monitor: local_network v4 route fixed"
    fi

    # eth0 随机段路由指回 br0
    ETNET=$(ip -4 addr show eth0 2>/dev/null | grep -oE "inet 192\.168\.[0-9]+\." | head -1 | cut -d" " -f2)
    if [ -n "$ETNET" ] && ! ip route show table local_network 2>/dev/null | grep -q "${ETNET}0/24 dev $BR"; then
        ip route replace "${ETNET}0/24" dev "$BR" table local_network 2>/dev/null
    fi
}

# ---------- IPv6 数据面统一同步 (start & monitor 共用, v1.10 核心修复) ----------
# 同步 br0 地址: 删除所有非目标前缀或 dynamic 的全局地址, 确保仅存在 ${want}::1/64
# 返回 0 表示 br0 地址有变更(调用方需重启 dnsmasq); 返回 1 表示已完全一致
sync_br_v6_addr() {
    want="$1"
    want_c=$(printf '%s\n' "${want}::1" | awk "$V6LIB_AWK"' { print canon8($0) }')
    PLAN=$(ip -6 addr show dev "$BR" 2>/dev/null | awk -v want_c="$want_c" "$V6LIB_AWK"'
        /inet6/ && /scope global/ {
            c = canon8($2)
            p = pfx4($2)
            if (!is_global_pfx(p)) next
            if (c == want_c && $2 ~ /\/64$/ && $0 !~ /dynamic/) {
                have = 1
            } else {
                print "DEL " $2
            }
        }
        END { if (have) print "HAVE" }
    ')
    have_want=0
    changed=0
    while read -r act val; do
        case "$act" in
            HAVE) have_want=1 ;;
            DEL)
                if [ -n "$val" ]; then
                    ip -6 addr del "$val" dev "$BR" 2>/dev/null
                    changed=1
                    log "v6: removed stale br0 addr $val"
                fi
                ;;
        esac
    done <<EOF
$PLAN
EOF
    if [ "$have_want" -eq 0 ]; then
        ip -6 addr replace "${want}::1/64" dev "$BR" 2>/dev/null
        changed=1
    fi
    [ "$changed" -eq 1 ] && return 0 || return 1
}

# 同步全部 5 张路由表 (main / sipa_eth0 / local_network / legacy_system / legacy_network):
# 删除旧前缀 dev br0 静态路由, 补齐新前缀 dev br0 路由, 压制 sipa_eth0 kernel 路由, 清 wlan0 幽灵路由
sync_v6_routes() {
    want="$1"
    mode="${2:-monitor}"
    for T in main "$WAN" local_network legacy_system legacy_network; do
        if [ "$T" = "main" ]; then
            ROUTES=$(ip -6 route show 2>/dev/null)
        else
            ROUTES=$(ip -6 route show table "$T" 2>/dev/null)
        fi
        PLAN=$(printf '%s\n' "$ROUTES" | awk -v want="$want" -v br="$BR" -v wan="$WAN" -v tbl="$T" "$V6LIB_AWK"'
            {
                if ($1 !~ /\/64$/) next
                p = pfx4($1)
                if (!is_global_pfx(p)) next
                if ($0 ~ ("dev " br "([ \t]|$)")) {
                    if (p == want) {
                        have_br = 1
                    } else if ($0 !~ /proto kernel/) {
                        print "DEL_BR " $1
                    }
                }
                if (tbl == wan && p == want && $0 ~ ("dev " wan "([ \t]|$)") && $0 ~ /proto kernel/) {
                    print "DEL_WK " $1
                }
                if (tbl == "local_network" && $0 ~ /dev wlan0([ \t]|$)/) {
                    print "DEL_W0 " $1
                }
            }
            END { if (!have_br) print "ADD_BR -" }
        ')
        while read -r act dst; do
            case "$act" in
                DEL_BR)
                    if [ "$T" = "main" ]; then
                        ip -6 route del "$dst" dev "$BR" 2>/dev/null
                    else
                        ip -6 route del "$dst" dev "$BR" table "$T" 2>/dev/null
                    fi
                    ;;
                DEL_WK)
                    ip -6 route del "$dst" dev "$WAN" proto kernel table "$WAN" 2>/dev/null
                    [ "$mode" = "monitor" ] && log "v6: sipa kernel route suppressed ($dst)"
                    ;;
                DEL_W0)
                    ip -6 route del "$dst" dev wlan0 table local_network 2>/dev/null
                    [ "$mode" = "monitor" ] && log "v6: removed ghost wlan0 route in local_network ($dst)"
                    ;;
                ADD_BR)
                    if [ "$T" = "main" ]; then
                        ip -6 route replace "${want}::/64" dev "$BR" 2>/dev/null
                    else
                        ip -6 route replace "${want}::/64" dev "$BR" table "$T" 2>/dev/null
                    fi
                    [ "$mode" = "monitor" ] && log "v6: table $T -> ${want}::/64 dev $BR"
                    ;;
            esac
        done <<EOF
$PLAN
EOF
    done
}

# 单次 awk 完成 proxy NDP 同步 (展开 :: + 去前导零, 修复电信 conntrack 失配, 同时清理旧前缀代理)
sync_proxy_ndp() {
    want="$1"
    echo 1 > "/proc/sys/net/ipv6/conf/$WAN/proxy_ndp" 2>/dev/null
    {
        ip -6 neigh show proxy dev "$WAN" 2>/dev/null | awk '{print "P " $1}'
        ip -6 addr show dev "$WAN" 2>/dev/null | awk '/inet6/ && /scope global/ {print "S " $2}'
        ip -6 neigh show dev "$BR" 2>/dev/null | awk '$0 !~ /FAILED/ {print "N " $1}'
        grep "^ipv6" /proc/net/nf_conntrack 2>/dev/null | awk '{
            for (i = 1; i <= NF; i++) {
                if (substr($i, 1, 4) == "src=") print "C " substr($i, 5)
            }
        }'
    } | awk -v want="$want" "$V6LIB_AWK"'
        {
            tag = $1; raw = $2
            c = canon8(raw)
            if (c == "") next
            p = pfx4(c)
            if (!is_global_pfx(p)) next
            if (tag == "P") {
                proxied[c] = 1
                if (p != want) print "DEL " raw " old"
            } else if (tag == "S") {
                self_wan[c] = 1
            } else if (p == want && !(c in proxied) && !(c in self_wan) && !(c in added)) {
                if (c == (want ":0:0:0:1")) next
                added[c] = 1
                print "ADD " c " " tag
            }
        }
    ' | while read -r act addr src; do
        case "$act" in
            ADD)
                ip -6 neigh replace proxy "$addr" dev "$WAN" 2>/dev/null && \
                    log "v6: proxy NDP +$addr (from $src)"
                ;;
            DEL)
                ip -6 neigh del proxy "$addr" dev "$WAN" 2>/dev/null
                ;;
        esac
    done
}

ensure_v6_dataplane() {
    mode="${1:-monitor}"

    # 1) 强约束从属口禁 v6、br0 禁 accept_ra/autoconf (防 br0 自己收 RA 产生幽灵 dynamic 地址!)
    if [ "$(cat /proc/sys/net/ipv6/conf/wlan0/disable_ipv6 2>/dev/null)" != "1" ] || \
       [ "$(cat /proc/sys/net/ipv6/conf/eth0/disable_ipv6 2>/dev/null)" = "0" ]; then
        echo 1 > /proc/sys/net/ipv6/conf/wlan0/disable_ipv6 2>/dev/null
        echo 1 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6 2>/dev/null
        [ "$mode" = "monitor" ] && log "v6: slave disable_ipv6 re-applied"
    fi
    echo 0 > "/proc/sys/net/ipv6/conf/$BR/accept_ra" 2>/dev/null
    echo 0 > "/proc/sys/net/ipv6/conf/$BR/autoconf" 2>/dev/null

    # 清理框架复活到 wlan0 的全局 v6 地址
    for W6 in $(ip -6 addr show wlan0 2>/dev/null | awk '/inet6/ && /scope global/ {print $2}'); do
        log "v6: framework v6 resurrected on wlan0 ($W6), removing"
        ip -6 addr del "$W6" dev wlan0 2>/dev/null
        P6=$(v6_prefix_of_addr "$W6")
        [ -n "$P6" ] && ip -6 route del "${P6}::/64" dev wlan0 table 1032 2>/dev/null
    done

    # 2) v6 分流规则与 ip6tables FORWARD 始终确保 (即使上游 v6 晚到, 规则也已就位)
    if ! ip -6 rule show 2>/dev/null | grep -q "^$RULE_PREF:.*iif $BR lookup $WAN"; then
        ip -6 rule add pref "$RULE_PREF" iif "$BR" lookup "$WAN" 2>/dev/null
        [ "$mode" = "monitor" ] && log "monitor: v6 ip rule $RULE_PREF re-added"
    fi
    if ! ip6tables -C FORWARD -i "$BR" -o "$WAN" -j ACCEPT 2>/dev/null; then
        ip6tables -I FORWARD 1 -i "$BR" -o "$WAN" -j ACCEPT 2>/dev/null
        [ "$mode" = "monitor" ] && log "monitor: ip6tables FORWARD br0->wan re-added"
    fi
    if ! ip6tables -C FORWARD -i "$WAN" -o "$BR" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null; then
        ip6tables -I FORWARD 1 -i "$WAN" -o "$BR" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null
        [ "$mode" = "monitor" ] && log "monitor: ip6tables FORWARD wan->br0 return re-added"
    fi

    # 3) 上游蜂窝 v6 前缀推导与同步
    V6P=$(cellular_v6_prefix)
    if [ -z "$V6P" ]; then
        [ "$mode" = "start" ] && log "WARN: no cellular v6 prefix yet, daemon will auto-enable once ready"
        return 0
    fi

    OLD_BR_P=$(v6_prefix_of "$BR")
    if sync_br_v6_addr "$V6P"; then
        if [ "$mode" = "start" ]; then
            log "cellular v6 prefix = ${V6P}/64 (运营商无关自动推导; KANO_V6_PREFIX 可覆盖)"
        else
            log "monitor: v6 prefix synced ($OLD_BR_P -> $V6P), restarting dnsmasq"
        fi
        restart_own_dnsmasq
    fi

    # 4) 无论地址本轮是否变化, 始终确保 5 张路由表与 proxy NDP 精确指向当前前缀
    sync_v6_routes "$V6P" "$mode"
    sync_proxy_ndp "$V6P"
    [ "$mode" = "start" ] && log "ipv6 up: ${V6P}::1/64 on $BR, RA enabled"
    return 0
}

# ---------- 桥接从属口逃逸检查与原地修复 (v1.10) ----------
# 返回 0 表示桥接正常; 返回 1 表示已触发整桥重建(调用方应结束本轮)
ensure_bridge_slaves() {
    # wlan0 逃逸 (热点重建后新 wlan0 不在 br0): 复验 2s 排除瞬态, 优先原地入桥不断有线与 dnsmasq
    if [ -n "$(pidof hostapd)" ] && ! ip -d link show wlan0 2>/dev/null | grep -q "master $BR"; then
        sleep 2
        if [ -n "$(pidof hostapd)" ] && ! ip -d link show wlan0 2>/dev/null | grep -q "master $BR"; then
            log "monitor: wlan0 escaped bridge (hotspot recreated), re-attaching"
            WMAC=$(cat /sys/class/net/wlan0/address 2>/dev/null)
            [ -n "$WMAC" ] && ip link set "$BR" address "$WMAC" 2>/dev/null
            echo 1 > /proc/sys/net/ipv6/conf/wlan0/disable_ipv6 2>/dev/null
            if ip link set wlan0 master "$BR" 2>/dev/null; then
                ip link set "$BR" up 2>/dev/null
                ip addr del "$BR_IP/24" dev wlan0 2>/dev/null
                ip -4 addr show "$BR" 2>/dev/null | grep -q "inet $BR_IP/" || ip addr add "$BR_IP/24" dev "$BR" 2>/dev/null
                ip route replace "$BR_NET" dev "$BR" table local_network 2>/dev/null
                log "monitor: wlan0 re-attached to $BR in-place"
            else
                log "monitor: wlan0 in-place attach failed, rebuilding bridge (keeping daemon alive)"
                teardown_bridge >/dev/null 2>&1
                sleep 1
                start >/dev/null 2>&1
                return 1
            fi
        fi
    fi

    # eth0 逃逸 (USB 网卡重插或 EthernetTracker 重置)
    if ip link show eth0 >/dev/null 2>&1 && ! ip -d link show eth0 2>/dev/null | grep -q "master $BR"; then
        echo 1 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6 2>/dev/null
        if ip link set eth0 master "$BR" 2>/dev/null; then
            ETNET=$(ip -4 addr show eth0 2>/dev/null | grep -oE "inet 192\.168\.[0-9]+\." | head -1 | cut -d" " -f2)
            [ -n "$ETNET" ] && ip route replace "${ETNET}0/24" dev "$BR" table local_network 2>/dev/null
            log "monitor: eth0 re-attached to $BR"
        fi
    fi
    return 0
}

# ---------- 生命周期: start / teardown_bridge / stop / status ----------
start() {
    # 幂等: 已在跑则补检规则并平滑重载 dnsmasq (便于升级新配置不断网)
    if ip link show "$BR" >/dev/null 2>&1; then
        log "bridge $BR already up, syncing rules"
        DM_RESTARTED=0
        ensure_v4_dataplane start
        ensure_v6_dataplane start
        [ "$DM_RESTARTED" -eq 0 ] && [ -x "$DM" ] && restart_own_dnsmasq
        return 0
    fi

    if ! wait_hotspot; then
        log "hotspot not ready yet (boot early?) - daemon will retry"
        return 1
    fi

    log "creating bridge $BR"
    ip link add "$BR" type bridge || { log "ERROR: bridge create failed"; return 1; }

    # 锁桥 MAC = wlan0 MAC (防 eth0 入桥后桥 MAC 重选 → EthernetTracker 重置抖动)
    WMAC=$(cat /sys/class/net/wlan0/address 2>/dev/null)
    [ -n "$WMAC" ] && ip link set "$BR" address "$WMAC"
    echo 0 > "/proc/sys/net/ipv6/conf/$BR/accept_ra" 2>/dev/null
    echo 0 > "/proc/sys/net/ipv6/conf/$BR/autoconf" 2>/dev/null
    ip link set "$BR" up

    # 从属口先禁 v6 再入桥
    echo 1 > /proc/sys/net/ipv6/conf/wlan0/disable_ipv6 2>/dev/null
    echo 1 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6 2>/dev/null

    # wlan0 入桥 + 挪 IP
    ip link set wlan0 master "$BR"
    ip addr del "$BR_IP/24" dev wlan0 2>/dev/null
    ip addr add "$BR_IP/24" dev "$BR"

    # eth0 入桥 (若存在)
    ip link show eth0 >/dev/null 2>&1 && ip link set eth0 master "$BR"

    # DHCP/DNS 启动 (若已有残留旧实例先清理)
    if [ -x "$DM" ]; then
        kill_own_dnsmasq
        start_own_dnsmasq
        log "dnsmasq started rc=$?"
    else
        log "WARN: $DM missing, no DHCP"
    fi

    # IPv4 + IPv6 数据面统一配置
    ensure_v4_dataplane start
    ensure_v6_dataplane start

    log "bridge up: $BR=$BR_IP wlan0+eth0 members, DHCP=88.50-150"
    return 0
}

# 仅拆桥与清规则, 绝不杀守护进程 (供守护内部重建与 stop 共用)
teardown_bridge() {
    kill_own_dnsmasq
    # 清 DNS 劫持豁免与 WG 分流规则
    iptables -t nat -D CLASH_DNS -d "$BR_IP" -p udp -m udp --dport 53 -j RETURN 2>/dev/null
    iptables -t nat -D CLASH_DNS -d "$BR_IP" -p tcp -m tcp --dport 53 -j RETURN 2>/dev/null
    iptables -t mangle -D PREROUTING -i "$BR" -j WG_ROUTE_wg0 2>/dev/null
    # 还原从属口 v6
    echo 0 > /proc/sys/net/ipv6/conf/wlan0/disable_ipv6 2>/dev/null
    echo 0 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6 2>/dev/null
    # 清 v6 规则与显式路由
    ip -6 rule del pref "$RULE_PREF" iif "$BR" lookup "$WAN" 2>/dev/null
    ip6tables -D FORWARD -i "$BR" -o "$WAN" -j ACCEPT 2>/dev/null
    ip6tables -D FORWARD -i "$WAN" -o "$BR" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null
    for T in "$WAN" local_network legacy_system legacy_network; do
        for R in $(ip -6 route show table "$T" 2>/dev/null | awk -v br="$BR" '$0 ~ ("dev " br "([ \t]|$)") {print $1}'); do
            ip -6 route del "$R" dev "$BR" table "$T" 2>/dev/null
        done
    done
    # 拆桥还原
    ip link set wlan0 nomaster 2>/dev/null
    ip link set eth0 nomaster 2>/dev/null
    ip link del "$BR" 2>/dev/null
    # 还 88.1 给框架
    ip -4 addr show wlan0 2>/dev/null | grep -q "inet $BR_IP/" || ip addr add "$BR_IP/24" dev wlan0 2>/dev/null
    # 清 v4 规则
    ip rule del pref "$RULE_PREF" iif "$BR" lookup "$WAN" 2>/dev/null
    iptables -D tetherctrl_FORWARD -i "$BR" -o "$WAN" -j ACCEPT 2>/dev/null
    iptables -D tetherctrl_FORWARD -i "$WAN" -o "$BR" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null
}

stop() {
    # 先停外部守护 (绝不杀自身 $$)
    kill_other_daemons
    if [ -f "$MODDIR/daemon.pid" ]; then
        DPID=$(cat "$MODDIR/daemon.pid" 2>/dev/null)
        [ "$DPID" != "$$" ] && rm -f "$MODDIR/daemon.pid"
    fi
    teardown_bridge
    log "bridge removed, restored to stock"
}

status() {
    echo "== bridge =="
    ip -d link show "$BR" 2>/dev/null | head -2 || echo "$BR not exists"
    ip -4 addr show "$BR" 2>/dev/null | grep inet
    ip -6 addr show "$BR" 2>/dev/null | grep "scope global"
    echo "wan v6 prefix: $(cellular_v6_prefix)"
    echo "wlan0 master: $(ip -d link show wlan0 2>/dev/null | grep -oE 'master [a-z0-9]+' || echo none)"
    echo "eth0 master: $(ip -d link show eth0 2>/dev/null | grep -oE 'master [a-z0-9]+' || echo none)"
    echo "== processes =="
    echo "dnsmasq pids: $(own_dnsmasq_pids | tr '\n' ' ')"
    echo "daemon pidfile: $(cat "$MODDIR/daemon.pid" 2>/dev/null || echo none)"
    echo "== dhcp =="
    [ -f "$MODDIR/leases" ] && cat "$MODDIR/leases" || echo "(no leases file)"
    echo "== forward counters (v4) =="
    iptables -L tetherctrl_FORWARD -v -n 2>/dev/null | head -4
    echo "== forward counters (v6) =="
    ip6tables -L FORWARD -v -n 2>/dev/null | head -4
    echo "== v6 local_network =="
    ip -6 route show table local_network 2>/dev/null | head -6
    echo "== clients (neigh) =="
    ip neigh show dev "$BR" 2>/dev/null | head -6
    echo "== hotspot =="
    if [ -n "$(pidof hostapd)" ]; then echo "hostapd running (pid $(pidof hostapd))"; else echo "hostapd DOWN"; fi
    [ -f "$MODDIR/hsguard.state" ] && { echo "hsguard: $(cat "$MODDIR/hsguard.state")"; }
}

# ---------- 无阻塞自旋采样 (跨轮次比对, 零 sleep 阻塞) ----------
check_own_spin() {
    [ "$DAEMON_MODE" -eq 1 ] || return 0
    MPID=$(own_dnsmasq_pids | head -1)
    if [ -z "$MPID" ] || ! kill -0 "$MPID" 2>/dev/null; then
        OWN_PREV_PID=""; OWN_SPIN_HITS=0
        return 0
    fi
    NOW_UP=$(uptime_sec)
    MT=$(awk '{print $14+$15}' "/proc/$MPID/stat" 2>/dev/null)
    MV=$(awk '/^voluntary_ctxt_switches/ {print $2}' "/proc/$MPID/status" 2>/dev/null)
    MR=$(awk '/^syscr/ {print $2}' "/proc/$MPID/io" 2>/dev/null)
    if [ -n "$MT" ] && [ -n "$MV" ] && [ -n "$MR" ] && [ "$MPID" = "$OWN_PREV_PID" ] && [ -n "$OWN_PREV_UP" ]; then
        DT=$((NOW_UP - OWN_PREV_UP))
        if [ "$DT" -ge 4 ] && [ "$DT" -le 30 ]; then
            if [ $((MT - OWN_PREV_T)) -ge $((DT * 80)) ] && [ $((MV - OWN_PREV_V)) -eq 0 ] && [ $((MR - OWN_PREV_R)) -eq 0 ]; then
                OWN_SPIN_HITS=$((OWN_SPIN_HITS + 1))
                if [ "$OWN_SPIN_HITS" -ge 2 ]; then
                    log "monitor: own dnsmasq pid=$MPID userland spin detected (${DT}s ticks=$((MT - OWN_PREV_T))), kill -9 + respawn"
                    restart_own_dnsmasq
                    OWN_PREV_PID=""; OWN_SPIN_HITS=0
                    return 0
                fi
            else
                OWN_SPIN_HITS=0
            fi
        fi
    else
        OWN_SPIN_HITS=0
    fi
    OWN_PREV_PID="$MPID"; OWN_PREV_T="$MT"; OWN_PREV_V="$MV"; OWN_PREV_R="$MR"; OWN_PREV_UP="$NOW_UP"
}

# 厂商 dns_tether dnsmasq 用户态自旋防护 (连续 3 轮×5s≈15s 确认后精准击杀)
spinwatch() {
    [ "$DAEMON_MODE" -eq 1 ] || return 0
    SPIN_PID=""
    for P in $(ps -A -o USER:12,PID,ARGS 2>/dev/null | awk '$1=="dns_tether" && /dnsm/ && !/awk/ {print $2}'); do
        [ "$(awk '{print $3}' "/proc/$P/stat" 2>/dev/null)" = "Z" ] && continue
        SPIN_PID=$P
        break
    done
    if [ -z "$SPIN_PID" ]; then
        VEN_PREV_PID=""; VEN_SPIN_HITS=0
        return 0
    fi
    NOW_UP=$(uptime_sec)
    VT=$(awk '{print $14+$15}' "/proc/$SPIN_PID/stat" 2>/dev/null)
    VV=$(awk '/^voluntary_ctxt_switches/ {print $2}' "/proc/$SPIN_PID/status" 2>/dev/null)
    VR=$(awk '/^syscr/ {print $2}' "/proc/$SPIN_PID/io" 2>/dev/null)
    if [ -n "$VT" ] && [ -n "$VV" ] && [ -n "$VR" ] && [ "$SPIN_PID" = "$VEN_PREV_PID" ] && [ -n "$VEN_PREV_UP" ]; then
        DT=$((NOW_UP - VEN_PREV_UP))
        if [ "$DT" -ge 4 ] && [ "$DT" -le 30 ]; then
            if [ $((VT - VEN_PREV_T)) -ge $((DT * 80)) ] && [ $((VV - VEN_PREV_V)) -eq 0 ] && [ $((VR - VEN_PREV_R)) -eq 0 ]; then
                VEN_SPIN_HITS=$((VEN_SPIN_HITS + 1))
                if [ "$VEN_SPIN_HITS" -ge 3 ]; then
                    if tr '\0' ' ' < "/proc/$SPIN_PID/cmdline" 2>/dev/null | grep -q "dnsmasq"; then
                        kill "$SPIN_PID" 2>/dev/null
                        kill -9 "$SPIN_PID" 2>/dev/null
                        log "spinwatch: killed dns_tether dnsmasq pid=$SPIN_PID (userland spin, round $VEN_SPIN_HITS)"
                    fi
                    VEN_PREV_PID=""; VEN_SPIN_HITS=0
                    return 0
                elif [ "$VEN_SPIN_HITS" -eq 1 ]; then
                    log "spinwatch: dns_tether dnsmasq pid=$SPIN_PID spinning (round 1/3)"
                fi
            else
                VEN_SPIN_HITS=0
            fi
        fi
    else
        VEN_SPIN_HITS=0
    fi
    VEN_PREV_PID="$SPIN_PID"; VEN_PREV_T="$VT"; VEN_PREV_V="$VV"; VEN_PREV_R="$VR"; VEN_PREV_UP="$NOW_UP"
}

# 健康自检+自愈 (供手动 -m 与守护 -d 调用)
monitor() {
    # 1) 热点守护最优先
    hotspot_guard

    # 2) 桥丢失处理: 仅当热点已就绪时重建 (用 teardown_bridge 而非 stop, 绝不杀守护自身!)
    if ! ip link show "$BR" >/dev/null 2>&1; then
        if [ -n "$(pidof hostapd)" ] && ip -4 addr show wlan0 2>/dev/null | grep -q "inet $BR_IP/"; then
            log "monitor: bridge missing and hotspot ready, building"
            teardown_bridge >/dev/null 2>&1
            start
        fi
        return
    fi

    # 3) 从属口逃逸检查 (优先原地重新入桥, 不断有线与 dnsmasq)
    ensure_bridge_slaves || return

    # 4) MAC 校验
    WMAC=$(cat /sys/class/net/wlan0/address 2>/dev/null)
    BRMAC=$(cat "/sys/class/net/$BR/address" 2>/dev/null)
    if [ -n "$WMAC" ] && [ -n "$BRMAC" ] && [ "$WMAC" != "$BRMAC" ]; then
        log "monitor: br MAC drifted ($BRMAC != $WMAC), fixing"
        ip link set "$BR" address "$WMAC" 2>/dev/null
    fi

    # 5) IPv4 数据面规则自愈 (tetherctrl_FORWARD / ip rule 21000 / local_network / wlan0 幽灵 v4)
    ensure_v4_dataplane monitor

    # 6) 自家 dnsmasq 存活检测 (按 cmdline 扫描) + 无阻塞自旋检测
    if [ -x "$DM" ] && [ -z "$(own_dnsmasq_pids)" ]; then
        rm -f "$PIDF"
        if start_own_dnsmasq; then
            log "monitor: dnsmasq respawned (scan-based)"
        else
            log "monitor: WARN dnsmasq start failed, will retry next round"
        fi
    else
        check_own_spin
    fi

    # 7) IPv6 数据面统一自愈 (前缀同步 / 5 表路由 / ip6tables FORWARD / proxy NDP / 清理幽灵地址)
    ensure_v6_dataplane monitor
}

# 守护模式: 单例后台循环自愈 (默认 5s 轮询, 无阻塞自旋采样)
daemon() {
    DAEMON_MODE=1
    # 防双守护并发: 先停掉可能残留的旧守护进程
    kill_other_daemons
    echo $$ > "$MODDIR/daemon.pid"
    log "daemon started (pid $$, poll=${LOOP_INTERVAL}s)"
    while true; do
        monitor >/dev/null 2>&1
        spinwatch >/dev/null 2>&1
        sleep "$LOOP_INTERVAL"
    done
}

case "$1" in
    -s|start) start ;;
    -k|stop) stop ;;
    -r|restart) stop; sleep 1; start ;;
    -t|status) status ;;
    -m|monitor) monitor ;;
    -d|daemon) daemon ;;
    *) echo "usage: $0 -s|-k|-r|-t|-m|-d"; exit 1 ;;
esac
