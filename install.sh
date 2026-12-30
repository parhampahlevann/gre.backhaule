#!/bin/bash
# ==============================================================================
# GRE / GRETAP / IPIP / ICMP / Direct + Backhaul/FRP  Reverse Tunnel Manager  v6.9
#
#   Iran  server : TUN_IR_IP   <== GRE, GRETAP, IPIP, ICMP or Direct (MTU/MSS fixed in L2/L3 tunnels) ==>   Kharej client : TUN_KH_IP
#
# Data path
#   user (IPv4 or IPv6) -> Iran public IP:PORT (core dual-stack [::]:PORT listener)
#        -> core control + data channels travel INSIDE the GRE/GRETAP/IPIP/ICMP link, or straight
#           over the public IP when Direct mode is used
#        -> core client on Kharej -> 127.0.0.1:TARGET_PORT on the Kharej box
#
# Added in v6.9
#   1. Added `tun-ipx-bip` (TUN + IPX + BIP) protocol on BOTH Backhaul (16 total) and FRP (13 total):
#      - Exact pipeline: main -> PacketManipulator -> RawSocket (IP_HDRINCL=1) -> BPF ->
#        PacketBuilder (IPv4 ver=4, IHL=5, proto=58/0x3A BIP, total_len=payload+20, RFC 1071 cksum) ->
#        sendmmsg(2) batched TX (with sendto fallback) -> AF_PACKET RX + classic BPF
#        (ethertype == 0x0800 && ip[9] == 58 && ip.src == remoteIP) -> PacketDecap (strip IHL + L2 pad) ->
#        crypto (Blake2b-CTR + 96-bit keyed MAC + anti-replay, optional) -> health service (/run/bhgt-ipx-health.json).
#      - Creates Layer-3 TUN `ipx1` (default 10.201.0.1/30 <-> 10.201.0.2/30) and runs Backhaul/FRP
#        real `tcp` transport strictly inside `ipx1`.
#      - Warns & diagnoses when upstream ISP/DC drops IPv4 protocol 58 (0x3A = BIP), and allows
#        overriding BIP_PROTO if needed. Integrated into Status, Diagnose, and Test connections (29 protocols).
#
# Added in v6.8
#   1. Added ICMP tunnel link type (`icmp`) alongside `gre`, `gretap`, `ipip`, and `direct`:
#      - Creates a real Layer-3 TUN interface `icmp1` via `/dev/net/tun` backed by lightweight
#        `icmp-tun.service` (`/etc/backhaul-gretap/icmp-tun.py`, zero external binary downloads).
#      - Supports both IPv4 ICMP (proto 1) and IPv6 ICMPv6 (proto 58), `client-server` mode
#        (Kharej Echo Request -> Iran Echo Reply + adaptive poll for stateful firewalls/NAT)
#        and `symmetric` mode (Echo Request both ways).
#      - Uses magic `BHIC` header + direction byte + `chan_id` + `SO_MARK 0xb1c7` kernel
#        echo-reply suppression so normal pings still work and reflected replies never loop.
#      - Applies identical MTU/MSS clamping, explicit /32 route, rp_filter=0, nat exemptions,
#        cleanup, status, and diagnose checks as GRE/GRETAP/IPIP.
#
# Added in v6.7
#   1. Added local tunnel IPv4 preset `10.200.200.1 <-> 10.200.200.2 (/30)` (9 presets + Custom).
#   2. Added `tcp-xfrm-nat` (TCP + Linux kernel XFRM IPsec ESP AES-256-GCM + NAT-T espinudp / NAT safety)
#      for BOTH Backhaul (15 protocols) and FRP (12 protocols):
#      - Uses real `tcp` transport in Backhaul/FRP while Linux kernel XFRM encrypts ONLY CTRL_PORT TCP
#        traffic (`mode transport`, deterministic SPIs & 256-bit AES-GCM keys derived from XFRM_KEY/TOKEN).
#      - Optional NAT-T (`encap espinudp`, default port 4500) backed by lightweight `xfrm-natt.service`
#        holding `UDP_ENCAP_ESPINUDP` + RFC 3948 1-byte `0xFF` NAT keepalive from Kharej.
#      - Adds `mangle` MSS clamping (1240 Direct / 1200 stacked), `nat` table IPsec policy exemptions,
#        scoped cleanup via `/run/bhgt-xfrm-state.conf` (never flushes unrelated XFRM tunnels),
#        diagnostics (`ip -s xfrm state`), and benchmark support in `Test connections` (27 protocols).
#
# Added in v6.6
#   1. Added IPIP tunnel link type alongside GRE, GRETAP and Direct:
#      - Uses interface `ipip1`, kernel module `ipip`/`tunnel4` (IPv4, outer IP proto 4)
#        and `ip6tnl mode ipip6` / `ip6_tunnel` (IPv4-over-IPv6, Next Header 4, encaplimit none).
#      - Same MTU/MSS clamp, rp_filter=0, explicit /32 route, 1:1 NAT detection, cleanup and
#        diagnostics as GRE/GRETAP. Cleans up gretun1, gretap1 and ipip1 when switching modes.
#   2. Added more suggested local tunnel IPv4 pairs (8 presets + Custom IPv4 pair), including
#      192.168.88.1/192.168.88.2, 192.168.100.1/192.168.100.2, 10.10.10.1/10.10.10.2,
#      172.20.20.1/172.20.20.2 and 198.18.0.1/198.18.0.2.
#   3. Added `default` profile alongside gaming/fast/balance/turbo:
#      - Runs Backhaul or FRP directly with its own built-in defaults (no profile tuning
#        overrides written to config.toml / frp.toml).
#   4. Added menu option 10 (`Test connections`) to benchmark ALL 14 Backhaul and ALL 11 FRP
#      protocols end-to-end between Iran and Kharej (TCP for TCP-capable + UDP for Backhaul udp),
#      measuring ping (RTT), jitter, download Mbps, upload Mbps, packet loss and connect time,
#      scoring them (0-100), saving the report, and suggesting the winner as the default in Setup.
#
# Added in v6.5 (Backhaul v0.7.2-enhanced3: 7 new protocols + full option support)
#   1. Added 7 new Backhaul transports (14 total) without touching FRP v0.61.1 or GRE/GRETAP logic:
#      - tls, tlsmux, quic, kcp, h2, h2c, tspu (Anti-TSPU 2026: Fake TTL 3 + MultiSplit + Disorder)
#   2. Added Backhaul protocol-specific options & TOML generation:
#      - ws_framed (wsmux/wssmux), ws_compression = false, edge_ip, tls_sni, allow_any_source_ip
#      - accept_udp on tcp/tls/tspu, KCP mode/crypt/FEC/MTU, QUIC keepalive/max_idle, TSPU tuning
#      - SMUX v2 (8MB recv / 2MB stream) for tlsmux/kcp & selectable v1/v2 for legacy *mux
#      - Auto TLS cert generation for Backhaul wss/wssmux/tls/tlsmux/tspu/quic/h2
#   3. Fixed Backhaul control-port handling for quic/kcp (UDP-only) and udp (TCP control + UDP data)
#      in ctrl_conflicts(), ctrl_ok(), Direct-mode firewall rules, and Kharej diagnose().
#
# Fixed in v6.4 (GRE / GRETAP 10.0.0.1 <-> 10.0.0.2 connectivity fixes)
#   1. Fixed fatal bash bug `local tries=10` used outside a function in gretap-ctl.sh `prestart`.
#   2. Fixed missing `filter OUTPUT -o $IFACE -j ACCEPT` (strict OUTPUT firewalls dropped GRE/GRETAP replies)
#      and allowed outer IPv4 ICMP from REMOTE_IP (for PMTUD Fragmentation Needed).
#   3. Fixed strict reverse-path filtering (`rp_filter`) on the physical egress NIC (Linux evaluates
#      max(all, phys_if), so clearing only `all`/`default`/`$IFACE` left `eth0`/`ens3` dropping GRE).
#   4. Cleaned up BOTH `gretun1` and `gretap1` before creating `$IFACE` so switching between GRE and
#      GRETAP never leaves a stale peer interface stealing protocol-47 packets or `10.0.0.1/30`.
#   5. Added explicit host route `ip route replace $PEER_IP/32 dev $IFACE src $SELF_IP` so overlapping
#      datacenter/VPN/Docker `10.x.x.x` routes cannot hijack `10.0.0.1 <-> 10.0.0.2`.
#   6. Added 1:1 NAT detection (falls back to outbound `src` IP if LOCAL_IP is not assigned on this host),
#      optional `dev $phys_if` binding, explicit ARP flags for GRETAP, and `172.16.1.1/172.16.1.2` +
#      custom IPv4 pair selection in `choose_ipset`.
#   7. Expanded `diagnose()` for GRE/GRETAP to report route, rp_filter, LOCAL_IP NAT mismatch,
#      GRETAP ARP state, and RX/TX packet counters (pinpointing ISP/DC protocol-47 filtering).
#
# Added in v6.3
#   1. Added custom high-speed anti-DPI FRP v0.61.1 transports:
#      - tls-frag     : ClientHello/SNI TCP fragmentation, no 0x17 head byte, zero post-handshake overhead
#      - stealth      : X25519 + XChaCha20-Poly1305/ChaCha20-Poly1305 random-wire TCP + anti-replay + nginx decoy
#      - wss-stealth  : TLS-fragmented WSS with custom wsPath/Host/HMAC header + decoy HTTP server
#      - obfs-kcp     : Low-latency tuned KCP (fast/turbo/balanced) over XChaCha20-Poly1305 UDP + random padding
#      - quic-h3      : High-BDP tuned QUIC with HTTP/3 ("h3") ALPN mimicry
#      - quic-h3-obfs : High-BDP tuned QUIC-h3 with XChaCha20-Poly1305 UDP packet masking
#   2. Updated FRP and Backhaul download URLs to the provided custom builds (amd64 & arm64).
#   3. Automatically isolates frps's unused TCP bindPort on stealth / wss-stealth so only
#      CTRL_PORT needs to be exposed in the firewall, and avoids port clashes with allowPorts.
#   4. Synced all anti-DPI options (obfsKey, wsPath, wsHost, tls.serverName, tlsFrag*, paddingMax,
#      kcpMode) between tunnel.conf, frps/frpc TOML configs, and gretap-ctl.sh firewall rules.
#
# Fixed in v6.2
#   1. Dual-stack IPv4+IPv6 port forwarding on Iran for BOTH Backhaul and FRP
#      across ALL link types (Direct, GRE, GRETAP):
#      - Control port stays strictly isolated on TUN_IR_IP:CTRL_PORT.
#      - Forwarded ports bind dual-stack [::]:PORT (with net.ipv6.bindv6only=0)
#        for Backhaul ("[::]:pub=127.0.0.1:tgt") and FRP (proxyBindAddr = "::"),
#        falling back to 0.0.0.0 only if IPv6 is disabled in the kernel.
#      - Both iptables and ip6tables INPUT rules are opened for forwarded ports.
#   2. IPv6 GRE/GRETAP connectivity fixes:
#      - Added `ip -6 link add ... hoplimit 255 encaplimit none` + `ip6_tunnel`
#        module so Linux does not prepend an IPv6 DSTOPS extension header that
#        breaks ip6tables GRE matching and ISP/DC filters.
#      - Adjusted IPv6 GRE/GRETAP MTU to 1360 (MSS stays fixed at 1240) to avoid
#        IPv6 outer-packet MTU black-holing (IPv6 routers never fragment).
#      - Added `net.ipv4.conf.all.rp_filter=0` (Linux uses max(all, iface)).
#      - Opened IPv6 protocol 47 (INPUT/OUTPUT) and ICMPv6 (for PMTUD/NDP).
#   3. Fixed `ipt6_filter_ensure` putting `-m comment` after `-j ACCEPT`, which
#      caused rule insertion/check/purge failures on ip6tables-nft. `purge_rules`
#      now always cleans both iptables and ip6tables tags regardless of IP_VER.
#   4. Fixed FRP `transport.tcpMux` mismatch on gaming/balance profiles (frps
#      defaulted to true while frpc set false -> instant EOF), synced
#      `transport.heartbeatTimeout`, and checked both TCP+UDP for FRP kcp/quic
#      control port conflicts.
#   5. Fixed IPv6 `prestart` (uses `ping -6`, waits for non-tentative IPv6 DAD
#      on Iran Direct mode), canonicalized IPv6 addresses (RFC 5952), improved
#      `detect_ip` IPv6 fallback, and skipped Iran-only port-conflict checks
#      when entering FRP ports on Kharej.
# ==============================================================================

VERSION="6.9"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

CONFIG_DIR="/etc/backhaul-gretap"
CONF_FILE="$CONFIG_DIR/tunnel.conf"
LAST_BENCH_FILE="$CONFIG_DIR/last_bench.conf"
LAST_BENCH_REPORT="$CONFIG_DIR/last_bench_report.txt"
CTL_SH="$CONFIG_DIR/gretap-ctl.sh"
ICMP_PY="$CONFIG_DIR/icmp-tun.py"
IPX_PY="$CONFIG_DIR/ipx-bip.py"
NATT_PY="$CONFIG_DIR/xfrm-natt.py"
IPX_HEALTH_FILE="/run/bhgt-ipx-health.json"
IPX_IFACE="ipx1"
XFRM_STATE_FILE="/run/bhgt-xfrm-state.conf"
XFRM_REQID="10047"
BIP_PROTO=${BIP_PROTO:-58}
IPX_IFACE="ipx1"
IPX_IR_IP=${IPX_IR_IP:-10.201.0.1}
IPX_KH_IP=${IPX_KH_IP:-10.201.0.2}
IPX_PFX=${IPX_PFX:-30}
if [[ $ROLE == iran ]]; then
    IPX_SELF_IP="$IPX_IR_IP"
    IPX_PEER_IP="$IPX_KH_IP"
else
    IPX_SELF_IP="$IPX_KH_IP"
    IPX_PEER_IP="$IPX_IR_IP"
fi
TLS_CERT="$CONFIG_DIR/server.crt"
TLS_KEY="$CONFIG_DIR/server.key"

BACKHAUL_BIN="/usr/local/bin/backhaul-gretap"
LEGACY_BIN="/usr/local/bin/backhaul"
# legacy (v4.0 ini-based FRP) paths - only used to clean up a previous FRP
# install, never written again. NOT the same paths as the new FRP core below.
LEGACY_FRPS_BIN="/usr/local/bin/frps-gretap"
LEGACY_FRPC_BIN="/usr/local/bin/frpc-gretap"
LEGACY_FRP_SVC="frp-tunnel.service"

# the new, supported FRP core (custom anti-DPI v0.61.1 build)
FRP_VERSION="0.61.1"
FRPS_BIN="/usr/local/bin/frps-core"
FRPC_BIN="/usr/local/bin/frpc-core"

# custom release URLs
FRP_AMD64_URL="https://github.com/user-attachments/files/36937008/frp_0.61.1_linux_amd64.tar.gz"
FRP_ARM64_URL="https://github.com/user-attachments/files/36936970/frp_0.61.1_linux_arm64.tar.gz"
BACKHAUL_AMD64_URL="https://github.com/user-attachments/files/36917569/backhaul_linux_amd64.tar.gz"
BACKHAUL_ARM64_URL="https://github.com/user-attachments/files/36917546/backhaul_linux_arm64.tar.gz"

UNIT_DIR="/etc/systemd/system"
LINK_SVC="gretap-tunnel.service"
ICMP_SVC="icmp-tun.service"
IPX_SVC="ipx-bip.service"
NATT_SVC="xfrm-natt.service"
BACKHAUL_SVC="backhaul-tunnel.service"
FRP_SVC="frp-tunnel.service"

# MTU/MSS are fixed per underlay IP version and NEVER change with protocol,
# profile or core, so they are always identical on Iran and Kharej. They only
# apply to GRE/GRETAP/IPIP link types (Direct mode has no extra header).
MSS_VAL="1240"
MTU_VAL_V4="1400"
MTU_VAL_V6="1360"
MTU_VAL="$MTU_VAL_V4"

# local tunnel IP pairs (9 presets + Custom IPv4 pair) - unused in Direct mode
IPSET_IR=("10.0.0.1"  "203.0.113.10"  "172.16.1.1"  "192.168.88.1"  "192.168.100.1"  "10.10.10.1"  "172.20.20.1"  "198.18.0.1"  "10.200.200.1")
IPSET_KH=("10.0.0.2"  "203.0.113.20"  "172.16.1.2"  "192.168.88.2"  "192.168.100.2"  "10.10.10.2"  "172.20.20.2"  "198.18.0.2"  "10.200.200.2")
IPSET_PFX=("30"       "27"            "30"          "30"            "30"             "30"          "30"           "30"          "30")

# tunnel cores
CORES=(backhaul frp)
CORE_DESCS=(
    "Backhaul (v0.7.2-enhanced3) - 16 protocols incl. tls/tlsmux/quic/kcp/h2/h2c/tspu/tcp-xfrm-nat/tun-ipx-bip (recommended)"
    "FRP v$FRP_VERSION (anti-DPI) - fast reverse proxy + tls-frag/stealth/wss-stealth/obfs-kcp/quic-h3/tcp-xfrm-nat/tun-ipx-bip"
)

# Backhaul transports (v0.7.2-enhanced3: 7 legacy + 7 new + kernel tcp-xfrm-nat + tun-ipx-bip)
BACKHAUL_PROTOS=(tcp tcpmux udp ws wsmux wss wssmux tls tlsmux quic kcp h2 h2c tspu tcp-xfrm-nat tun-ipx-bip)
BACKHAUL_PROTO_DESCS=(
    "plain TCP: lowest overhead, fastest in most cases (recommended)"
    "TCP + multiplexing: many small connections over few sockets"
    "UDP transport: forwards UDP ports only (games, VoIP, DNS, WireGuard...)"
    "WebSocket over TCP"
    "WebSocket + multiplexing (optional ws_framed for CDN/Nginx)"
    "WebSocket + TLS (a self-signed certificate is generated on the Iran server)"
    "WebSocket + TLS + multiplexing (optional ws_framed for CDN/Nginx)"
    "[NEW] Direct TCP + TLS 1.2/1.3 (low overhead, optional accept_udp)"
    "[NEW] Direct TCP + TLS 1.2/1.3 + SMUX v2 multiplexing"
    "[NEW] QUIC (TLS 1.3 over UDP, zero HoL blocking, fast)"
    "[NEW] KCP ARQ over UDP + SMUX v2 (FEC/crypt, best for packet loss)"
    "[NEW] HTTP/2 over TLS streaming (CDN / proxy friendly)"
    "[NEW] HTTP/2 cleartext (behind TLS-terminating proxy)"
    "[NEW] Anti-TSPU 2026 (TLS + Fake TTL 3 + MultiSplit + Disorder)"
    "[XFRM] TCP + Linux kernel XFRM (IPsec ESP AES-256-GCM) + NAT-T (UDP encap) / NAT safe"
    "[IPX] TUN + IPX + BIP (IPv4 proto 58/0x3A, RawSocket IP_HDRINCL, sendmmsg, AF_PACKET+BPF, crypto, health)"
)

# FRP transports (legacy + custom anti-DPI v0.61.1 transports + kernel tcp-xfrm-nat + tun-ipx-bip)
FRP_PROTOS=(tcp kcp quic websocket wss tls-frag stealth wss-stealth obfs-kcp quic-h3 quic-h3-obfs tcp-xfrm-nat tun-ipx-bip)
FRP_PROTO_DESCS=(
    "plain TCP: lowest overhead, fastest in most cases (TLS is on by default)"
    "KCP: tuned low-latency UDP, good on lossy links"
    "QUIC: tuned high-BDP UDP (alpn: frp), multiplexed"
    "WebSocket: legacy /~!frp HTTP(S)-looking transport"
    "WebSocket + explicit TLS (wss, legacy /~!frp)"
    "[Anti-DPI] TLS ClientHello/SNI fragmentation, no 0x17 byte, full line speed"
    "[Anti-DPI] Stealth TCP: X25519 + XChaCha20-Poly1305 random noise + nginx decoy (recommended)"
    "[Anti-DPI] WSS Stealth: TLS-frag + custom wsPath/Host + HMAC header + decoy web page"
    "[Anti-DPI] Obfs KCP: XChaCha20-Poly1305 encrypted & padded low-latency UDP (lossy links)"
    "[Anti-DPI] QUIC-H3: high-BDP UDP with HTTP/3 ('h3') ALPN mimicry"
    "[Anti-DPI] QUIC-H3 Obfs: QUIC-H3 wrapped in XChaCha20-Poly1305 UDP masking"
    "[XFRM] TCP + Linux kernel XFRM (IPsec ESP AES-256-GCM) + NAT-T (UDP encap) / NAT safe"
    "[IPX] TUN + IPX + BIP (IPv4 proto 58/0x3A, RawSocket IP_HDRINCL, sendmmsg, AF_PACKET+BPF, crypto, health)"
)

# connection profiles (must be the same on both servers, same menu for either core)
PROFILES=(gaming fast balance turbo default)
PROFILE_DESCS=(
    "lowest ping/jitter: fast heartbeat, instant reconnect, small buffers"
    "very high speed, still low latency/jitter, light overhead (recommended)"
    "general purpose default - good all-round choice for everyday use"
    "max throughput for downloads/transfers: big buffers, more pooled connections"
    "no profile / no tuning changes - run core directly with its own built-in defaults"
)

# tunnel link types
LINK_TYPES=(gre gretap ipip icmp direct)
LINK_TYPE_DESCS=(
    "GRE     - layer-3 point-to-point (IP proto 47), lowest GRE overhead"
    "GRETAP  - layer-2 Ethernet over GRE (IP proto 47, what older versions used)"
    "IPIP    - layer-3 IP-in-IP (IP proto 4, lowest tunnel header overhead)"
    "ICMP    - layer-3 TUN over ICMP/ICMPv6 Echo (proto 1/58, needs python3 + /dev/net/tun)"
    "Direct  - no GRE/GRETAP/IPIP/ICMP: the core connects straight over the public IP (best with IPv6, skips the tunnel IP pair)"
)

# ------------------------------------------------------------------------------
# small helpers
# ------------------------------------------------------------------------------
info() { echo -e "${CYAN}[*] $*${NC}"; }
ok()   { echo -e "${GREEN}[+] $*${NC}"; }
warn() { echo -e "${YELLOW}[!] $*${NC}"; }
err()  { echo -e "${RED}[x] $*${NC}"; }
res()  { # res ok|bad|warn "message"
    case $1 in
        ok)  echo -e "  ${GREEN}[PASS]${NC} $2" ;;
        bad) echo -e "  ${RED}[FAIL]${NC} $2" ;;
        *)   echo -e "  ${YELLOW}[WARN]${NC} $2" ;;
    esac
}
pause() { read -r -p "Press Enter to continue..." _ || exit 0; }

if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}[ERROR] This script must be run as root!${NC}"
    exit 1
fi
if (( BASH_VERSINFO[0] < 4 )); then
    echo -e "${RED}[ERROR] bash >= 4 is required.${NC}"
    exit 1
fi

ask() { # ask VAR "prompt" ["default"]
    local __var=$1 __prompt=$2 __def=${3:-} __ans
    if [[ -n $__def ]]; then
        read -r -p "$__prompt [$__def]: " __ans || { echo; exit 1; }
        __ans=${__ans:-$__def}
    else
        read -r -p "$__prompt: " __ans || { echo; exit 1; }
    fi
    __ans=${__ans#"${__ans%%[![:space:]]*}"}
    __ans=${__ans%"${__ans##*[![:space:]]}"}
    printf -v "$__var" '%s' "$__ans"
}

ask_valid() { # ask_valid VAR "prompt" "default" validator "error message"
    local __v
    while true; do
        ask __v "$2" "${3:-}"
        if "$4" "$__v"; then
            printf -v "$1" '%s' "$__v"
            return 0
        fi
        err "$5"
    done
}

ask_yn() { # ask_yn "question" default(y|n)  -> exit status 0 = yes
    local def=${2:-n} a hint="y/N"
    [[ $def == y ]] && hint="Y/n"
    read -r -p "$1 [$hint]: " a || exit 1
    a=${a:-$def}
    [[ $a =~ ^[Yy] ]]
}

valid_ipv4() {
    local o
    [[ $1 =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    for o in "${BASH_REMATCH[@]:1}"; do
        (( 10#$o <= 255 )) || return 1
    done
    return 0
}

valid_ipv6() {
    local ip=$1
    [[ $ip == *:* ]] || return 1
    [[ $ip =~ ^[0-9A-Fa-f:]+$ ]] || return 1
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import ipaddress,sys
try:
    ipaddress.IPv6Address(sys.argv[1])
except Exception:
    sys.exit(1)' "$ip" 2>/dev/null
        return $?
    fi
    (( $(grep -o "::" <<< "$ip" | wc -l) <= 1 )) || return 1
    local -a groups=()
    local g
    IFS=':' read -ra groups <<< "${ip//::/: :}"
    (( ${#groups[@]} <= 8 )) || return 1
    for g in "${groups[@]}"; do
        [[ -z $g || $g == " " ]] && continue
        [[ $g =~ ^[0-9A-Fa-f]{1,4}$ ]] || return 1
    done
    return 0
}

# Canonicalize IPv6 addresses to compressed lowercase (RFC 5952) so comparisons
# against kernel/ss/ip/ip6tables output always match. IPv4 is returned as-is.
canon_ip() {
    local ip=$1
    if [[ $ip == *:* ]]; then
        if command -v python3 >/dev/null 2>&1; then
            python3 -c 'import ipaddress,sys; print(ipaddress.IPv6Address(sys.argv[1]).compressed)' "$ip" 2>/dev/null || echo "${ip,,}"
        else
            echo "${ip,,}"
        fi
    else
        echo "$ip"
    fi
}

valid_port()      { [[ $1 =~ ^[0-9]{1,5}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }
valid_pfx4()      { [[ $1 =~ ^[0-9]{1,2}$ ]] && (( 10#$1 >= 8 && 10#$1 <= 30 )); }
valid_token()     { [[ $1 =~ ^[A-Za-z0-9._~@%+=-]{1,64}$ ]]; }
valid_opt_token() { [[ -z $1 || $1 =~ ^[A-Za-z0-9._~@%+=-]{1,64}$ ]]; }
valid_ws_path()   { [[ $1 =~ ^/[A-Za-z0-9._~/-]{0,120}$ ]]; }
valid_opt_host()       { [[ -z $1 || $1 =~ ^[A-Za-z0-9.-]{1,120}$ ]]; }
valid_opt_ip_or_host() { [[ -z $1 ]] || valid_ipv4 "$1" || valid_ipv6 "$1" || [[ $1 =~ ^[A-Za-z0-9.-]{1,120}$ ]]; }
valid_split_pos()      { [[ $1 =~ ^[0-9A-Za-z,_-]{1,64}$ ]]; }
valid_kcp_shards()     { [[ $1 =~ ^[0-9]{1,3}$ ]] && (( 10#$1 >= 0 && 10#$1 <= 255 )); }
valid_kcp_mtu()        { [[ $1 =~ ^[0-9]{3,4}$ ]] && (( 10#$1 >= 576 && 10#$1 <= 1500 )); }
valid_quic_ka()        { [[ $1 =~ ^[0-9]{1,3}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 120 )); }
valid_quic_idle()      { [[ $1 =~ ^[0-9]{1,3}$ ]] && (( 10#$1 >= 5 && 10#$1 <= 300 )); }
valid_tspu_ttl()       { [[ $1 =~ ^[0-9]{1,2}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 64 )); }
valid_tspu_count()     { [[ $1 =~ ^[0-9]{1}$ ]]   && (( 10#$1 >= 0 && 10#$1 <= 5 )); }
valid_tspu_delay()     { [[ $1 =~ ^[0-9]{1,2}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 50 )); }
valid_bh_pool()        { [[ $1 =~ ^[0-9]{1,2}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 64 )); }
valid_opt_bh_pool()    { [[ -z $1 ]] || valid_bh_pool "$1"; }
valid_bench_mb()       { [[ $1 =~ ^[0-9]{1,3}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 200 )); }
valid_bench_pings()    { [[ $1 =~ ^[0-9]{1,2}$ ]] && (( 10#$1 >= 3 && 10#$1 <= 50 )); }
valid_bench_secs()     { [[ $1 =~ ^[0-9]+(\.[0-9]+)?$ ]] && python3 -c 'import sys; v=float(sys.argv[1]); sys.exit(0 if 1.0 <= v <= 15.0 else 1)' "$1" 2>/dev/null; }
valid_ip_proto()       { [[ $1 =~ ^[0-9]{1,3}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 254 )); }
valid_ip_ttl()         { [[ $1 =~ ^[0-9]{1,3}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 255 )); }
valid_ipx_batch()      { [[ $1 =~ ^[0-9]{1,2}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 64 )); }
strip_brackets()       { local s=${1//[[:space:]]/}; s=${s//\[/}; s=${s//\]/}; echo "$s"; }
MENU_MAX=1
valid_menu()      { [[ $1 =~ ^[0-9]{1,2}$ ]] && (( 10#$1 >= 1 && 10#$1 <= MENU_MAX )); }

strip_ansi() { sed 's/\x1b\[[0-9;]*[A-Za-z]//g'; }

# array contains helper
in_array() {
    local needle=$1 item
    shift
    for item in "$@"; do
        [[ $item == "$needle" ]] && return 0
    done
    return 1
}

# load last benchmark recommendation (read-only, never touches tunnel.conf)
load_last_bench() {
    BENCH_BEST_CORE=""
    BENCH_BEST_PROTO=""
    BENCH_BEST_SCORE=""
    BENCH_BEST_PING=""
    BENCH_BEST_JITTER=""
    BENCH_BEST_DL=""
    BENCH_BEST_UL=""
    BENCH_BEST_LINK=""
    BENCH_BEST_DATE=""
    [[ -f $LAST_BENCH_FILE ]] || return 1
    # shellcheck disable=SC1090
    source "$LAST_BENCH_FILE" 2>/dev/null || return 1
    in_array "${BENCH_BEST_CORE:-}" "${CORES[@]}" || return 1
    if [[ $BENCH_BEST_CORE == frp ]]; then
        in_array "${BENCH_BEST_PROTO:-}" "${FRP_PROTOS[@]}" || return 1
    else
        in_array "${BENCH_BEST_PROTO:-}" "${BACKHAUL_PROTOS[@]}" || return 1
    fi
    return 0
}

# Is IPv6 enabled in the kernel on this machine?
has_ipv6() {
    [[ -f /proc/net/if_inet6 ]] && [[ $(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null) != 1 ]]
}

# detect this host's own outbound address for the chosen underlay IP version
detect_ip() {
    local ip=""
    if [[ ${IP_VER:-4} == 6 ]]; then
        ip=$(ip -6 route get 2606:4700:4700::1111 2>/dev/null | sed -n 's/.* src \([0-9A-Fa-f:]*\).*/\1/p' | head -n1)
        [[ -z $ip || $ip == fe80:* ]] && ip=$(ip -6 route get 2001:4860:4860::8888 2>/dev/null | sed -n 's/.* src \([0-9A-Fa-f:]*\).*/\1/p' | head -n1)
        [[ -z $ip || $ip == fe80:* ]] && ip=$(ip -6 -o addr show scope global 2>/dev/null | awk '!/temporary|deprecated/{split($4,a,"/"); print a[1]; exit}')
        [[ -n $ip ]] && canon_ip "$ip"
    else
        ip=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1)
        [[ -z $ip ]] && ip=$(ip -4 route get 8.8.8.8 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1)
        echo "$ip"
    fi
}

# bracket an address for a "host:port" string, only if it's IPv6 (contains ':').
bracket_addr() { [[ $1 == *:* ]] && echo "[$1]" || echo "$1"; }

# ping a peer with the right address family
ping_peer() { # target [extra ping args...]
    local tgt=$1
    shift
    local -a fam=(-4)
    [[ $tgt == *:* ]] && fam=(-6)
    ping "${fam[@]}" "$@" "$tgt"
}

# is the control-channel wire protocol UDP-based for the chosen core?
ctrl_proto_is_udp() {
    if [[ $CORE == frp ]]; then
        [[ $PROTO == kcp || $PROTO == quic || $PROTO == obfs-kcp || $PROTO == quic-h3 || $PROTO == quic-h3-obfs ]]
    else
        [[ $PROTO == udp || $PROTO == quic || $PROTO == kcp ]]
    fi
}

# Backhaul transport capability helpers
bh_is_udp_tunnel() {
    [[ $CORE == backhaul && ( $PROTO == quic || $PROTO == kcp ) ]]
}

bh_uses_both_ctrl() {
    # Backhaul 'udp' runs its control channel on TCP CTRL_PORT and data on UDP CTRL_PORT.
    [[ $CORE == backhaul && $PROTO == udp ]]
}

bh_is_mux() {
    [[ $CORE == backhaul && ( $PROTO == tcpmux || $PROTO == tlsmux || $PROTO == wsmux || $PROTO == wssmux || $PROTO == kcp ) ]]
}

bh_needs_tls_cert() {
    [[ $CORE == backhaul && ( $PROTO == wss || $PROTO == wssmux || $PROTO == tls || $PROTO == tlsmux || $PROTO == tspu || $PROTO == quic || $PROTO == h2 ) ]]
}

bh_uses_ws() {
    [[ $CORE == backhaul && ( $PROTO == ws || $PROTO == wss || $PROTO == wsmux || $PROTO == wssmux ) ]]
}

bh_supports_edge_ip() {
    [[ $CORE == backhaul && ( $PROTO == ws || $PROTO == wss || $PROTO == wsmux || $PROTO == wssmux || $PROTO == h2 || $PROTO == h2c ) ]]
}

bh_supports_sni() {
    [[ $CORE == backhaul && ( $PROTO == wss || $PROTO == wssmux || $PROTO == tls || $PROTO == tlsmux || $PROTO == tspu || $PROTO == quic || $PROTO == h2 ) ]]
}

bh_supports_accept_udp() {
    [[ $CORE == backhaul && ( $PROTO == tcp || $PROTO == tcp-xfrm-nat || $PROTO == tun-ipx-bip || $PROTO == tls || $PROTO == tspu ) ]]
}

bh_supports_allow_any_ip() {
    [[ $CORE == backhaul && ( $PROTO == tcp || $PROTO == tcp-xfrm-nat || $PROTO == tun-ipx-bip || $PROTO == tcpmux || $PROTO == tls || $PROTO == tlsmux || $PROTO == tspu ) ]]
}

uses_xfrm_nat() {
    [[ $PROTO == tcp-xfrm-nat ]]
}

uses_ipx_bip() {
    [[ $PROTO == tun-ipx-bip ]]
}

ctrl_bind_ip() {
    if uses_ipx_bip; then
        echo "${IPX_IR_IP:-10.201.0.1}"
    else
        echo "${TUN_IR_IP:-}"
    fi
}

ctrl_peer_ip() {
    if uses_ipx_bip; then
        if [[ $ROLE == iran ]]; then
            echo "${IPX_KH_IP:-10.201.0.2}"
        else
            echo "${IPX_IR_IP:-10.201.0.1}"
        fi
    else
        echo "${PEER_IP:-}"
    fi
}

# does this FRP protocol run its main listener on a dedicated TCP bind port
# (meaning frps's default bindPort must sit on a separate unused aux port)?
frp_uses_dedicated_tcp_port() {
    [[ $CORE == frp && ( $PROTO == stealth || $PROTO == wss-stealth ) ]]
}

# does this FRP protocol use obfsKey?
frp_uses_obfs_key() {
    [[ $CORE == frp && ( $PROTO == stealth || $PROTO == wss-stealth || $PROTO == obfs-kcp || $PROTO == quic-h3-obfs ) ]]
}

# does this FRP protocol use TLS fragmentation + custom SNI?
frp_uses_tls_frag() {
    [[ $CORE == frp && ( $PROTO == tls-frag || $PROTO == wss-stealth ) ]]
}

# does this FRP protocol use KCP mode tuning?
frp_uses_kcp() {
    [[ $CORE == frp && ( $PROTO == kcp || $PROTO == obfs-kcp ) ]]
}

# the transport.protocol value written into frpc's TOML
frp_client_protocol() {
    case $PROTO in
        quic-h3-obfs) echo "quic-h3" ;;
        tcp-xfrm-nat) echo "tcp" ;;
        tun-ipx-bip)  echo "tcp" ;;
        *)            echo "$PROTO" ;;
    esac
}

# parse_ports "1080, 443, 8443=443" -> PORT_MAP=("1080=1080" "443=443" "8443=443")
parse_ports() {
    local raw=${1//[[:space:]]/} entry pub tgt
    local -a entries=()
    local -A seen=()
    PORT_MAP=()
    [[ -n $raw ]] || return 1
    IFS=',' read -ra entries <<< "$raw"
    for entry in "${entries[@]}"; do
        [[ -z $entry ]] && continue
        if [[ $entry == *=* ]]; then
            pub=${entry%%=*}
            tgt=${entry#*=}
        else
            pub=$entry
            tgt=$entry
        fi
        if ! valid_port "$pub" || ! valid_port "$tgt"; then
            err "Invalid port entry: '$entry' (ranges are not supported)"
            return 1
        fi
        pub=$((10#$pub))
        tgt=$((10#$tgt))
        if [[ -n ${seen[$pub]:-} ]]; then
            warn "Duplicate public port $pub ignored."
            continue
        fi
        seen[$pub]=1
        PORT_MAP+=("$pub=$tgt")
    done
    (( ${#PORT_MAP[@]} > 0 ))
}

# listeners that would clash with a core binding a port, ignoring our own tunnel
# processes. scope=any (default for dual-stack wildcard forwarded ports) flags
# any listener on that port; scope=bind checks wildcard or TUN_IR_IP.
listener_conflicts() { # proto port [any|bind]
    local flags="-ltnpH" scope=${3:-bind}
    [[ $1 == udp ]] && flags="-lunpH"
    local laddr proc tun_ir_br host bind_ip
    bind_ip=$(ctrl_bind_ip)
    tun_ir_br=$(bracket_addr "$bind_ip")
    ss $flags "sport = :$2" 2>/dev/null | while read -r _ _ _ laddr _ proc; do
        host=${laddr%:*}
        if [[ $scope != any ]]; then
            case $host in
                "*"|0.0.0.0|"[::]"|"::"|"$bind_ip"|"$tun_ir_br") ;;
                *) continue ;;
            esac
        fi
        case $proc in
            *'"backhaul-gretap"'*|*'"frps-gretap"'*|*'"frpc-gretap"'*|*'"frps-core"'*|*'"frpc-core"'*) continue ;;
        esac
        echo "$laddr ${proc:-unknown-process}"
    done
}

# conflicts on the control port, depending on the chosen core/protocol.
# Note: FRP UDP modes and Backhaul 'udp' both use TCP + UDP on CTRL_PORT.
ctrl_conflicts() {
    {
        if { [[ $CORE == frp ]] && ctrl_proto_is_udp; } || bh_uses_both_ctrl; then
            listener_conflicts tcp "$CTRL_PORT" bind | sed 's/^/tcp: /'
            listener_conflicts udp "$CTRL_PORT" bind | sed 's/^/udp: /'
        elif ctrl_proto_is_udp; then
            listener_conflicts udp "$CTRL_PORT" bind | sed 's/^/udp: /'
        else
            listener_conflicts tcp "$CTRL_PORT" bind | sed 's/^/tcp: /'
        fi
    } | sed '/^$/d'
}

pick_free_port() { # [space-separated excluded ports] [preferred start port]
    local excl=" ${1:-} " start=${2:-} i p
    if [[ -n $start ]] && valid_port "$start"; then
        for p in $(seq "$start" $(( start + 100 < 65000 ? start + 100 : 65000 ))); do
            [[ $excl == *" $p "* ]] && continue
            [[ -z $(ss -H -ltn "sport = :$p" 2>/dev/null) && -z $(ss -H -lun "sport = :$p" 2>/dev/null) ]] && { echo "$p"; return; }
        done
    fi
    for i in $(seq 1 100); do
        p=$(( (RANDOM % 20000) + 20000 ))
        [[ $excl == *" $p "* ]] && continue
        [[ -z $(ss -H -ltn "sport = :$p" 2>/dev/null) && -z $(ss -H -lun "sport = :$p" 2>/dev/null) ]] && { echo "$p"; return; }
    done
    echo 28080
}

ensure_frp_aux_port() {
    if ! frp_uses_dedicated_tcp_port || [[ $ROLE != iran ]]; then
        FRP_AUX_PORT=""
        return 0
    fi
    local excl="$CTRL_PORT" m pub
    for m in ${PORTS:-}; do
        pub=${m%%=*}
        excl+=" $pub"
    done
    if [[ -n ${FRP_AUX_PORT:-} ]] && valid_port "$FRP_AUX_PORT" && [[ " $excl " != *" $FRP_AUX_PORT "* ]]; then
        if [[ -z $(listener_conflicts tcp "$FRP_AUX_PORT" bind) ]]; then
            return 0
        fi
    fi
    FRP_AUX_PORT=$(pick_free_port "$excl")
}

# ------------------------------------------------------------------------------
# derived settings (single source of truth = tunnel.conf)
# ------------------------------------------------------------------------------
set_link_vars() {
    IP_VER=${IP_VER:-4}
    if [[ $IP_VER == 6 ]]; then
        MTU_VAL="$MTU_VAL_V6"
    else
        MTU_VAL="$MTU_VAL_V4"
    fi
    case ${LINK_TYPE:-gretap} in
        gre)    LINK_TYPE=gre;    IFACE="gretun1" ;;
        ipip)   LINK_TYPE=ipip;   IFACE="ipip1" ;;
        icmp)   LINK_TYPE=icmp;   IFACE="icmp1" ;;
        direct) LINK_TYPE=direct; IFACE="" ;;
        *)      LINK_TYPE=gretap; IFACE="gretap1" ;;
    esac
    if [[ $LINK_TYPE == direct ]]; then
        LINK_LABEL="Direct (no GRE/GRETAP/IPIP/ICMP, native IPv$IP_VER)"
    elif [[ $IP_VER == 6 ]]; then
        case $LINK_TYPE in
            gre)  LINK_LABEL="GRE over IPv6 (layer 3)" ;;
            ipip) LINK_LABEL="IPIP (ipip6) over IPv6 (layer 3)" ;;
            icmp) LINK_LABEL="ICMPv6 tunnel (layer 3 TUN)" ;;
            *)    LINK_LABEL="GRETAP over IPv6 (layer 2)" ;;
        esac
    else
        case $LINK_TYPE in
            gre)  LINK_LABEL="GRE (layer 3)" ;;
            ipip) LINK_LABEL="IPIP (layer 3)" ;;
            icmp) LINK_LABEL="ICMP tunnel (layer 3 TUN)" ;;
            *)    LINK_LABEL="GRETAP (layer 2)" ;;
        esac
    fi
    if has_ipv6; then
        FWD_BIND_IP="::"
    else
        FWD_BIND_IP="0.0.0.0"
    fi
}

set_core_vars() {
    case ${CORE:-backhaul} in
        frp)
            CORE=frp
            CORE_NAME="FRP"
            CORE_SVC=$FRP_SVC
            LOG_OK_RE='login to server success|start proxy success'
            LOG_ERR_RE='\[(W|E)\]'
            CORE_TAR_NAME=$([[ $ROLE == iran ]] && echo "frps" || echo "frpc")
            CORE_BIN=$([[ $ROLE == iran ]] && echo "$FRPS_BIN" || echo "$FRPC_BIN")
            CORE_PROC=$(basename "$CORE_BIN")
            CORE_CONF="$CONFIG_DIR/frp.toml"
            ;;
        *)
            CORE=backhaul
            CORE_NAME="Backhaul"
            CORE_SVC=$BACKHAUL_SVC
            LOG_OK_RE='channel established|connected successfully|tunnel established'
            LOG_ERR_RE='(\[(ERROR|WARNING|ERR|WARN)\]|level=(error|warn))'
            CORE_BIN=$BACKHAUL_BIN
            CORE_TAR_NAME="backhaul"
            CORE_CONF="$CONFIG_DIR/config.toml"
            CORE_PROC="backhaul-gretap"
            ;;
    esac
}

set_role_ips() {
    if [[ $ROLE == iran ]]; then
        SELF_IP=$TUN_IR_IP
        PEER_IP=$TUN_KH_IP
    else
        SELF_IP=$TUN_KH_IP
        PEER_IP=$TUN_IR_IP
    fi
}

# which transport protocols of the forwarded ports are used (firewall)
set_fwd_flags() {
    FWD_TCP=1
    FWD_UDP=${ACCEPT_UDP:-0}
    if [[ $CORE != frp && $PROTO == udp ]]; then
        FWD_TCP=0
        FWD_UDP=1
    fi
}

# connection profile -> tuning knobs for whichever core is active.
# `default` leaves all tuning knobs empty so the core runs directly with its own built-in defaults.
set_profile_vars() {
    case ${PROFILE:-balance} in
        default)
            PROFILE=default;  PROFILE_LABEL="Default (no profile changes, core built-in defaults)"
            KEEPALIVE=""; HEARTBEAT=""; CHANNEL_SIZE=""
            MUX_CON="";  MUX_FRAMESIZE=""; MUX_RECVBUF=""; MUX_STREAMBUF=""
            POOL_COUNT=""; AGGRESSIVE_POOL=""; DIAL_TIMEOUT=""; RETRY_INTERVAL=""
            FRP_HB_INTERVAL=""; FRP_HB_TIMEOUT=""; FRP_POOL_COUNT=""; FRP_TCP_MUX=""
            ;;
        gaming)
            PROFILE=gaming;   PROFILE_LABEL="Gaming (lowest ping/jitter)"
            KEEPALIVE=20; HEARTBEAT=15; CHANNEL_SIZE=1024
            MUX_CON=4;  MUX_FRAMESIZE=16384; MUX_RECVBUF=2097152; MUX_STREAMBUF=32768
            POOL_COUNT=4;  AGGRESSIVE_POOL=false; DIAL_TIMEOUT=5;  RETRY_INTERVAL=1
            FRP_HB_INTERVAL=5;  FRP_HB_TIMEOUT=15; FRP_POOL_COUNT=4;  FRP_TCP_MUX=false
            ;;
        fast)
            PROFILE=fast;     PROFILE_LABEL="Fast (max speed, low latency)"
            KEEPALIVE=40; HEARTBEAT=25; CHANNEL_SIZE=2048
            MUX_CON=8;  MUX_FRAMESIZE=32768; MUX_RECVBUF=4194304; MUX_STREAMBUF=65536
            POOL_COUNT=8;  AGGRESSIVE_POOL=false; DIAL_TIMEOUT=8;  RETRY_INTERVAL=2
            FRP_HB_INTERVAL=10; FRP_HB_TIMEOUT=30; FRP_POOL_COUNT=8;  FRP_TCP_MUX=true
            ;;
        turbo)
            PROFILE=turbo;    PROFILE_LABEL="Turbo (max throughput)"
            KEEPALIVE=90; HEARTBEAT=60; CHANNEL_SIZE=8192
            MUX_CON=16; MUX_FRAMESIZE=65536; MUX_RECVBUF=8388608; MUX_STREAMBUF=131072
            POOL_COUNT=16; AGGRESSIVE_POOL=true;  DIAL_TIMEOUT=15; RETRY_INTERVAL=5
            FRP_HB_INTERVAL=30; FRP_HB_TIMEOUT=90; FRP_POOL_COUNT=16; FRP_TCP_MUX=true
            ;;
        *)
            PROFILE=balance;  PROFILE_LABEL="Balance (general purpose)"
            KEEPALIVE=75; HEARTBEAT=40; CHANNEL_SIZE=2048
            MUX_CON=8;  MUX_FRAMESIZE=32768; MUX_RECVBUF=4194304; MUX_STREAMBUF=65536
            POOL_COUNT=8;  AGGRESSIVE_POOL=false; DIAL_TIMEOUT=10; RETRY_INTERVAL=3
            FRP_HB_INTERVAL=30; FRP_HB_TIMEOUT=90; FRP_POOL_COUNT=8;  FRP_TCP_MUX=false
            ;;
    esac
}

save_conf() {
    set_fwd_flags
    mkdir -p "$CONFIG_DIR"
    install -m 600 /dev/null "$CONF_FILE"
    {
        echo "# generated by gre-tunnel-manager v$VERSION - edit via the menu"
        printf 'ROLE=%q\n'           "$ROLE"
        printf 'CORE=%q\n'           "$CORE"
        printf 'PROFILE=%q\n'        "${PROFILE:-balance}"
        printf 'IP_VER=%q\n'         "${IP_VER:-4}"
        printf 'LINK_TYPE=%q\n'      "$LINK_TYPE"
        printf 'IFACE=%q\n'          "$IFACE"
        printf 'LOCAL_IP=%q\n'       "$LOCAL_IP"
        printf 'REMOTE_IP=%q\n'      "$REMOTE_IP"
        printf 'TUN_IR_IP=%q\n'      "$TUN_IR_IP"
        printf 'TUN_KH_IP=%q\n'      "$TUN_KH_IP"
        printf 'PFX=%q\n'            "${PFX:-}"
        printf 'SELF_IP=%q\n'        "$SELF_IP"
        printf 'PEER_IP=%q\n'        "$PEER_IP"
        printf 'FWD_BIND_IP=%q\n'    "${FWD_BIND_IP:-::}"
        printf 'CTRL_PORT=%q\n'      "$CTRL_PORT"
        printf 'FRP_AUX_PORT=%q\n'   "${FRP_AUX_PORT:-}"
        printf 'TOKEN=%q\n'          "$TOKEN"
        printf 'PROTO=%q\n'          "$PROTO"
        printf 'ACCEPT_UDP=%q\n'     "${ACCEPT_UDP:-0}"
        printf 'FWD_TCP=%q\n'        "$FWD_TCP"
        printf 'FWD_UDP=%q\n'        "$FWD_UDP"
        printf 'PORTS=%q\n'          "${PORTS:-}"
        printf 'MSS_VAL=%q\n'        "$MSS_VAL"
        printf 'MTU_VAL=%q\n'        "$MTU_VAL"
        printf 'CORE_BIN=%q\n'       "$CORE_BIN"
        printf 'CORE_CONF=%q\n'      "$CORE_CONF"
        printf 'TLS_CERT=%q\n'       "$TLS_CERT"
        printf 'TLS_KEY=%q\n'        "$TLS_KEY"
        printf 'OBFS_KEY=%q\n'       "${OBFS_KEY:-}"
        printf 'WS_PATH=%q\n'        "${WS_PATH:-/ws}"
        printf 'WS_HOST=%q\n'        "${WS_HOST:-}"
        printf 'TLS_SNI=%q\n'        "${TLS_SNI:-}"
        printf 'KCP_MODE=%q\n'       "${KCP_MODE:-fast}"
        printf 'TLS_FRAG_MIN=%q\n'   "${TLS_FRAG_MIN:-24}"
        printf 'TLS_FRAG_MAX=%q\n'   "${TLS_FRAG_MAX:-64}"
        printf 'TLS_FRAG_DELAY=%q\n' "${TLS_FRAG_DELAY:-8}"
        printf 'STEALTH_PAD_MAX=%q\n' "${STEALTH_PAD_MAX:-64}"
        printf 'FRP_HB_INTERVAL=%q\n' "${FRP_HB_INTERVAL:-}"
        printf 'FRP_HB_TIMEOUT=%q\n'  "${FRP_HB_TIMEOUT:-}"
        printf 'FRP_POOL_COUNT=%q\n'  "${FRP_POOL_COUNT:-}"
        printf 'FRP_TCP_MUX=%q\n'     "${FRP_TCP_MUX:-}"
        printf 'BH_WS_FRAMED=%q\n'         "${BH_WS_FRAMED:-0}"
        printf 'BH_EDGE_IP=%q\n'           "${BH_EDGE_IP:-}"
        printf 'BH_ALLOW_ANY_IP=%q\n'      "${BH_ALLOW_ANY_IP:-0}"
        printf 'BH_MUX_VERSION=%q\n'       "${BH_MUX_VERSION:-}"
        printf 'BH_CONN_POOL=%q\n'         "${BH_CONN_POOL:-}"
        printf 'BH_KCP_CRYPT=%q\n'         "${BH_KCP_CRYPT:-aes-128}"
        printf 'BH_KCP_DATA_SHARDS=%q\n'   "${BH_KCP_DATA_SHARDS:-0}"
        printf 'BH_KCP_PARITY_SHARDS=%q\n' "${BH_KCP_PARITY_SHARDS:-0}"
        printf 'BH_KCP_MTU=%q\n'           "${BH_KCP_MTU:-1350}"
        printf 'BH_QUIC_KEEPALIVE=%q\n'    "${BH_QUIC_KEEPALIVE:-10}"
        printf 'BH_QUIC_MAX_IDLE=%q\n'     "${BH_QUIC_MAX_IDLE:-30}"
        printf 'TSPU_FAKE_TTL=%q\n'        "${TSPU_FAKE_TTL:-3}"
        printf 'TSPU_FAKE_SNI=%q\n'        "${TSPU_FAKE_SNI:-www.google.com}"
        printf 'TSPU_FAKE_COUNT=%q\n'      "${TSPU_FAKE_COUNT:-1}"
        printf 'TSPU_MULTISPLIT=%q\n'      "${TSPU_MULTISPLIT:-1}"
        printf 'TSPU_DISORDER=%q\n'        "${TSPU_DISORDER:-1}"
        printf 'TSPU_SPLIT_POS=%q\n'       "${TSPU_SPLIT_POS:-1,5,midsni}"
        printf 'TSPU_DISORDER_DELAY_MS=%q\n' "${TSPU_DISORDER_DELAY_MS:-2}"
        printf 'XFRM_KEY=%q\n'             "${XFRM_KEY:-}"
        printf 'XFRM_NATT=%q\n'            "${XFRM_NATT:-1}"
        printf 'XFRM_NATT_PORT=%q\n'       "${XFRM_NATT_PORT:-4500}"
        printf 'ICMP_MODE=%q\n'            "${ICMP_MODE:-client-server}"
        printf 'ICMP_KEY=%q\n'             "${ICMP_KEY:-}"
        printf 'BIP_PROTO=%q\n'            "${BIP_PROTO:-58}"
        printf 'IPX_TTL=%q\n'              "${IPX_TTL:-64}"
        printf 'IPX_CRYPTO=%q\n'           "${IPX_CRYPTO:-1}"
        printf 'IPX_KEY=%q\n'              "${IPX_KEY:-}"
        printf 'IPX_BATCH=%q\n'            "${IPX_BATCH:-16}"
        printf 'IPX_IR_IP=%q\n'            "${IPX_IR_IP:-10.201.0.1}"
        printf 'IPX_KH_IP=%q\n'            "${IPX_KH_IP:-10.201.0.2}"
        printf 'IPX_PFX=%q\n'              "${IPX_PFX:-30}"
    } > "$CONF_FILE"
}

load_conf() {
    [[ -f $CONF_FILE ]] || return 1
    # shellcheck disable=SC1090
    source "$CONF_FILE" || return 1
    [[ -n ${ROLE:-} ]] || return 1
    # defaults / names used by older versions so an old install is still understood
    LINK_TYPE=${LINK_TYPE:-gretap}
    CTRL_PORT=${CTRL_PORT:-${BH_PORT:-}}
    FRP_AUX_PORT=${FRP_AUX_PORT:-}
    TOKEN=${TOKEN:-${BH_TOKEN:-}}
    PROTO=${PROTO:-${BH_TRANS:-tcp}}
    PFX=${PFX:-30}
    TUN_IR_IP=${TUN_IR_IP:-10.10.1.1}
    TUN_KH_IP=${TUN_KH_IP:-10.10.1.2}
    PROFILE=${PROFILE:-balance}
    IP_VER=${IP_VER:-4}
    CORE=${CORE:-backhaul}
    OBFS_KEY=${OBFS_KEY:-}
    WS_PATH=${WS_PATH:-/ws}
    WS_HOST=${WS_HOST:-}
    TLS_SNI=${TLS_SNI:-}
    KCP_MODE=${KCP_MODE:-fast}
    TLS_FRAG_MIN=${TLS_FRAG_MIN:-24}
    TLS_FRAG_MAX=${TLS_FRAG_MAX:-64}
    TLS_FRAG_DELAY=${TLS_FRAG_DELAY:-8}
    STEALTH_PAD_MAX=${STEALTH_PAD_MAX:-64}
    BH_WS_FRAMED=${BH_WS_FRAMED:-0}
    BH_EDGE_IP=${BH_EDGE_IP:-}
    BH_ALLOW_ANY_IP=${BH_ALLOW_ANY_IP:-0}
    if [[ -z ${BH_MUX_VERSION:-} ]]; then
        case $PROTO in
            tlsmux|kcp) BH_MUX_VERSION=2 ;;
            *)          BH_MUX_VERSION=1 ;;
        esac
    fi
    BH_CONN_POOL=${BH_CONN_POOL:-}
    BH_KCP_CRYPT=${BH_KCP_CRYPT:-aes-128}
    BH_KCP_DATA_SHARDS=${BH_KCP_DATA_SHARDS:-0}
    BH_KCP_PARITY_SHARDS=${BH_KCP_PARITY_SHARDS:-0}
    BH_KCP_MTU=${BH_KCP_MTU:-1350}
    BH_QUIC_KEEPALIVE=${BH_QUIC_KEEPALIVE:-10}
    BH_QUIC_MAX_IDLE=${BH_QUIC_MAX_IDLE:-30}
    TSPU_FAKE_TTL=${TSPU_FAKE_TTL:-3}
    TSPU_FAKE_SNI=${TSPU_FAKE_SNI:-www.google.com}
    TSPU_FAKE_COUNT=${TSPU_FAKE_COUNT:-1}
    TSPU_MULTISPLIT=${TSPU_MULTISPLIT:-1}
    TSPU_DISORDER=${TSPU_DISORDER:-1}
    TSPU_SPLIT_POS=${TSPU_SPLIT_POS:-1,5,midsni}
    TSPU_DISORDER_DELAY_MS=${TSPU_DISORDER_DELAY_MS:-2}
    XFRM_KEY=${XFRM_KEY:-}
    XFRM_NATT=${XFRM_NATT:-1}
    XFRM_NATT_PORT=${XFRM_NATT_PORT:-4500}
    ICMP_MODE=${ICMP_MODE:-client-server}
    ICMP_KEY=${ICMP_KEY:-}
    BIP_PROTO=${BIP_PROTO:-58}
    IPX_TTL=${IPX_TTL:-64}
    IPX_CRYPTO=${IPX_CRYPTO:-1}
    IPX_KEY=${IPX_KEY:-}
    IPX_BATCH=${IPX_BATCH:-16}
    IPX_IR_IP=${IPX_IR_IP:-10.201.0.1}
    IPX_KH_IP=${IPX_KH_IP:-10.201.0.2}
    IPX_PFX=${IPX_PFX:-30}
    LOCAL_IP=$(canon_ip "${LOCAL_IP:-}")
    REMOTE_IP=$(canon_ip "${REMOTE_IP:-}")
    TUN_IR_IP=$(canon_ip "$TUN_IR_IP")
    TUN_KH_IP=$(canon_ip "$TUN_KH_IP")
    set_link_vars
    set_core_vars
    set_role_ips
    set_fwd_flags
    set_profile_vars
    return 0
}

# ------------------------------------------------------------------------------
# core configuration files (always regenerated from tunnel.conf)
# ------------------------------------------------------------------------------
write_backhaul_conf() {
    local m pub tgt fwd_br mux_ver mux_recv mux_stream eff_pool is_default=0 bh_proto="$PROTO" bh_ctrl_ip
    [[ $PROTO == tcp-xfrm-nat || $PROTO == tun-ipx-bip ]] && bh_proto="tcp"
    bh_ctrl_ip=$(ctrl_bind_ip)
    [[ ${PROFILE:-balance} == default ]] && is_default=1
    fwd_br=$(bracket_addr "${FWD_BIND_IP:-0.0.0.0}")
    mux_ver=${BH_MUX_VERSION:-2}
    if [[ $PROTO == tlsmux || $PROTO == kcp ]]; then
        mux_ver=2
    fi
    # Never pair SMUX v2 with a tiny 64KB stream window when a tuning profile is active.
    if (( is_default == 0 )); then
        if [[ $mux_ver == 2 ]]; then
            mux_recv=8388608
            mux_stream=2097152
        else
            mux_recv=$MUX_RECVBUF
            mux_stream=$MUX_STREAMBUF
        fi
    fi
    eff_pool=${BH_CONN_POOL:-}
    if [[ -z $eff_pool && $is_default -eq 0 ]]; then
        eff_pool=$POOL_COUNT
        bh_is_udp_tunnel && eff_pool=2
    fi
    {
        if [[ $ROLE == iran ]]; then
            echo "[server]"
            echo "bind_addr = \"$(bracket_addr "$bh_ctrl_ip"):$CTRL_PORT\""
            echo "transport = \"$bh_proto\""
            if [[ ${ACCEPT_UDP:-0} == 1 ]] && bh_supports_accept_udp; then echo "accept_udp = true"; fi
            if [[ ${BH_ALLOW_ANY_IP:-0} == 1 ]] && bh_supports_allow_any_ip; then echo "allow_any_source_ip = true"; fi
            echo "token = \"$TOKEN\""
            if (( is_default == 0 )); then
                echo "keepalive_period = $KEEPALIVE"
                echo "nodelay = true"
                echo "heartbeat = $HEARTBEAT"
                echo "channel_size = $CHANNEL_SIZE"
                echo "sniffer = false"
            fi
            echo "log_level = \"info\""
            if bh_is_mux; then
                echo "mux_version = $mux_ver"
                if (( is_default == 0 )); then
                    echo "mux_con = $MUX_CON"
                    echo "mux_framesize = $MUX_FRAMESIZE"
                    echo "mux_recievebuffer = $mux_recv"
                    echo "mux_streambuffer = $mux_stream"
                fi
            fi
            if bh_uses_ws; then
                echo "ws_compression = false"
                if [[ $PROTO == wsmux || $PROTO == wssmux ]]; then
                    if [[ ${BH_WS_FRAMED:-0} == 1 ]]; then echo "ws_framed = true"; else echo "ws_framed = false"; fi
                fi
            fi
            if [[ $PROTO == kcp ]]; then
                echo "kcp_mode = \"${KCP_MODE:-fast}\""
                echo "kcp_crypt = \"${BH_KCP_CRYPT:-aes-128}\""
                echo "kcp_data_shards = ${BH_KCP_DATA_SHARDS:-0}"
                echo "kcp_parity_shards = ${BH_KCP_PARITY_SHARDS:-0}"
                echo "kcp_mtu = ${BH_KCP_MTU:-1350}"
            fi
            if [[ $PROTO == quic ]]; then
                echo "quic_keepalive = ${BH_QUIC_KEEPALIVE:-10}"
                echo "quic_max_idle = ${BH_QUIC_MAX_IDLE:-30}"
            fi
            if bh_needs_tls_cert; then
                echo "tls_cert = \"$TLS_CERT\""
                echo "tls_key = \"$TLS_KEY\""
            fi
            echo "ports = ["
            for m in $PORTS; do
                pub=${m%%=*}
                tgt=${m#*=}
                # Bind dual-stack [::]:pub (or 0.0.0.0:pub if IPv6 is disabled) so both
                # IPv4 and IPv6 clients hitting Iran are accepted and forwarded to
                # 127.0.0.1:tgt on Kharej, while the control channel stays on TUN_IR_IP.
                echo "    \"${fwd_br}:${pub}=127.0.0.1:${tgt}\","
            done
            echo "]"
        else
            echo "[client]"
            echo "remote_addr = \"$(bracket_addr "$bh_ctrl_ip"):$CTRL_PORT\""
            echo "transport = \"$bh_proto\""
            echo "token = \"$TOKEN\""
            [[ -n $eff_pool ]] && echo "connection_pool = $eff_pool"
            if (( is_default == 0 )); then
                echo "aggressive_pool = $AGGRESSIVE_POOL"
                echo "keepalive_period = $KEEPALIVE"
                echo "dial_timeout = $DIAL_TIMEOUT"
                echo "retry_interval = $RETRY_INTERVAL"
                echo "nodelay = true"
                echo "sniffer = false"
            fi
            echo "log_level = \"info\""
            if bh_is_mux; then
                echo "mux_version = $mux_ver"
                if (( is_default == 0 )); then
                    echo "mux_framesize = $MUX_FRAMESIZE"
                    echo "mux_recievebuffer = $mux_recv"
                    echo "mux_streambuffer = $mux_stream"
                fi
            fi
            if bh_uses_ws; then
                echo "ws_compression = false"
                if [[ $PROTO == wsmux || $PROTO == wssmux ]]; then
                    if [[ ${BH_WS_FRAMED:-0} == 1 ]]; then echo "ws_framed = true"; else echo "ws_framed = false"; fi
                fi
            fi
            if bh_supports_edge_ip && [[ -n ${BH_EDGE_IP:-} ]]; then
                echo "edge_ip = \"$BH_EDGE_IP\""
            fi
            if bh_supports_sni && [[ -n ${TLS_SNI:-} ]]; then
                echo "tls_sni = \"$TLS_SNI\""
            fi
            if [[ $PROTO == kcp ]]; then
                echo "kcp_mode = \"${KCP_MODE:-fast}\""
                echo "kcp_crypt = \"${BH_KCP_CRYPT:-aes-128}\""
                echo "kcp_data_shards = ${BH_KCP_DATA_SHARDS:-0}"
                echo "kcp_parity_shards = ${BH_KCP_PARITY_SHARDS:-0}"
                echo "kcp_mtu = ${BH_KCP_MTU:-1350}"
            fi
            if [[ $PROTO == quic ]]; then
                echo "quic_keepalive = ${BH_QUIC_KEEPALIVE:-10}"
                echo "quic_max_idle = ${BH_QUIC_MAX_IDLE:-30}"
            fi
            if [[ $PROTO == tspu ]]; then
                echo "tspu_fake_ttl = ${TSPU_FAKE_TTL:-3}"
                echo "tspu_fake_sni = \"${TSPU_FAKE_SNI:-www.google.com}\""
                echo "tspu_fake_count = ${TSPU_FAKE_COUNT:-1}"
                if [[ ${TSPU_MULTISPLIT:-1} == 1 ]]; then echo "tspu_multisplit = true"; else echo "tspu_multisplit = false"; fi
                if [[ ${TSPU_DISORDER:-1} == 1 ]]; then echo "tspu_disorder = true"; else echo "tspu_disorder = false"; fi
                echo "tspu_split_pos = \"${TSPU_SPLIT_POS:-1,5,midsni}\""
                echo "tspu_disorder_delay_ms = ${TSPU_DISORDER_DELAY_MS:-2}"
            fi
        fi
    } > "$CORE_CONF"
}

# FRP TOML config (supports legacy + custom anti-DPI v0.61.1 transports).
# When PROFILE=default, all profile tuning keys (heartbeat*, poolCount, tcpMux)
# are omitted so frps/frpc run directly with FRP's built-in defaults.
write_frp_conf() {
    local m pub tgt eff_obfs cli_proto is_default=0 frp_ctrl_ip
    [[ ${PROFILE:-balance} == default ]] && is_default=1
    eff_obfs=${OBFS_KEY:-$TOKEN}
    cli_proto=$(frp_client_protocol)
    frp_ctrl_ip=$(ctrl_bind_ip)
    {
        if [[ $ROLE == iran ]]; then
            echo "bindAddr = \"$frp_ctrl_ip\""
            if frp_uses_dedicated_tcp_port; then
                ensure_frp_aux_port
                echo "bindPort = $FRP_AUX_PORT"
            else
                echo "bindPort = $CTRL_PORT"
            fi
            echo "proxyBindAddr = \"${FWD_BIND_IP:-0.0.0.0}\""
            case $PROTO in
                kcp)          echo "kcpBindPort = $CTRL_PORT" ;;
                quic|quic-h3) echo "quicBindPort = $CTRL_PORT" ;;
                stealth)      echo "stealthBindPort = $CTRL_PORT" ;;
                wss-stealth)  echo "wssStealthBindPort = $CTRL_PORT" ;;
                obfs-kcp)     echo "obfsKcpBindPort = $CTRL_PORT" ;;
                quic-h3-obfs) echo "obfsQuicBindPort = $CTRL_PORT" ;;
            esac
            if (( is_default == 0 )); then
                echo "transport.tcpMux = ${FRP_TCP_MUX:-false}"
                echo "transport.heartbeatTimeout = ${FRP_HB_TIMEOUT:-90}"
            fi
            if frp_uses_obfs_key; then
                echo "transport.antiDPI.obfsKey = \"$eff_obfs\""
            fi
            if [[ $PROTO == wss-stealth ]]; then
                echo "transport.antiDPI.wsPath = \"${WS_PATH:-/ws}\""
            fi
            if [[ $PROTO == stealth || $PROTO == obfs-kcp || $PROTO == quic-h3-obfs ]]; then
                echo "transport.antiDPI.paddingMax = ${STEALTH_PAD_MAX:-64}"
            fi
            if frp_uses_kcp; then
                echo "transport.antiDPI.kcpMode = \"${KCP_MODE:-fast}\""
            fi
            echo "auth.method = \"token\""
            echo "auth.token = \"$TOKEN\""
            echo "log.level = \"info\""
            if [[ -n ${PORTS:-} ]]; then
                echo "allowPorts = ["
                for m in $PORTS; do
                    pub=${m%%=*}
                    echo "  { single = $pub },"
                done
                echo "]"
            fi
        else
            echo "serverAddr = \"$frp_ctrl_ip\""
            echo "serverPort = $CTRL_PORT"
            echo "transport.protocol = \"$cli_proto\""
            if (( is_default == 0 )); then
                echo "transport.heartbeatInterval = ${FRP_HB_INTERVAL:-30}"
                echo "transport.heartbeatTimeout = ${FRP_HB_TIMEOUT:-90}"
                echo "transport.poolCount = ${FRP_POOL_COUNT:-8}"
                echo "transport.tcpMux = ${FRP_TCP_MUX:-false}"
            fi
            if [[ -n ${TLS_SNI:-} ]]; then
                echo "transport.tls.enable = true"
                echo "transport.tls.serverName = \"$TLS_SNI\""
            fi
            # Only emit obfsKey for modes that require it; quic-h3 MUST keep it unset
            # so it runs unmasked HTTP/3 ("h3") ALPN mimicry on quicBindPort.
            if frp_uses_obfs_key; then
                echo "transport.antiDPI.obfsKey = \"$eff_obfs\""
            fi
            if [[ $PROTO == wss-stealth ]]; then
                echo "transport.antiDPI.wsPath = \"${WS_PATH:-/ws}\""
                if [[ -n ${WS_HOST:-} ]]; then
                    echo "transport.antiDPI.wsHost = \"$WS_HOST\""
                fi
            fi
            if frp_uses_tls_frag; then
                echo "transport.antiDPI.tlsFragEnable = true"
                echo "transport.antiDPI.tlsFragMin = ${TLS_FRAG_MIN:-24}"
                echo "transport.antiDPI.tlsFragMax = ${TLS_FRAG_MAX:-64}"
                echo "transport.antiDPI.tlsFragDelayMs = ${TLS_FRAG_DELAY:-8}"
            fi
            if [[ $PROTO == stealth || $PROTO == obfs-kcp || $PROTO == quic-h3-obfs ]]; then
                echo "transport.antiDPI.paddingMax = ${STEALTH_PAD_MAX:-64}"
            fi
            if frp_uses_kcp; then
                echo "transport.antiDPI.kcpMode = \"${KCP_MODE:-fast}\""
            fi
            echo "auth.method = \"token\""
            echo "auth.token = \"$TOKEN\""
            echo "log.level = \"info\""
            for m in $PORTS; do
                pub=${m%%=*}
                tgt=${m#*=}
                if [[ ${FWD_TCP:-1} == 1 ]]; then
                    echo
                    echo "[[proxies]]"
                    echo "name = \"p${pub}_tcp\""
                    echo "type = \"tcp\""
                    echo "localIP = \"127.0.0.1\""
                    echo "localPort = $tgt"
                    echo "remotePort = $pub"
                fi
                if [[ ${FWD_UDP:-0} == 1 ]]; then
                    echo
                    echo "[[proxies]]"
                    echo "name = \"p${pub}_udp\""
                    echo "type = \"udp\""
                    echo "localIP = \"127.0.0.1\""
                    echo "localPort = $tgt"
                    echo "remotePort = $pub"
                fi
            done
        fi
    } > "$CORE_CONF"
}

write_core_conf() {
    install -m 600 /dev/null "$CORE_CONF"
    case $CORE in
        frp) write_frp_conf ;;
        *)   write_backhaul_conf ;;
    esac
}

# TUN + IPX + BIP daemon:
#   main -> PacketManipulator -> RawSocket (IP_HDRINCL=1) -> BPF -> PacketBuilder (IPv4 proto 58/0x3A + RFC 1071 cksum)
#        -> sendmmsg(2) -> AF_PACKET RX + classic BPF -> PacketDecap (strip IHL) -> crypto -> health service
write_ipx_helper() { # [optional output path]
    local out=${1:-$IPX_PY}
    mkdir -p "$(dirname "$out")"
    cat <<'IPX_EOF' > "$out"
#!/usr/bin/env python3
import argparse
import ctypes
import fcntl
import hashlib
import hmac
import json
import os
import re
import selectors
import signal
import socket
import struct
import subprocess
import sys
import time

TUNSETIFF = 0x400454ca
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000
SOL_SOCKET = 1
SO_ATTACH_FILTER = 26

MAGIC = b"BIP1"
PTYPE_DATA = 0x01
PTYPE_PING = 0x02
PTYPE_PONG = 0x03
FLAG_ENC = 0x01
HDR_LEN = 16
TAG_LEN = 12


# -------- Classic BPF structs (Linux <linux/filter.h>) --------
class SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_uint16),
        ("jt", ctypes.c_uint8),
        ("jf", ctypes.c_uint8),
        ("k", ctypes.c_uint32),
    ]


class SockFprog(ctypes.Structure):
    _fields_ = [
        ("len", ctypes.c_uint16),
        ("filter", ctypes.POINTER(SockFilter)),
    ]


# -------- Linux 64-bit (LP64) sendmmsg structs --------
class SockAddrIn(ctypes.Structure):
    _fields_ = [
        ("sin_family", ctypes.c_uint16),
        ("sin_port", ctypes.c_uint16),
        ("sin_addr", ctypes.c_ubyte * 4),
        ("sin_zero", ctypes.c_char * 8),
    ]


class Iovec(ctypes.Structure):
    _fields_ = [
        ("iov_base", ctypes.c_void_p),
        ("iov_len", ctypes.c_size_t),
    ]


class Msghdr(ctypes.Structure):
    _fields_ = [
        ("msg_name", ctypes.c_void_p),
        ("msg_namelen", ctypes.c_uint32),
        ("msg_iov", ctypes.POINTER(Iovec)),
        ("msg_iovlen", ctypes.c_size_t),
        ("msg_control", ctypes.c_void_p),
        ("msg_controllen", ctypes.c_size_t),
        ("msg_flags", ctypes.c_int),
    ]


class Mmsghdr(ctypes.Structure):
    _fields_ = [
        ("msg_hdr", Msghdr),
        ("msg_len", ctypes.c_uint32),
    ]


def rfc1071_checksum(data):
    if len(data) & 1:
        data = data + b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def run_quiet(cmd):
    try:
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=5)
    except Exception:
        return None


def detect_egress(remote_ip):
    phys_if = ""
    phys_src = ""
    r = run_quiet(["ip", "-4", "route", "get", remote_ip])
    if r and r.stdout:
        m_dev = re.search(r"\bdev\s+(\S+)", r.stdout)
        m_src = re.search(r"\bsrc\s+([0-9.]+)", r.stdout)
        if m_dev:
            phys_if = m_dev.group(1)
        if m_src:
            phys_src = m_src.group(1)
    return phys_if, phys_src


def iface_l2_len(ifname):
    try:
        with open("/sys/class/net/%s/type" % ifname, "r", encoding="ascii") as f:
            arp_type = f.read().strip()
        # ARPHRD_ETHER == 1 -> 14-byte Ethernet header; L3 tunnels/TUN -> 0 bytes
        return 14 if arp_type == "1" else 0
    except Exception:
        return 14


class CryptoLayer:
    def __init__(self, key_str, enabled):
        self.enabled = bool(enabled)
        self.enc_key = hashlib.sha256(("IPX|ENC|" + key_str).encode("utf-8")).digest()
        self.mac_key = hashlib.sha256(("IPX|MAC|" + key_str).encode("utf-8")).digest()
        cid_bytes = hashlib.sha256(("IPX|CID|" + key_str).encode("utf-8")).digest()
        self.chan_id = struct.unpack("!H", cid_bytes[:2])[0] or 0xB158
        self.max_seq = 0
        self.window = 0
        self.last_valid_ts = 0.0
        self.auth_fail = 0
        self.replay_drop = 0

    @staticmethod
    def _xor_stream(data, key, nonce16):
        n = len(data)
        if n == 0:
            return b""
        ks = bytearray()
        blk = 0
        while len(ks) < n:
            ks.extend(hashlib.blake2b(nonce16 + struct.pack("!I", blk), digest_size=64, key=key).digest())
            blk += 1
        a = int.from_bytes(data, "big")
        b = int.from_bytes(bytes(ks[:n]), "big")
        return (a ^ b).to_bytes(n, "big")

    def seal(self, dir_out, ptype, seq, payload):
        salt = os.urandom(4)
        flags = FLAG_ENC if self.enabled else 0
        hdr = MAGIC + struct.pack("!BBHI4s", dir_out | ptype, flags, self.chan_id, seq & 0xFFFFFFFF, salt)
        if not self.enabled:
            return hdr + payload
        nonce16 = hdr[4:16] + b"\x00\x00\x00\x00"
        ct = self._xor_stream(payload, self.enc_key, nonce16)
        tag = hashlib.blake2b(hdr + ct, digest_size=TAG_LEN, key=self.mac_key).digest()
        return hdr + ct + tag

    def open(self, dir_in, frame, now):
        if len(frame) < HDR_LEN:
            return None
        if frame[:4] != MAGIC:
            return None
        dirtype, flags, cid, seq, _salt = struct.unpack("!BBHI4s", frame[4:HDR_LEN])
        if cid != self.chan_id or (dirtype & 0xF0) != dir_in:
            return None
        ptype = dirtype & 0x0F
        is_enc = bool(flags & FLAG_ENC)
        if is_enc != self.enabled:
            self.auth_fail += 1
            return None
        if is_enc:
            if len(frame) < HDR_LEN + TAG_LEN:
                self.auth_fail += 1
                return None
            body = frame[:-TAG_LEN]
            tag = frame[-TAG_LEN:]
            exp = hashlib.blake2b(body, digest_size=TAG_LEN, key=self.mac_key).digest()
            if not hmac.compare_digest(tag, exp):
                self.auth_fail += 1
                return None
            ct = body[HDR_LEN:]
            nonce16 = frame[4:16] + b"\x00\x00\x00\x00"
            payload = self._xor_stream(ct, self.enc_key, nonce16)
        else:
            payload = frame[HDR_LEN:]

        # Anti-replay 64-packet sliding window (auto-resets on peer restart ping or >10s idle).
        if (ptype == PTYPE_PING and seq <= 2) or (now - self.last_valid_ts > 10.0):
            self.max_seq = seq
            self.window = 1
        elif seq > self.max_seq:
            diff = seq - self.max_seq
            if diff >= 64:
                self.window = 1
            else:
                self.window = ((self.window << diff) | 1) & ((1 << 64) - 1)
            self.max_seq = seq
        else:
            diff = self.max_seq - seq
            if diff >= 64 or (self.window & (1 << diff)):
                self.replay_drop += 1
                return None
            self.window |= (1 << diff)
        self.last_valid_ts = now
        return ptype, payload


class PacketBuilder:
    def __init__(self, src_bytes, dst_bytes, proto, ttl):
        self.src_bytes = src_bytes
        self.dst_bytes = dst_bytes
        self.proto = proto & 0xFF
        self.ttl = ttl & 0xFF
        self.ip_id = 0

    def build(self, payload):
        self.ip_id = (self.ip_id + 1) & 0xFFFF
        total_len = 20 + len(payload)
        hdr0 = struct.pack(
            "!BBHHHBBH4s4s",
            0x45, 0, total_len, self.ip_id, 0,
            self.ttl, self.proto, 0, self.src_bytes, self.dst_bytes,
        )
        ck = rfc1071_checksum(hdr0)
        return hdr0[:10] + struct.pack("!H", ck) + hdr0[12:] + payload


def decap_ipv4(frame, l2_len, expected_proto, expected_src_bytes):
    if len(frame) < l2_len + 20:
        return None
    ver_ihl = frame[l2_len]
    if (ver_ihl >> 4) != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(frame) < l2_len + ihl:
        return None
    if frame[l2_len + 9] != expected_proto:
        return None
    if frame[l2_len + 12:l2_len + 16] != expected_src_bytes:
        return None
    total_len = struct.unpack("!H", frame[l2_len + 2:l2_len + 4])[0]
    if total_len < ihl or l2_len + total_len > len(frame):
        return None
    return frame[l2_len + ihl:l2_len + total_len]


def attach_bip_bpf(rx_sock, l2_len, bip_proto, remote_u32):
    if l2_len == 14:
        # ethertype == 0x0800 && ip[9] == bip_proto && ip.src == remoteIP
        insns = [
            SockFilter(0x28, 0, 0, 12),          # ldh [12] EtherType
            SockFilter(0x15, 0, 5, 0x0800),      # jeq #0x0800, +0, +5
            SockFilter(0x30, 0, 0, 23),          # ldb [23] ip[9]
            SockFilter(0x15, 0, 3, bip_proto),   # jeq #bip_proto, +0, +3
            SockFilter(0x20, 0, 0, 26),          # ld  [26] ip.src
            SockFilter(0x15, 0, 1, remote_u32),  # jeq #remoteIP, +0, +1
            SockFilter(0x06, 0, 0, 65535),       # ret #65535
            SockFilter(0x06, 0, 0, 0),           # ret #0
        ]
    else:
        # L3 interface (no Ethernet header): version == 4 && ip[9] == bip_proto && ip.src == remoteIP
        insns = [
            SockFilter(0x30, 0, 0, 0),           # ldb [0] ver+ihl
            SockFilter(0x54, 0, 0, 0xF0),        # and #0xF0
            SockFilter(0x15, 0, 5, 0x40),        # jeq #0x40, +0, +5
            SockFilter(0x30, 0, 0, 9),           # ldb [9] ip[9]
            SockFilter(0x15, 0, 3, bip_proto),   # jeq #bip_proto, +0, +3
            SockFilter(0x20, 0, 0, 12),          # ld  [12] ip.src
            SockFilter(0x15, 0, 1, remote_u32),  # jeq #remoteIP, +0, +1
            SockFilter(0x06, 0, 0, 65535),       # ret #65535
            SockFilter(0x06, 0, 0, 0),           # ret #0
        ]
    arr = (SockFilter * len(insns))(*insns)
    prog = SockFprog(len=len(insns), filter=ctypes.cast(arr, ctypes.POINTER(SockFilter)))
    rx_sock.setsockopt(SOL_SOCKET, SO_ATTACH_FILTER, prog)
    return arr, prog


class RawSender:
    def __init__(self, tx_sock, dst_bytes):
        self.tx_sock = tx_sock
        self.dst_addr = SockAddrIn()
        self.dst_addr.sin_family = socket.AF_INET
        self.dst_addr.sin_port = 0
        ctypes.memmove(self.dst_addr.sin_addr, dst_bytes, 4)
        self.dst_ip_str = socket.inet_ntop(socket.AF_INET, dst_bytes)
        self.sendmmsg_fn = None
        self.sendmmsg_ok = False
        self.sendmmsg_calls = 0
        self.sendto_calls = 0
        if ctypes.sizeof(Msghdr) == 56 and ctypes.sizeof(Mmsghdr) == 64:
            try:
                libc = ctypes.CDLL("libc.so.6", use_errno=True)
                fn = libc.sendmmsg
                fn.argtypes = [ctypes.c_int, ctypes.POINTER(Mmsghdr), ctypes.c_uint, ctypes.c_int]
                fn.restype = ctypes.c_int
                self.sendmmsg_fn = fn
                self.sendmmsg_ok = True
            except Exception:
                self.sendmmsg_fn = None
                self.sendmmsg_ok = False

    def send_batch(self, packets):
        if not packets:
            return 0, 0
        tx_bytes = 0
        if self.sendmmsg_fn is not None:
            vlen = len(packets)
            iovs = (Iovec * vlen)()
            mmsgs = (Mmsghdr * vlen)()
            bufs = []
            name_ptr = ctypes.cast(ctypes.pointer(self.dst_addr), ctypes.c_void_p)
            name_len = ctypes.sizeof(self.dst_addr)
            for i, pkt in enumerate(packets):
                buf = ctypes.create_string_buffer(pkt, len(pkt))
                bufs.append(buf)
                iovs[i].iov_base = ctypes.cast(buf, ctypes.c_void_p)
                iovs[i].iov_len = len(pkt)
                mmsgs[i].msg_hdr.msg_name = name_ptr
                mmsgs[i].msg_hdr.msg_namelen = name_len
                mmsgs[i].msg_hdr.msg_iov = ctypes.pointer(iovs[i])
                mmsgs[i].msg_hdr.msg_iovlen = 1
                mmsgs[i].msg_hdr.msg_control = None
                mmsgs[i].msg_hdr.msg_controllen = 0
                mmsgs[i].msg_hdr.msg_flags = 0
                mmsgs[i].msg_len = 0
            ret = self.sendmmsg_fn(self.tx_sock.fileno(), mmsgs, vlen, 0)
            if ret >= 0:
                self.sendmmsg_calls += 1
                for i in range(ret):
                    tx_bytes += mmsgs[i].msg_len
                return ret, tx_bytes
            err = ctypes.get_errno()
            if err in (11, 105):  # EAGAIN / ENOBUFS
                return 0, 0
            # Unsupported syscall -> fall back cleanly to sendto
            self.sendmmsg_fn = None
            self.sendmmsg_ok = False

        sent = 0
        for pkt in packets:
            try:
                tx_bytes += self.tx_sock.sendto(pkt, (self.dst_ip_str, 0))
                sent += 1
                self.sendto_calls += 1
            except BlockingIOError:
                break
            except OSError:
                break
        return sent, tx_bytes


def setup_tun(iface, self_ip, peer_ip, pfx, mtu, phys_if):
    tun_fd = os.open("/dev/net/tun", os.O_RDWR)
    ifr = struct.pack("16sH22x", iface.encode("ascii"), IFF_TUN | IFF_NO_PI)
    fcntl.ioctl(tun_fd, TUNSETIFF, ifr)
    run_quiet(["ip", "addr", "replace", "%s/%s" % (self_ip, pfx), "dev", iface])
    run_quiet(["ip", "link", "set", "dev", iface, "mtu", str(mtu), "up"])
    run_quiet(["ip", "route", "replace", "%s/32" % peer_ip, "dev", iface, "src", self_ip])
    run_quiet(["sysctl", "-qw", "net.ipv4.ip_forward=1"])
    run_quiet(["sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0"])
    run_quiet(["sysctl", "-qw", "net.ipv4.conf.default.rp_filter=0"])
    run_quiet(["sysctl", "-qw", "net.ipv4.conf.%s.rp_filter=0" % iface])
    if phys_if:
        run_quiet(["sysctl", "-qw", "net.ipv4.conf.%s.rp_filter=0" % phys_if])
    os.set_blocking(tun_fd, False)
    return tun_fd


def write_health(path, obj):
    if not path:
        return
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f)
        os.replace(tmp, path)
    except Exception:
        pass


def main():
    stop_flag = [False]

    def _stop(_s, _f):
        stop_flag[0] = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    ap = argparse.ArgumentParser()
    ap.add_argument("--role", required=True, choices=["iran", "kharej"])
    ap.add_argument("--iface", required=True)
    ap.add_argument("--local", required=True)
    ap.add_argument("--remote", required=True)
    ap.add_argument("--self-ip", required=True)
    ap.add_argument("--peer-ip", required=True)
    ap.add_argument("--pfx", required=True)
    ap.add_argument("--mtu", required=True, type=int)
    ap.add_argument("--bip-proto", type=int, default=58)
    ap.add_argument("--ttl", type=int, default=64)
    ap.add_argument("--crypto", type=int, default=1)
    ap.add_argument("--key", required=True)
    ap.add_argument("--batch", type=int, default=16)
    ap.add_argument("--health-file", default="/run/bhgt-ipx-health.json")
    args = ap.parse_args()

    if ":" in args.local or ":" in args.remote:
        print("ERROR: tun-ipx-bip builds IPv4 headers (ver=4, IHL=5, proto=%d) and requires IPv4 endpoints." % args.bip_proto, file=sys.stderr, flush=True)
        return 1

    phys_if, phys_src = detect_egress(args.remote)
    if not phys_if:
        print("ERROR: cannot determine egress interface for %s" % args.remote, file=sys.stderr, flush=True)
        return 1
    local_ep = phys_src if phys_src else args.local
    if phys_src and phys_src != args.local:
        print("WARN: using outbound src %s (1:1 NAT?) instead of %s for IPv4 PacketBuilder srcIP." % (phys_src, args.local), file=sys.stderr, flush=True)

    src_bytes = socket.inet_pton(socket.AF_INET, local_ep)
    dst_bytes = socket.inet_pton(socket.AF_INET, args.remote)
    remote_u32 = struct.unpack("!I", dst_bytes)[0]
    l2_len = iface_l2_len(phys_if)
    bip_proto = max(1, min(254, args.bip_proto))
    batch_lim = max(1, min(64, args.batch))

    dir_out = 0x10 if args.role == "iran" else 0x20
    dir_in = 0x20 if args.role == "iran" else 0x10

    # RawSocket TX (IP_HDRINCL=1) + sendmmsg
    tx_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    tx_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    try:
        tx_sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4194304)
    except OSError:
        pass
    tx_sock.setblocking(False)
    sender = RawSender(tx_sock, dst_bytes)
    builder = PacketBuilder(src_bytes, dst_bytes, bip_proto, args.ttl)
    crypto = CryptoLayer(args.key, bool(args.crypto))

    # AF_PACKET RX + classic BPF
    rx_sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    try:
        rx_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4194304)
    except OSError:
        pass
    rx_sock.bind((phys_if, 0))
    bpf_attached = False
    _bpf_keep = None
    try:
        _bpf_keep = attach_bip_bpf(rx_sock, l2_len, bip_proto, remote_u32)
        bpf_attached = True
    except OSError as e:
        print("WARN: SO_ATTACH_FILTER failed (%s); falling back to user-space PacketDecap filtering." % e, file=sys.stderr, flush=True)
    rx_sock.setblocking(False)

    tun_fd = setup_tun(args.iface, args.self_ip, args.peer_ip, args.pfx, args.mtu, phys_if)
    sel = selectors.DefaultSelector()
    sel.register(tun_fd, selectors.EVENT_READ, "tun")
    sel.register(rx_sock, selectors.EVENT_READ, "rx")

    start_ts = time.monotonic()
    last_ping_ts = 0.0
    last_pong_ts = 0.0
    last_rx_ts = 0.0
    last_health_ts = 0.0
    last_warn_ts = 0.0
    rtt_ms = 0.0
    tx_pkts = 0
    rx_pkts = 0
    tx_bytes = 0
    rx_bytes = 0
    tx_seq = 0
    pending_tx = []

    def enqueue(ptype, payload):
        nonlocal tx_seq
        tx_seq = (tx_seq + 1) & 0xFFFFFFFF
        sealed = crypto.seal(dir_out, ptype, tx_seq, payload)
        pending_tx.append(builder.build(sealed))

    def flush_tx():
        nonlocal tx_pkts, tx_bytes
        while pending_tx:
            chunk = pending_tx[:batch_lim]
            del pending_tx[:batch_lim]
            n_sent, b_sent = sender.send_batch(chunk)
            tx_pkts += n_sent
            tx_bytes += b_sent
            if n_sent == 0:
                break

    print(
        "INFO: tun-ipx-bip active iface=%s phys=%s l2_len=%d proto=%d(0x%02x) local=%s remote=%s crypto=%d bpf=%d sendmmsg=%d" % (
            args.iface, phys_if, l2_len, bip_proto, bip_proto, local_ep, args.remote,
            int(crypto.enabled), int(bpf_attached), int(sender.sendmmsg_ok),
        ),
        flush=True,
    )

    try:
        while not stop_flag[0]:
            now = time.monotonic()
            if (now - last_ping_ts) >= 2.0:
                last_ping_ts = now
                enqueue(PTYPE_PING, struct.pack("!Q", int(now * 1000.0)))
                flush_tx()

            events = sel.select(timeout=0.05)
            now = time.monotonic()
            for key, _ in events:
                if key.data == "tun":
                    for _ in range(batch_lim * 2):
                        try:
                            pkt = os.read(tun_fd, 65535)
                        except BlockingIOError:
                            break
                        except OSError:
                            stop_flag[0] = True
                            break
                        if not pkt:
                            break
                        if len(pkt) < 20 or (pkt[0] >> 4) != 4:
                            continue
                        enqueue(PTYPE_DATA, pkt)
                        if len(pending_tx) >= batch_lim:
                            flush_tx()
                    flush_tx()
                else:
                    for _ in range(64):
                        try:
                            frame = rx_sock.recv(65535)
                        except BlockingIOError:
                            break
                        except OSError:
                            break
                        bip_payload = decap_ipv4(frame, l2_len, bip_proto, dst_bytes)
                        if bip_payload is None:
                            continue
                        opened = crypto.open(dir_in, bip_payload, now)
                        if opened is None:
                            continue
                        ptype, payload = opened
                        rx_pkts += 1
                        rx_bytes += len(frame)
                        last_rx_ts = now
                        if ptype == PTYPE_DATA:
                            if len(payload) >= 20:
                                try:
                                    os.write(tun_fd, payload)
                                except BlockingIOError:
                                    pass
                                except OSError:
                                    pass
                        elif ptype == PTYPE_PING and len(payload) == 8:
                            enqueue(PTYPE_PONG, payload)
                            flush_tx()
                        elif ptype == PTYPE_PONG and len(payload) == 8:
                            sent_ms = struct.unpack("!Q", payload)[0]
                            cur_ms = int(now * 1000.0)
                            if cur_ms >= sent_ms:
                                rtt_ms = float(cur_ms - sent_ms)
                            last_pong_ts = now
            flush_tx()

            if (now - last_health_ts) >= 1.0:
                last_health_ts = now
                age = (now - last_rx_ts) if last_rx_ts > 0 else -1.0
                if last_rx_ts > 0 and age < 8.0:
                    state = "DEGRADED" if (rtt_ms > 500.0) else "UP"
                    warn_msg = ""
                elif tx_pkts >= 4 and rx_pkts == 0 and (now - start_ts) >= 8.0:
                    state = "DOWN"
                    warn_msg = "IPv4 proto %d (0x%02x) TX=%d RX=0 - upstream ISP/DC may be dropping proto %d" % (bip_proto, bip_proto, tx_pkts, bip_proto)
                    if (now - last_warn_ts) >= 30.0:
                        last_warn_ts = now
                        print("WARN: " + warn_msg, flush=True)
                else:
                    state = "DOWN" if (now - start_ts) >= 8.0 else "STARTING"
                    warn_msg = ""
                write_health(args.health_file, {
                    "state": state,
                    "proto": bip_proto,
                    "proto_hex": "0x%02x" % bip_proto,
                    "iface": args.iface,
                    "phys_if": phys_if,
                    "l2_len": l2_len,
                    "local_ep": local_ep,
                    "remote_ep": args.remote,
                    "rtt_ms": round(rtt_ms, 2),
                    "tx_pkts": tx_pkts,
                    "rx_pkts": rx_pkts,
                    "tx_bytes": tx_bytes,
                    "rx_bytes": rx_bytes,
                    "auth_fail": crypto.auth_fail,
                    "replay_drop": crypto.replay_drop,
                    "crypto": int(crypto.enabled),
                    "bpf_attached": int(bpf_attached),
                    "sendmmsg_ok": int(sender.sendmmsg_ok),
                    "sendmmsg_calls": sender.sendmmsg_calls,
                    "sendto_calls": sender.sendto_calls,
                    "last_rx_age_s": round(age, 1),
                    "warning": warn_msg,
                })
    finally:
        sel.close()
        try:
            os.close(tun_fd)
        except Exception:
            pass
        try:
            tx_sock.close()
        except Exception:
            pass
        try:
            rx_sock.close()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
IPX_EOF
    chmod 755 "$out"
}

# lightweight Layer-3 TUN <-> raw ICMP/ICMPv6 Echo tunnel daemon (zero external binaries)
write_icmp_helper() {
    mkdir -p "$CONFIG_DIR"
    cat <<'ICMP_EOF' > "$ICMP_PY"
#!/usr/bin/env python3
import argparse
import fcntl
import hashlib
import os
import re
import selectors
import signal
import socket
import struct
import subprocess
import sys
import time

TUNSETIFF = 0x400454ca
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000
SOL_SOCKET_MARK = 36
MARK_VAL = 0xB1C7
MAGIC = b"BHIC"
VER = 1
PTYPE_DATA = 0x01
PTYPE_KA = 0x02


def icmp4_checksum(data):
    if len(data) & 1:
        data = data + b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def run_quiet(cmd):
    try:
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=5)
    except Exception:
        return None


def setup_tun(iface, self_ip, peer_ip, pfx, mtu, remote_ip, is_v6):
    tun_fd = os.open("/dev/net/tun", os.O_RDWR)
    ifr = struct.pack("16sH22x", iface.encode("ascii"), IFF_TUN | IFF_NO_PI)
    fcntl.ioctl(tun_fd, TUNSETIFF, ifr)
    run_quiet(["ip", "addr", "replace", "%s/%s" % (self_ip, pfx), "dev", iface])
    run_quiet(["ip", "link", "set", "dev", iface, "mtu", str(mtu), "up"])
    run_quiet(["ip", "route", "replace", "%s/32" % peer_ip, "dev", iface, "src", self_ip])
    run_quiet(["sysctl", "-qw", "net.ipv4.ip_forward=1"])
    run_quiet(["sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0"])
    run_quiet(["sysctl", "-qw", "net.ipv4.conf.default.rp_filter=0"])
    run_quiet(["sysctl", "-qw", "net.ipv4.conf.%s.rp_filter=0" % iface])
    ip_flag = "-6" if is_v6 else "-4"
    r = run_quiet(["ip", ip_flag, "route", "get", remote_ip])
    if r and r.stdout:
        m = re.search(r"\bdev\s+(\S+)", r.stdout)
        if m:
            run_quiet(["sysctl", "-qw", "net.ipv4.conf.%s.rp_filter=0" % m.group(1)])
    os.set_blocking(tun_fd, False)
    return tun_fd


def main():
    stop_flag = [False]

    def _stop(_s, _f):
        stop_flag[0] = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    ap = argparse.ArgumentParser()
    ap.add_argument("--role", required=True, choices=["iran", "kharej"])
    ap.add_argument("--iface", required=True)
    ap.add_argument("--remote", required=True)
    ap.add_argument("--self-ip", required=True)
    ap.add_argument("--peer-ip", required=True)
    ap.add_argument("--pfx", required=True)
    ap.add_argument("--mtu", required=True, type=int)
    ap.add_argument("--mode", default="client-server", choices=["client-server", "symmetric"])
    ap.add_argument("--key", required=True)
    args = ap.parse_args()

    is_v6 = ":" in args.remote
    remote_clean = args.remote.split("%", 1)[0]
    remote_bytes = socket.inet_pton(socket.AF_INET6 if is_v6 else socket.AF_INET, remote_clean)

    digest = hashlib.sha256(("BHIC|" + args.key).encode("utf-8")).digest()
    chan_id = struct.unpack("!H", digest[:2])[0] or 0xB1C7
    icmp_id = struct.unpack("!H", digest[2:4])[0] or 0xB1C7

    dir_out = 0x10 if args.role == "iran" else 0x20
    dir_in = 0x20 if args.role == "iran" else 0x10

    if is_v6:
        raw_sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, 58)
        if args.mode == "client-server":
            tx_type = 129 if args.role == "iran" else 128
            rx_type = 128 if args.role == "iran" else 129
        else:
            tx_type = 128
            rx_type = 128
        dst_addr = (remote_clean, 0, 0, 0)
    else:
        raw_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        if args.mode == "client-server":
            tx_type = 0 if args.role == "iran" else 8
            rx_type = 8 if args.role == "iran" else 0
        else:
            tx_type = 8
            rx_type = 8
        dst_addr = (remote_clean, 0)

    for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        try:
            raw_sock.setsockopt(socket.SOL_SOCKET, opt, 4194304)
        except OSError:
            pass
    try:
        raw_sock.setsockopt(socket.SOL_SOCKET, SOL_SOCKET_MARK, MARK_VAL)
    except OSError:
        pass
    raw_sock.setblocking(False)

    tun_fd = setup_tun(args.iface, args.self_ip, args.peer_ip, args.pfx, args.mtu, remote_clean, is_v6)
    sel = selectors.DefaultSelector()
    sel.register(tun_fd, selectors.EVENT_READ, "tun")
    sel.register(raw_sock, selectors.EVENT_READ, "raw")

    peer_id = icmp_id
    peer_seq = 0
    tx_seq = 0
    last_tx_ts = 0.0
    need_fast_poll = False

    def send_icmp(ptype, payload):
        nonlocal tx_seq, last_tx_ts
        if args.mode == "client-server" and args.role == "iran":
            cur_id = peer_id
            cur_seq = peer_seq
        else:
            tx_seq = (tx_seq + 1) & 0xFFFF
            cur_id = icmp_id
            cur_seq = tx_seq
        body = MAGIC + struct.pack("!BBH", VER, dir_out | ptype, chan_id) + payload
        if is_v6:
            pkt = struct.pack("!BBHHH", tx_type, 0, 0, cur_id, cur_seq) + body
        else:
            hdr0 = struct.pack("!BBHHH", tx_type, 0, 0, cur_id, cur_seq)
            ck = icmp4_checksum(hdr0 + body)
            pkt = struct.pack("!BBHHH", tx_type, 0, ck, cur_id, cur_seq) + body
        try:
            raw_sock.sendto(pkt, dst_addr)
            last_tx_ts = time.monotonic()
        except BlockingIOError:
            pass
        except OSError:
            pass

    if args.role == "kharej":
        send_icmp(PTYPE_KA, b"")

    try:
        while not stop_flag[0]:
            wait_s = 0.01 if (args.mode == "client-server" and args.role == "kharej" and need_fast_poll) else 0.05
            events = sel.select(timeout=wait_s)
            for key, _ in events:
                if key.data == "tun":
                    for _ in range(64):
                        try:
                            pkt = os.read(tun_fd, 65535)
                        except BlockingIOError:
                            break
                        except OSError:
                            stop_flag[0] = True
                            break
                        if not pkt:
                            break
                        if len(pkt) < 20 or (pkt[0] >> 4) != 4:
                            continue
                        send_icmp(PTYPE_DATA, pkt)
                        need_fast_poll = False
                else:
                    for _ in range(64):
                        try:
                            data, addr = raw_sock.recvfrom(65535)
                        except BlockingIOError:
                            break
                        except OSError:
                            break
                        if is_v6:
                            src_s = addr[0].split("%", 1)[0]
                            try:
                                if socket.inet_pton(socket.AF_INET6, src_s) != remote_bytes:
                                    continue
                            except OSError:
                                continue
                            icmp_off = 0
                        else:
                            if len(data) < 36:
                                continue
                            ihl = (data[0] & 0x0F) * 4
                            if ihl < 20 or len(data) < ihl + 16:
                                continue
                            if data[12:16] != remote_bytes:
                                continue
                            icmp_off = ihl
                        if len(data) < icmp_off + 16:
                            continue
                        it, ic, _ck, rid, rseq = struct.unpack("!BBHHH", data[icmp_off:icmp_off + 8])
                        if it != rx_type or ic != 0:
                            continue
                        bh = data[icmp_off + 8:icmp_off + 16]
                        if bh[:4] != MAGIC:
                            continue
                        ver, dirtype, cid = struct.unpack("!BBH", bh[4:8])
                        if ver != VER or cid != chan_id or (dirtype & 0xF0) != dir_in:
                            continue
                        if args.mode == "client-server" and args.role == "iran":
                            peer_id = rid
                            peer_seq = rseq
                        ptype = dirtype & 0x0F
                        if ptype == PTYPE_DATA:
                            inner = data[icmp_off + 16:]
                            if len(inner) >= 20:
                                try:
                                    os.write(tun_fd, inner)
                                except BlockingIOError:
                                    pass
                                except OSError:
                                    pass
                                if args.mode == "client-server" and args.role == "kharej":
                                    need_fast_poll = True
            now = time.monotonic()
            if args.mode == "client-server" and args.role == "kharej":
                if need_fast_poll and (now - last_tx_ts) >= 0.008:
                    send_icmp(PTYPE_KA, b"")
                    need_fast_poll = False
                elif (now - last_tx_ts) >= 0.25:
                    send_icmp(PTYPE_KA, b"")
            elif (now - last_tx_ts) >= 10.0:
                send_icmp(PTYPE_KA, b"")
    finally:
        sel.close()
        try:
            os.close(tun_fd)
        except Exception:
            pass
        try:
            raw_sock.close()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
ICMP_EOF
    chmod 755 "$ICMP_PY"
}

# lightweight UDP_ENCAP_ESPINUDP socket holder for kernel XFRM NAT-T (RFC 3948)
write_natt_helper() {
    mkdir -p "$CONFIG_DIR"
    cat <<'NATT_EOF' > "$NATT_PY"
#!/usr/bin/env python3
import argparse
import signal
import socket
import struct
import sys
import threading

SOL_UDP = 17
UDP_ENCAP = 100
UDP_ENCAP_ESPINUDP = 2


def main():
    stop_evt = threading.Event()

    def _stop(_s, _f):
        stop_evt.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", required=True)
    ap.add_argument("--port", required=True, type=int)
    ap.add_argument("--peer", default="")
    ap.add_argument("--keepalive", type=int, default=0)
    args = ap.parse_args()

    is_v6 = ":" in args.bind or (args.peer and ":" in args.peer)
    fam = socket.AF_INET6 if is_v6 else socket.AF_INET
    sock = socket.socket(fam, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((args.bind, args.port))
    except OSError:
        sock.bind(("::" if is_v6 else "0.0.0.0", args.port))
    sock.setsockopt(SOL_UDP, UDP_ENCAP, struct.pack("I", UDP_ENCAP_ESPINUDP))
    sock.settimeout(1.0)

    def keepalive_loop():
        while not stop_evt.is_set():
            if args.peer:
                try:
                    sock.sendto(b"\xff", (args.peer, args.port))
                except OSError:
                    pass
            stop_evt.wait(20.0)

    if args.keepalive and args.peer:
        th = threading.Thread(target=keepalive_loop, daemon=True)
        th.start()

    try:
        while not stop_evt.is_set():
            try:
                sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
    finally:
        try:
            sock.close()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
NATT_EOF
    chmod 755 "$NATT_PY"
}

# ------------------------------------------------------------------------------
# the helper that systemd runs (static content, reads tunnel.conf at runtime)
# ------------------------------------------------------------------------------
write_ctl_script() {
    mkdir -p "$CONFIG_DIR"
    {
        echo '#!/bin/bash'
        echo '# gretap-ctl.sh - managed by gre-tunnel-manager. Do not edit by hand.'
        echo '#   up | down | reload | prestart'
        printf 'CONF_FILE=%q\n' "$CONF_FILE"
        cat <<'CTL_EOF'
# shellcheck disable=SC1090
source "$CONF_FILE" || { echo "cannot read $CONF_FILE" >&2; exit 1; }

# defaults so a config written by an older version still works
LINK_TYPE=${LINK_TYPE:-gretap}
IP_VER=${IP_VER:-4}
PFX=${PFX:-30}
FWD_TCP=${FWD_TCP:-1}
FWD_UDP=${FWD_UDP:-${ACCEPT_UDP:-0}}
CORE=${CORE:-backhaul}
CORE_BIN=${CORE_BIN:-${BACKHAUL_BIN:-}}
MTU_VAL=${MTU_VAL:-$([[ $IP_VER == 6 ]] && echo 1360 || echo 1400)}
XFRM_KEY=${XFRM_KEY:-}
XFRM_NATT=${XFRM_NATT:-1}
XFRM_NATT_PORT=${XFRM_NATT_PORT:-4500}
XFRM_STATE_FILE="/run/bhgt-xfrm-state.conf"
XFRM_REQID="10047"
BIP_PROTO=${BIP_PROTO:-58}
IPX_IFACE="ipx1"
IPX_IR_IP=${IPX_IR_IP:-10.201.0.1}
IPX_KH_IP=${IPX_KH_IP:-10.201.0.2}
IPX_PFX=${IPX_PFX:-30}
if [[ $ROLE == iran ]]; then
    IPX_SELF_IP="$IPX_IR_IP"
    IPX_PEER_IP="$IPX_KH_IP"
else
    IPX_SELF_IP="$IPX_KH_IP"
    IPX_PEER_IP="$IPX_IR_IP"
fi

TAG="BHGT"
if iptables -w 5 -L -n >/dev/null 2>&1; then IPT4=(iptables -w 5); else IPT4=(iptables); fi
IPT6=()
if command -v ip6tables >/dev/null 2>&1; then
    if ip6tables -w 5 -L -n >/dev/null 2>&1; then IPT6=(ip6tables -w 5); else IPT6=(ip6tables); fi
fi

has_ipv6() {
    [[ -f /proc/net/if_inet6 ]] && [[ $(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null) != 1 ]]
}

# is the control-channel wire protocol UDP-based for the chosen core?
ctrl_is_udp() {
    if [[ $CORE == frp ]]; then
        [[ $PROTO == kcp || $PROTO == quic || $PROTO == obfs-kcp || $PROTO == quic-h3 || $PROTO == quic-h3-obfs ]]
    else
        [[ $PROTO == udp || $PROTO == quic || $PROTO == kcp ]]
    fi
}

# ipt_ensure <table> <chain> <match/target args...>   (idempotent, inserted at top, tagged, IPT4)
ipt_ensure() {
    local t=$1 c=$2
    shift 2
    local -a pre=() post=() spec=()
    while (( $# )); do
        if [[ $1 == -j ]]; then post=("$@"); break; fi
        pre+=("$1")
        shift
    done
    spec=("${pre[@]}" -m comment --comment "$TAG" "${post[@]}")
    "${IPT4[@]}" -t "$t" -C "$c" "${spec[@]}" 2>/dev/null || "${IPT4[@]}" -t "$t" -I "$c" 1 "${spec[@]}"
}

# ipt6_ensure <table> <chain> <match/target args...>  (idempotent, inserted at top, tagged, IPT6)
# Places -m comment BEFORE -j so ip6tables-nft / ip6tables-legacy match/check/purge cleanly.
ipt6_ensure() {
    (( ${#IPT6[@]} > 0 )) || return 0
    local t=$1 c=$2
    shift 2
    local -a pre=() post=() spec=()
    while (( $# )); do
        if [[ $1 == -j ]]; then post=("$@"); break; fi
        pre+=("$1")
        shift
    done
    spec=("${pre[@]}" -m comment --comment "$TAG" "${post[@]}")
    "${IPT6[@]}" -t "$t" -C "$c" "${spec[@]}" 2>/dev/null || "${IPT6[@]}" -t "$t" -I "$c" 1 "${spec[@]}"
}

# INPUT ACCEPT for a specific destination address ($1), auto-picking iptables or ip6tables.
fw_accept_dst_dport() { # dst proto port
    if [[ $1 == *:* ]]; then
        ipt6_ensure filter INPUT -d "$1" -p "$2" --dport "$3" -j ACCEPT
    else
        ipt_ensure filter INPUT -d "$1" -p "$2" --dport "$3" -j ACCEPT
    fi
}

# INPUT ACCEPT for a dual-stack forwarded port on both IPv4 and IPv6 (when available).
fw_accept_fwd_port() { # proto port
    ipt_ensure filter INPUT -p "$1" --dport "$2" -j ACCEPT
    if has_ipv6 && (( ${#IPT6[@]} > 0 )); then
        ipt6_ensure filter INPUT -p "$1" --dport "$2" -j ACCEPT
    fi
}

# remove every rule carrying our tag from both iptables and ip6tables
purge_rules() {
    local t line
    local -a words=()
    for t in filter nat mangle; do
        while read -r line; do
            [[ -n $line ]] || continue
            line=${line//\"/}
            line="-D${line#-A}"
            read -ra words <<< "$line"
            "${IPT4[@]}" -t "$t" "${words[@]}" 2>/dev/null
        done < <("${IPT4[@]}" -t "$t" -S 2>/dev/null | grep -E -- "--comment \"?$TAG\"?( |$)")
    done
    if (( ${#IPT6[@]} > 0 )); then
        for t in filter nat mangle; do
            while read -r line; do
                [[ -n $line ]] || continue
                line=${line//\"/}
                line="-D${line#-A}"
                read -ra words <<< "$line"
                "${IPT6[@]}" -t "$t" "${words[@]}" 2>/dev/null
            done < <("${IPT6[@]}" -t "$t" -S 2>/dev/null | grep -E -- "--comment \"?$TAG\"?( |$)")
        done
    fi
    return 0
}

xfrm_resolve_endpoints() {
    X_LOCAL=""
    X_REMOTE=""
    X_IS_V6=0
    X_PFX=32
    X_OADDR="0.0.0.0"
    X_MSS=1240
    local psrc=""
    if [[ $LINK_TYPE != direct ]]; then
        X_LOCAL="$SELF_IP"
        X_REMOTE="$PEER_IP"
        X_MSS=1200
    else
        X_LOCAL="$LOCAL_IP"
        X_REMOTE="$REMOTE_IP"
        X_MSS=1240
        if [[ $IP_VER == 6 ]]; then
            X_IS_V6=1
            X_PFX=128
            X_OADDR="::"
            psrc=$(ip -6 route get "$REMOTE_IP" 2>/dev/null | sed -n 's/.* src \([0-9A-Fa-f:]*\).*/\1/p' | head -n1)
            if [[ -n $psrc && $psrc != fe80:* ]] && ! ip -6 addr show 2>/dev/null | grep -qi "inet6 ${LOCAL_IP}/"; then
                X_LOCAL="$psrc"
            fi
        else
            psrc=$(ip -4 route get "$REMOTE_IP" 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1)
            if [[ -n $psrc ]] && ! ip -4 addr show 2>/dev/null | grep -q "inet ${LOCAL_IP}/"; then
                X_LOCAL="$psrc"
            fi
        fi
    fi
}

xfrm_down() {
    if [[ -f $XFRM_STATE_FILE ]]; then
        local OLD_ROLE="" OLD_LOCAL="" OLD_REMOTE="" OLD_PFX="" OLD_PORT="" OLD_SPI_IR2KH="" OLD_SPI_KH2IR=""
        # shellcheck disable=SC1090
        source "$XFRM_STATE_FILE" 2>/dev/null || true
        if [[ -n $OLD_LOCAL && -n $OLD_REMOTE && -n $OLD_PFX && -n $OLD_PORT ]]; then
            if [[ $OLD_ROLE == iran ]]; then
                ip xfrm policy delete src "$OLD_REMOTE/$OLD_PFX" dst "$OLD_LOCAL/$OLD_PFX" proto tcp dport "$OLD_PORT" dir in 2>/dev/null || true
                ip xfrm policy delete src "$OLD_LOCAL/$OLD_PFX"  dst "$OLD_REMOTE/$OLD_PFX" proto tcp sport "$OLD_PORT" dir out 2>/dev/null || true
                [[ -n $OLD_SPI_IR2KH ]] && ip xfrm state delete src "$OLD_LOCAL"  dst "$OLD_REMOTE" proto esp spi "$OLD_SPI_IR2KH" 2>/dev/null || true
                [[ -n $OLD_SPI_KH2IR ]] && ip xfrm state delete src "$OLD_REMOTE" dst "$OLD_LOCAL"  proto esp spi "$OLD_SPI_KH2IR" 2>/dev/null || true
            else
                ip xfrm policy delete src "$OLD_LOCAL/$OLD_PFX"  dst "$OLD_REMOTE/$OLD_PFX" proto tcp dport "$OLD_PORT" dir out 2>/dev/null || true
                ip xfrm policy delete src "$OLD_REMOTE/$OLD_PFX" dst "$OLD_LOCAL/$OLD_PFX"  proto tcp sport "$OLD_PORT" dir in 2>/dev/null || true
                [[ -n $OLD_SPI_KH2IR ]] && ip xfrm state delete src "$OLD_LOCAL"  dst "$OLD_REMOTE" proto esp spi "$OLD_SPI_KH2IR" 2>/dev/null || true
                [[ -n $OLD_SPI_IR2KH ]] && ip xfrm state delete src "$OLD_REMOTE" dst "$OLD_LOCAL"  proto esp spi "$OLD_SPI_IR2KH" 2>/dev/null || true
            fi
        fi
        rm -f "$XFRM_STATE_FILE"
    fi
    return 0
}

xfrm_up() {
    xfrm_down
    [[ $PROTO == tcp-xfrm-nat ]] || return 0
    xfrm_resolve_endpoints
    local m
    for m in xfrm_user xfrm_algo esp4 esp6 xfrm4_mode_transport xfrm6_mode_transport gcm aes udp_tunnel; do
        modprobe "$m" 2>/dev/null || true
    done

    local ksrc="${XFRM_KEY:-$TOKEN}" h_ir h_kh spi_ir2kh spi_kh2ir key_ir2kh key_kh2ir s_ir s_kh
    h_ir=$(printf '%s' "IR2KH|SPI|$ksrc" | sha256sum | cut -c1-8)
    h_kh=$(printf '%s' "KH2IR|SPI|$ksrc" | sha256sum | cut -c1-8)
    spi_ir2kh=$(printf '0x%08x' $(( (0x$h_ir & 0x6fffffff) | 0x10000000 )))
    spi_kh2ir=$(printf '0x%08x' $(( (0x$h_kh & 0x6fffffff) | 0x10000000 )))
    if [[ $spi_ir2kh == "$spi_kh2ir" ]]; then
        spi_kh2ir=$(printf '0x%08x' $(( (spi_ir2kh + 1) & 0x7fffffff )))
    fi
    key_ir2kh=$(printf '%s' "IR2KH|KEY|$ksrc" | sha256sum | cut -d' ' -f1)
    s_ir=$(printf '%s' "IR2KH|SALT|$ksrc" | sha256sum | cut -c1-8)
    key_kh2ir=$(printf '%s' "KH2IR|KEY|$ksrc" | sha256sum | cut -d' ' -f1)
    s_kh=$(printf '%s' "KH2IR|SALT|$ksrc" | sha256sum | cut -c1-8)

    local -a encap_args=()
    if [[ ${XFRM_NATT:-1} == 1 ]]; then
        encap_args=(encap espinudp "$XFRM_NATT_PORT" "$XFRM_NATT_PORT" "$X_OADDR")
    fi

    # Record state first so partial failures still clean up accurately on down/restart.
    {
        printf 'OLD_ROLE=%q\n'      "$ROLE"
        printf 'OLD_LOCAL=%q\n'     "$X_LOCAL"
        printf 'OLD_REMOTE=%q\n'    "$X_REMOTE"
        printf 'OLD_PFX=%q\n'       "$X_PFX"
        printf 'OLD_PORT=%q\n'      "$CTRL_PORT"
        printf 'OLD_SPI_IR2KH=%q\n' "$spi_ir2kh"
        printf 'OLD_SPI_KH2IR=%q\n' "$spi_kh2ir"
    } > "$XFRM_STATE_FILE"

    if [[ $ROLE == iran ]]; then
        ip xfrm state add src "$X_LOCAL" dst "$X_REMOTE" proto esp spi "$spi_ir2kh" reqid "$XFRM_REQID" mode transport \
            replay-window 64 aead 'rfc4106(gcm(aes))' "0x${key_ir2kh}${s_ir}" 128 "${encap_args[@]}" || return 1
        ip xfrm state add src "$X_REMOTE" dst "$X_LOCAL" proto esp spi "$spi_kh2ir" reqid "$XFRM_REQID" mode transport \
            replay-window 64 aead 'rfc4106(gcm(aes))' "0x${key_kh2ir}${s_kh}" 128 "${encap_args[@]}" || return 1
        ip xfrm policy add src "$X_REMOTE/$X_PFX" dst "$X_LOCAL/$X_PFX" proto tcp dport "$CTRL_PORT" dir in priority 100 \
            tmpl src "$X_REMOTE" dst "$X_LOCAL" proto esp spi "$spi_kh2ir" reqid "$XFRM_REQID" mode transport || return 1
        ip xfrm policy add src "$X_LOCAL/$X_PFX" dst "$X_REMOTE/$X_PFX" proto tcp sport "$CTRL_PORT" dir out priority 100 \
            tmpl src "$X_LOCAL" dst "$X_REMOTE" proto esp spi "$spi_ir2kh" reqid "$XFRM_REQID" mode transport || return 1
    else
        ip xfrm state add src "$X_LOCAL" dst "$X_REMOTE" proto esp spi "$spi_kh2ir" reqid "$XFRM_REQID" mode transport \
            replay-window 64 aead 'rfc4106(gcm(aes))' "0x${key_kh2ir}${s_kh}" 128 "${encap_args[@]}" || return 1
        ip xfrm state add src "$X_REMOTE" dst "$X_LOCAL" proto esp spi "$spi_ir2kh" reqid "$XFRM_REQID" mode transport \
            replay-window 64 aead 'rfc4106(gcm(aes))' "0x${key_ir2kh}${s_ir}" 128 "${encap_args[@]}" || return 1
        ip xfrm policy add src "$X_LOCAL/$X_PFX" dst "$X_REMOTE/$X_PFX" proto tcp dport "$CTRL_PORT" dir out priority 100 \
            tmpl src "$X_LOCAL" dst "$X_REMOTE" proto esp spi "$spi_kh2ir" reqid "$XFRM_REQID" mode transport || return 1
        ip xfrm policy add src "$X_REMOTE/$X_PFX" dst "$X_LOCAL/$X_PFX" proto tcp sport "$CTRL_PORT" dir in priority 100 \
            tmpl src "$X_REMOTE" dst "$X_LOCAL" proto esp spi "$spi_ir2kh" reqid "$XFRM_REQID" mode transport || return 1
    fi
    return 0
}

apply_rules() {
    local m pub outer_proto=47
    [[ $LINK_TYPE == ipip ]] && outer_proto=4

    if [[ $LINK_TYPE == direct ]]; then
        # Direct mode: open control port on TUN_IR_IP (Iran) and allow outbound/return on Kharej.
        if [[ $ROLE == iran ]]; then
            if { [[ $CORE == frp ]] && ctrl_is_udp; } || [[ $CORE == backhaul && $PROTO == udp ]]; then
                fw_accept_dst_dport "$TUN_IR_IP" udp "$CTRL_PORT"
                fw_accept_dst_dport "$TUN_IR_IP" tcp "$CTRL_PORT"
            elif ctrl_is_udp; then
                fw_accept_dst_dport "$TUN_IR_IP" udp "$CTRL_PORT"
            else
                fw_accept_dst_dport "$TUN_IR_IP" tcp "$CTRL_PORT"
            fi
            if [[ $IP_VER == 6 ]]; then
                ipt6_ensure filter INPUT -p icmpv6 -j ACCEPT
            fi
        else
            if [[ $IP_VER == 6 ]]; then
                ipt6_ensure filter INPUT -p icmpv6 -j ACCEPT
                if [[ $CORE == backhaul && $PROTO == udp ]]; then
                    ipt6_ensure filter OUTPUT -d "$REMOTE_IP" -p udp --dport "$CTRL_PORT" -j ACCEPT
                    ipt6_ensure filter INPUT  -s "$REMOTE_IP" -p udp --sport "$CTRL_PORT" -j ACCEPT
                    ipt6_ensure filter OUTPUT -d "$REMOTE_IP" -p tcp --dport "$CTRL_PORT" -j ACCEPT
                    ipt6_ensure filter INPUT  -s "$REMOTE_IP" -p tcp --sport "$CTRL_PORT" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
                elif ctrl_is_udp; then
                    ipt6_ensure filter OUTPUT -d "$REMOTE_IP" -p udp --dport "$CTRL_PORT" -j ACCEPT
                    ipt6_ensure filter INPUT  -s "$REMOTE_IP" -p udp --sport "$CTRL_PORT" -j ACCEPT
                else
                    ipt6_ensure filter OUTPUT -d "$REMOTE_IP" -p tcp --dport "$CTRL_PORT" -j ACCEPT
                    ipt6_ensure filter INPUT  -s "$REMOTE_IP" -p tcp --sport "$CTRL_PORT" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
                fi
            else
                if [[ $CORE == backhaul && $PROTO == udp ]]; then
                    ipt_ensure filter OUTPUT -d "$REMOTE_IP" -p udp --dport "$CTRL_PORT" -j ACCEPT
                    ipt_ensure filter INPUT  -s "$REMOTE_IP" -p udp --sport "$CTRL_PORT" -j ACCEPT
                    ipt_ensure filter OUTPUT -d "$REMOTE_IP" -p tcp --dport "$CTRL_PORT" -j ACCEPT
                    ipt_ensure filter INPUT  -s "$REMOTE_IP" -p tcp --sport "$CTRL_PORT" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
                elif ctrl_is_udp; then
                    ipt_ensure filter OUTPUT -d "$REMOTE_IP" -p udp --dport "$CTRL_PORT" -j ACCEPT
                    ipt_ensure filter INPUT  -s "$REMOTE_IP" -p udp --sport "$CTRL_PORT" -j ACCEPT
                else
                    ipt_ensure filter OUTPUT -d "$REMOTE_IP" -p tcp --dport "$CTRL_PORT" -j ACCEPT
                    ipt_ensure filter INPUT  -s "$REMOTE_IP" -p tcp --sport "$CTRL_PORT" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
                fi
            fi
        fi
    else
        # GRE / GRETAP / IPIP / ICMP mode: allow outer IP protocol + inner IPv4 traffic.
        if [[ $LINK_TYPE == icmp ]]; then
            if [[ $IP_VER == 6 ]]; then
                ipt6_ensure filter INPUT  -p icmpv6 -j ACCEPT
                ipt6_ensure filter OUTPUT -p icmpv6 -j ACCEPT
                ipt6_ensure filter OUTPUT -d "$REMOTE_IP" -p icmpv6 --icmpv6-type echo-reply -m mark ! --mark 0xb1c7 -j DROP 2>/dev/null || true
            else
                ipt_ensure filter INPUT  -p icmp -s "$REMOTE_IP" -j ACCEPT
                ipt_ensure filter OUTPUT -p icmp -d "$REMOTE_IP" -j ACCEPT
                ipt_ensure filter OUTPUT -d "$REMOTE_IP" -p icmp --icmp-type echo-reply -m mark ! --mark 0xb1c7 -j DROP 2>/dev/null || true
            fi
        elif [[ $IP_VER == 6 ]]; then
            ipt6_ensure filter INPUT  -p icmpv6 -j ACCEPT
            ipt6_ensure filter OUTPUT -p icmpv6 -j ACCEPT
            ipt6_ensure filter INPUT  -p "$outer_proto" -s "$REMOTE_IP" -j ACCEPT
            ipt6_ensure filter OUTPUT -p "$outer_proto" -d "$REMOTE_IP" -j ACCEPT
        else
            ipt_ensure filter INPUT  -p icmp -s "$REMOTE_IP" -j ACCEPT
            ipt_ensure filter INPUT  -p "$outer_proto" -s "$REMOTE_IP" -j ACCEPT
            ipt_ensure filter OUTPUT -p "$outer_proto" -d "$REMOTE_IP" -j ACCEPT
        fi
        ipt_ensure filter INPUT   -i "$IFACE" -j ACCEPT
        ipt_ensure filter OUTPUT  -o "$IFACE" -j ACCEPT
        ipt_ensure filter FORWARD -i "$IFACE" -j ACCEPT
        ipt_ensure filter FORWARD -o "$IFACE" -j ACCEPT

        # --- mangle: MSS clamp (only meaningful with the extra GRE/GRETAP/IPIP/ICMP header)
        ipt_ensure mangle FORWARD -o "$IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$MSS_VAL"
        ipt_ensure mangle FORWARD -i "$IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$MSS_VAL"
        ipt_ensure mangle OUTPUT  -o "$IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$MSS_VAL"
        ipt_ensure mangle INPUT   -i "$IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$MSS_VAL"
    fi

    if [[ $ROLE == iran ]]; then
        # Forwarded ports listen dual-stack ([::]:pub or 0.0.0.0:pub) directly on the
        # core server so both IPv4 and IPv6 clients are handled natively without NAT.
        for m in $PORTS; do
            pub=${m%%=*}
            if [[ $FWD_TCP == 1 ]]; then
                fw_accept_fwd_port tcp "$pub"
            fi
            if [[ $FWD_UDP == 1 ]]; then
                fw_accept_fwd_port udp "$pub"
            fi
        done
        # tunnel traffic must never be touched by any other DNAT/REDIRECT rule on the box.
        if [[ $LINK_TYPE != direct ]]; then
            ipt_ensure nat PREROUTING -i "$IFACE" -j ACCEPT
        fi
    elif [[ $LINK_TYPE != direct ]]; then
        ipt_ensure nat OUTPUT -o "$IFACE" -j ACCEPT
    fi

    # TUN + IPX + BIP firewall rules: outer IPv4 protocol (default 58 / 0x3A) + inner ipx1 interface
    if [[ $PROTO == tun-ipx-bip ]]; then
        local ipx_rem="$REMOTE_IP"
        [[ $LINK_TYPE != direct ]] && ipx_rem="$PEER_IP"
        ipt_ensure filter INPUT  -p "$BIP_PROTO" -s "$ipx_rem" -j ACCEPT
        ipt_ensure filter OUTPUT -p "$BIP_PROTO" -d "$ipx_rem" -j ACCEPT
        ipt_ensure filter INPUT   -i "$IPX_IFACE" -j ACCEPT
        ipt_ensure filter OUTPUT  -o "$IPX_IFACE" -j ACCEPT
        ipt_ensure filter FORWARD -i "$IPX_IFACE" -j ACCEPT
        ipt_ensure filter FORWARD -o "$IPX_IFACE" -j ACCEPT
        ipt_ensure mangle FORWARD -o "$IPX_IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$MSS_VAL"
        ipt_ensure mangle FORWARD -i "$IPX_IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$MSS_VAL"
        ipt_ensure mangle OUTPUT  -o "$IPX_IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$MSS_VAL"
        ipt_ensure mangle INPUT   -i "$IPX_IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$MSS_VAL"
        if [[ $ROLE == iran ]]; then
            ipt_ensure nat PREROUTING -i "$IPX_IFACE" -j ACCEPT
        else
            ipt_ensure nat OUTPUT -o "$IPX_IFACE" -j ACCEPT
        fi
    fi

    # XFRM + NAT / NAT-T firewall, MSS clamp, and NAT exemptions for tcp-xfrm-nat
    if [[ $PROTO == tcp-xfrm-nat ]]; then
        xfrm_resolve_endpoints
        if (( X_IS_V6 == 1 )); then
            if [[ ${XFRM_NATT:-1} == 1 ]]; then
                ipt6_ensure filter INPUT  -p udp -s "$X_REMOTE" --dport "$XFRM_NATT_PORT" -j ACCEPT
                ipt6_ensure filter OUTPUT -p udp -d "$X_REMOTE" --dport "$XFRM_NATT_PORT" -j ACCEPT
                ipt6_ensure filter INPUT  -p udp -s "$X_REMOTE" --sport "$XFRM_NATT_PORT" -j ACCEPT
                ipt6_ensure filter OUTPUT -p udp -d "$X_REMOTE" --sport "$XFRM_NATT_PORT" -j ACCEPT
            else
                ipt6_ensure filter INPUT  -p 50 -s "$X_REMOTE" -j ACCEPT
                ipt6_ensure filter OUTPUT -p 50 -d "$X_REMOTE" -j ACCEPT
            fi
            ipt6_ensure mangle OUTPUT -p tcp --dport "$CTRL_PORT" --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$X_MSS"
            ipt6_ensure mangle OUTPUT -p tcp --sport "$CTRL_PORT" --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$X_MSS"
            ipt6_ensure mangle INPUT  -p tcp --dport "$CTRL_PORT" --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$X_MSS"
            ipt6_ensure mangle INPUT  -p tcp --sport "$CTRL_PORT" --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$X_MSS"
            ipt6_ensure nat PREROUTING  -m policy --dir in  --pol ipsec -j ACCEPT 2>/dev/null || true
            ipt6_ensure nat POSTROUTING -m policy --dir out --pol ipsec -j ACCEPT 2>/dev/null || true
        else
            if [[ ${XFRM_NATT:-1} == 1 ]]; then
                ipt_ensure filter INPUT  -p udp -s "$X_REMOTE" --dport "$XFRM_NATT_PORT" -j ACCEPT
                ipt_ensure filter OUTPUT -p udp -d "$X_REMOTE" --dport "$XFRM_NATT_PORT" -j ACCEPT
                ipt_ensure filter INPUT  -p udp -s "$X_REMOTE" --sport "$XFRM_NATT_PORT" -j ACCEPT
                ipt_ensure filter OUTPUT -p udp -d "$X_REMOTE" --sport "$XFRM_NATT_PORT" -j ACCEPT
                ipt_ensure nat PREROUTING -p udp -s "$X_REMOTE" --dport "$XFRM_NATT_PORT" -j ACCEPT 2>/dev/null || true
                ipt_ensure nat OUTPUT     -p udp -d "$X_REMOTE" --dport "$XFRM_NATT_PORT" -j ACCEPT 2>/dev/null || true
            else
                ipt_ensure filter INPUT  -p 50 -s "$X_REMOTE" -j ACCEPT
                ipt_ensure filter OUTPUT -p 50 -d "$X_REMOTE" -j ACCEPT
            fi
            ipt_ensure mangle OUTPUT -p tcp --dport "$CTRL_PORT" --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$X_MSS"
            ipt_ensure mangle OUTPUT -p tcp --sport "$CTRL_PORT" --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$X_MSS"
            ipt_ensure mangle INPUT  -p tcp --dport "$CTRL_PORT" --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$X_MSS"
            ipt_ensure mangle INPUT  -p tcp --sport "$CTRL_PORT" --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$X_MSS"
            ipt_ensure nat PREROUTING  -m policy --dir in  --pol ipsec -j ACCEPT 2>/dev/null || true
            ipt_ensure nat POSTROUTING -m policy --dir out --pol ipsec -j ACCEPT 2>/dev/null || true
        fi
    fi
}

has_self_ip() { ip -4 addr show dev "$IFACE" 2>/dev/null | grep -q "inet $SELF_IP/"; }

has_direct_self_ip() {
    if [[ $SELF_IP == *:* ]]; then
        ip -6 addr show 2>/dev/null | grep -q "inet6 ${SELF_IP}/" && \
            ! ip -6 addr show 2>/dev/null | grep "inet6 ${SELF_IP}/" | grep -q "tentative"
    else
        ip -4 addr show 2>/dev/null | grep -q "inet ${SELF_IP}/"
    fi
}

case "$1" in
    up)
        purge_rules
        # Allow dual-stack [::] sockets to accept both IPv4 and IPv6 connections.
        if has_ipv6; then
            sysctl -qw net.ipv6.bindv6only=0 2>/dev/null
            [[ $IP_VER == 6 && $LINK_TYPE == direct ]] && sysctl -qw net.ipv6.ip_nonlocal_bind=1 2>/dev/null
        fi
        if [[ $LINK_TYPE == icmp ]]; then
            # icmp-tun.service creates and configures icmp1 via /dev/net/tun.
            ip link del gretun1 2>/dev/null
            ip link del gretap1 2>/dev/null
            ip link del ipip1 2>/dev/null
            modprobe tun 2>/dev/null || true
            for _ in $(seq 1 15); do has_self_ip && break; sleep 1; done
            if ! has_self_ip; then
                echo "ERROR: $IFACE has no $SELF_IP address (check: journalctl -u icmp-tun.service -n 20)" >&2
                exit 1
            fi
            phys_if=""
            if [[ $IP_VER == 6 ]]; then
                phys_if=$(ip -6 route get "$REMOTE_IP" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n1)
            else
                phys_if=$(ip -4 route get "$REMOTE_IP" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n1)
            fi
            ip route replace "$PEER_IP/32" dev "$IFACE" src "$SELF_IP" 2>/dev/null
            sysctl -qw "net.ipv4.ip_forward=1" 2>/dev/null
            sysctl -qw "net.ipv4.conf.all.rp_filter=0" 2>/dev/null
            sysctl -qw "net.ipv4.conf.default.rp_filter=0" 2>/dev/null
            sysctl -qw "net.ipv4.conf.$IFACE.rp_filter=0" 2>/dev/null
            [[ -n $phys_if ]] && sysctl -qw "net.ipv4.conf.$phys_if.rp_filter=0" 2>/dev/null
        elif [[ $LINK_TYPE != direct ]]; then
            if [[ $LINK_TYPE == ipip ]]; then
                if [[ $IP_VER == 6 ]]; then
                    modprobe ip6_tunnel 2>/dev/null
                else
                    modprobe tunnel4 2>/dev/null
                    modprobe ipip 2>/dev/null
                fi
            else
                modprobe gre 2>/dev/null
                modprobe ip_gre 2>/dev/null
                if [[ $IP_VER == 6 ]]; then
                    modprobe ip6_tunnel 2>/dev/null
                    modprobe ip6_gre 2>/dev/null
                fi
            fi
            # Remove gretun1, gretap1 AND ipip1 so switching link types never leaves
            # a stale interface stealing protocol-47 / protocol-4 packets or SELF_IP.
            ip link del gretun1 2>/dev/null
            ip link del gretap1 2>/dev/null
            ip link del ipip1 2>/dev/null
            [[ -n $IFACE ]] && ip link del "$IFACE" 2>/dev/null

            # Detect physical egress interface & handle 1:1 NAT cloud VPSes where LOCAL_IP
            # is not assigned directly to any NIC on the box.
            phys_if=""
            phys_src=""
            bind_local="$LOCAL_IP"
            if [[ $IP_VER == 6 ]]; then
                phys_if=$(ip -6 route get "$REMOTE_IP" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n1)
                phys_src=$(ip -6 route get "$REMOTE_IP" 2>/dev/null | sed -n 's/.* src \([0-9A-Fa-f:]*\).*/\1/p' | head -n1)
                if [[ -n $phys_src && $phys_src != fe80:* ]] && ! ip -6 addr show 2>/dev/null | grep -qi "inet6 ${LOCAL_IP}/"; then
                    echo "WARN: LOCAL_IP $LOCAL_IP is not assigned on this host (1:1 NAT?); using outbound src $phys_src for tunnel local endpoint." >&2
                    bind_local="$phys_src"
                fi
                created=0
                if [[ $LINK_TYPE == ipip ]]; then
                    # ip6tnl mode ipip6 encapsulates IPv4 inside IPv6 (Next Header 4).
                    # encaplimit none strips the IPv6 DSTOPS extension header for clean -p 4 matching.
                    if [[ -n $phys_if ]] && ip -6 link add "$IFACE" type ip6tnl mode ipip6 local "$bind_local" remote "$REMOTE_IP" dev "$phys_if" hoplimit 255 encaplimit none 2>/dev/null; then
                        created=1
                    elif ip -6 link add "$IFACE" type ip6tnl mode ipip6 local "$bind_local" remote "$REMOTE_IP" hoplimit 255 encaplimit none 2>/dev/null; then
                        created=1
                    elif ip -6 link add "$IFACE" type ip6tnl mode ipip6 local "$bind_local" remote "$REMOTE_IP" hoplimit 255 2>/dev/null; then
                        created=1
                        echo "WARN: kernel rejected 'encaplimit none'; IPv6 DSTOPS header (60) may break strict -p 4 firewall rules." >&2
                    fi
                    if (( created == 0 )); then
                        echo "ERROR: cannot create $IFACE (type ip6tnl mode ipip6). Possible causes: IPv6 tunnel support (ip6_tunnel) is missing on this VPS/kernel," >&2
                        echo "       LOCAL_IP $bind_local is not an address of this host, or another ip6tnl tunnel with the same local/remote pair already exists." >&2
                        exit 1
                    fi
                else
                    case $LINK_TYPE in gre) kind=ip6gre ;; *) kind=ip6gretap ;; esac
                    # encaplimit none strips the IPv6 DSTOPS extension header so Next Header
                    # is directly 47 (GRE) - critical for ip6tables matching and ISP firewalls.
                    if [[ -n $phys_if ]] && ip -6 link add "$IFACE" type "$kind" local "$bind_local" remote "$REMOTE_IP" dev "$phys_if" hoplimit 255 encaplimit none 2>/dev/null; then
                        created=1
                    elif ip -6 link add "$IFACE" type "$kind" local "$bind_local" remote "$REMOTE_IP" hoplimit 255 encaplimit none 2>/dev/null; then
                        created=1
                    elif ip -6 link add "$IFACE" type "$kind" local "$bind_local" remote "$REMOTE_IP" hoplimit 255 2>/dev/null; then
                        created=1
                        echo "WARN: kernel rejected 'encaplimit none'; IPv6 DSTOPS header (60) may break strict -p 47 firewall rules." >&2
                    fi
                    if (( created == 0 )); then
                        echo "ERROR: cannot create $IFACE (type $kind). Possible causes: IPv6 GRE support (ip6_gre/ip6_tunnel) is missing on this VPS/kernel," >&2
                        echo "       LOCAL_IP $bind_local is not an address of this host, or another $kind tunnel with the same local/remote pair already exists." >&2
                        exit 1
                    fi
                fi
            else
                phys_if=$(ip -4 route get "$REMOTE_IP" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n1)
                phys_src=$(ip -4 route get "$REMOTE_IP" 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1)
                if [[ -n $phys_src ]] && ! ip -4 addr show 2>/dev/null | grep -q "inet ${LOCAL_IP}/"; then
                    echo "WARN: LOCAL_IP $LOCAL_IP is not assigned on this host (1:1 NAT?); using outbound src $phys_src for tunnel local endpoint." >&2
                    bind_local="$phys_src"
                fi
                case $LINK_TYPE in
                    gre)  kind=gre ;;
                    ipip) kind=ipip ;;
                    *)    kind=gretap ;;
                esac
                created=0
                if [[ -n $phys_if ]] && ip link add "$IFACE" type "$kind" local "$bind_local" remote "$REMOTE_IP" dev "$phys_if" ttl 255 2>/dev/null; then
                    created=1
                elif ip link add "$IFACE" type "$kind" local "$bind_local" remote "$REMOTE_IP" ttl 255 2>/dev/null; then
                    created=1
                fi
                if (( created == 0 )); then
                    if [[ $LINK_TYPE == ipip ]]; then
                        echo "ERROR: cannot create $IFACE (type ipip). Possible causes: IPIP support (ipip/tunnel4) is missing on this VPS/kernel," >&2
                    else
                        echo "ERROR: cannot create $IFACE (type $kind). Possible causes: GRE support (ip_gre) is missing on this VPS/kernel," >&2
                    fi
                    echo "       LOCAL_IP $bind_local is not an address of this host, or another $kind tunnel with the same local/remote pair already exists." >&2
                    exit 1
                fi
            fi
            ip addr add "$SELF_IP/$PFX" dev "$IFACE" || exit 1
            if [[ $LINK_TYPE == gretap ]]; then
                ip link set "$IFACE" arp on multicast on mtu "$MTU_VAL" up || exit 1
                sysctl -qw "net.ipv4.conf.$IFACE.arp_ignore=0" 2>/dev/null
                sysctl -qw "net.ipv4.conf.$IFACE.arp_announce=0" 2>/dev/null
            else
                ip link set "$IFACE" mtu "$MTU_VAL" up || exit 1
            fi
            # Pin exact /32 route over $IFACE so overlapping DC/VPN/Docker 10.x routes cannot hijack it.
            ip route replace "$PEER_IP/32" dev "$IFACE" src "$SELF_IP" 2>/dev/null
            # Linux uses max(all.rp_filter, iface.rp_filter) - clear all, default, $IFACE, AND physical egress NIC.
            sysctl -qw "net.ipv4.ip_forward=1" 2>/dev/null
            sysctl -qw "net.ipv4.conf.all.rp_filter=0" 2>/dev/null
            sysctl -qw "net.ipv4.conf.default.rp_filter=0" 2>/dev/null
            sysctl -qw "net.ipv4.conf.$IFACE.rp_filter=0" 2>/dev/null
            [[ -n $phys_if ]] && sysctl -qw "net.ipv4.conf.$phys_if.rp_filter=0" 2>/dev/null
        fi
        apply_rules
        if [[ $PROTO == tcp-xfrm-nat ]]; then
            if ! xfrm_up; then
                echo "ERROR: failed to configure Linux XFRM (IPsec ESP AES-256-GCM) states/policies. Check kernel modules (esp4/esp6/xfrm_user/gcm/aes)." >&2
                xfrm_down
                exit 1
            fi
        else
            xfrm_down
        fi
        ;;
    reload)
        purge_rules
        apply_rules
        if [[ $PROTO == tcp-xfrm-nat ]]; then
            xfrm_up || { echo "ERROR: XFRM reload failed." >&2; exit 1; }
        else
            xfrm_down
        fi
        ;;
    down)
        xfrm_down
        purge_rules
        ip link del gretun1 2>/dev/null
        ip link del gretap1 2>/dev/null
        ip link del ipip1 2>/dev/null
        [[ $LINK_TYPE != icmp ]] && ip link del icmp1 2>/dev/null
        [[ -n $IFACE && $LINK_TYPE != icmp ]] && ip link del "$IFACE" 2>/dev/null
        exit 0
        ;;
    prestart)
        if [[ ! -x $CORE_BIN ]]; then
            echo "ERROR: $CORE_BIN is missing or not executable (reinstall it from the menu)" >&2
            exit 1
        fi
        if [[ -n ${CORE_CONF:-} && ! -s $CORE_CONF ]]; then
            echo "ERROR: $CORE_CONF is missing or empty (run Setup again)" >&2
            exit 1
        fi
        if [[ $LINK_TYPE != direct ]]; then
            for _ in $(seq 1 20); do has_self_ip && break; sleep 1; done
            if ! has_self_ip; then
                echo "ERROR: $IFACE has no $SELF_IP address" >&2
                exit 1
            fi
        elif [[ $ROLE == iran ]]; then
            # Wait briefly for IPv6 DAD (tentative -> ready) on boot before binding
            for _ in $(seq 1 15); do has_direct_self_ip && break; sleep 1; done
        fi
        if [[ $PROTO == tun-ipx-bip ]]; then
            for _ in $(seq 1 20); do
                ip -4 addr show dev "$IPX_IFACE" 2>/dev/null | grep -q "inet $IPX_SELF_IP/" && break
                sleep 1
            done
            if ! ip -4 addr show dev "$IPX_IFACE" 2>/dev/null | grep -q "inet $IPX_SELF_IP/"; then
                echo "ERROR: $IPX_IFACE has no $IPX_SELF_IP address (check: journalctl -u ipx-bip.service -n 20)" >&2
                exit 1
            fi
            if [[ $ROLE == kharej ]]; then
                for _ in $(seq 1 6); do
                    ping -4 -c1 -W1 "$IPX_PEER_IP" >/dev/null 2>&1 && break
                    sleep 1
                done
            fi
        elif [[ $ROLE == kharej ]]; then
            tries=10
            [[ $LINK_TYPE == direct ]] && tries=3
            for _ in $(seq 1 "$tries"); do
                if [[ $PEER_IP == *:* ]]; then
                    ping -6 -c1 -W1 "$PEER_IP" >/dev/null 2>&1 && break
                else
                    ping -4 -c1 -W1 "$PEER_IP" >/dev/null 2>&1 && break
                fi
                sleep 1
            done
        fi
        exit 0
        ;;
    *)
        echo "usage: $0 up|down|reload|prestart" >&2
        exit 2
        ;;
esac
CTL_EOF
    } > "$CTL_SH"
    chmod 755 "$CTL_SH"
}

write_units() {
    local other_svc link_after="network-online.target" link_requires="" core_after="$LINK_SVC" core_wants=""
    local natt_bind="$LOCAL_IP" natt_peer="$REMOTE_IP" natt_ka=0
    if [[ $LINK_TYPE != direct ]]; then
        natt_bind="$SELF_IP"
        natt_peer="$PEER_IP"
    fi
    [[ $ROLE == kharej ]] && natt_ka=1

    if [[ $LINK_TYPE == icmp ]]; then
        write_icmp_helper
        cat > "$UNIT_DIR/$ICMP_SVC" <<EOF
[Unit]
Description=ICMP/ICMPv6 Layer-3 TUN daemon (gre-tunnel-manager)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStartPre=-/sbin/modprobe tun
ExecStart=/usr/bin/python3 $ICMP_PY --role $ROLE --iface $IFACE --remote $REMOTE_IP --self-ip $SELF_IP --peer-ip $PEER_IP --pfx $PFX --mtu $MTU_VAL --mode ${ICMP_MODE:-client-server} --key ${ICMP_KEY:-$TOKEN}
Restart=always
RestartSec=2
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
        link_after="network-online.target $ICMP_SVC"
        link_requires="Requires=$ICMP_SVC"
    else
        systemctl stop "$ICMP_SVC" >/dev/null 2>&1
        systemctl disable "$ICMP_SVC" >/dev/null 2>&1
        rm -f "$UNIT_DIR/$ICMP_SVC" "$ICMP_PY"
        ip link del icmp1 2>/dev/null || true
    fi

    cat > "$UNIT_DIR/$LINK_SVC" <<EOF
[Unit]
Description=$LINK_LABEL tunnel and firewall rules (gre-tunnel-manager)
After=$link_after
Wants=network-online.target
${link_requires}

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$CTL_SH up
ExecStop=$CTL_SH down

[Install]
WantedBy=multi-user.target
EOF

    if uses_xfrm_nat && [[ ${XFRM_NATT:-1} == 1 ]]; then
        write_natt_helper
        cat > "$UNIT_DIR/$NATT_SVC" <<EOF
[Unit]
Description=XFRM NAT-T UDP encap helper (gre-tunnel-manager)
After=$LINK_SVC
Requires=$LINK_SVC
PartOf=$LINK_SVC

[Service]
Type=simple
ExecStart=/usr/bin/env python3 $NATT_PY --bind $natt_bind --port $XFRM_NATT_PORT --peer $natt_peer --keepalive $natt_ka
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
        core_after="$LINK_SVC $NATT_SVC"
        core_wants="Wants=$NATT_SVC"
    else
        systemctl stop "$NATT_SVC" >/dev/null 2>&1
        systemctl disable "$NATT_SVC" >/dev/null 2>&1
        rm -f "$UNIT_DIR/$NATT_SVC" "$NATT_PY"
    fi

    if uses_ipx_bip; then
        write_ipx_helper "$IPX_PY"
        local ipx_local="$LOCAL_IP" ipx_remote="$REMOTE_IP"
        if [[ $LINK_TYPE != direct ]]; then
            ipx_local="$SELF_IP"
            ipx_remote="$PEER_IP"
        fi
        local ipx_self="${IPX_IR_IP:-10.201.0.1}" ipx_peer="${IPX_KH_IP:-10.201.0.2}"
        if [[ $ROLE == kharej ]]; then
            ipx_self="${IPX_KH_IP:-10.201.0.2}"
            ipx_peer="${IPX_IR_IP:-10.201.0.1}"
        fi
        cat > "$UNIT_DIR/$IPX_SVC" <<EOF
[Unit]
Description=TUN + IPX + BIP daemon (IPv4 proto ${BIP_PROTO:-58}, RawSocket/BPF/sendmmsg)
After=$LINK_SVC
Requires=$LINK_SVC
PartOf=$LINK_SVC

[Service]
Type=simple
ExecStartPre=-/sbin/modprobe tun
ExecStart=/usr/bin/python3 $IPX_PY --role $ROLE --iface $IPX_IFACE --local $ipx_local --remote $ipx_remote --self-ip $ipx_self --peer-ip $ipx_peer --pfx ${IPX_PFX:-30} --mtu $MTU_VAL --bip-proto ${BIP_PROTO:-58} --ttl ${IPX_TTL:-64} --crypto ${IPX_CRYPTO:-1} --key ${IPX_KEY:-$TOKEN} --batch ${IPX_BATCH:-16} --health-file $IPX_HEALTH_FILE
Restart=always
RestartSec=2
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
        core_after="$LINK_SVC $IPX_SVC"
        core_wants="Wants=$IPX_SVC"
    else
        systemctl stop "$IPX_SVC" >/dev/null 2>&1
        systemctl disable "$IPX_SVC" >/dev/null 2>&1
        rm -f "$UNIT_DIR/$IPX_SVC" "$IPX_PY" "$IPX_HEALTH_FILE"
        ip link del "$IPX_IFACE" 2>/dev/null || true
    fi

    cat > "$UNIT_DIR/$CORE_SVC" <<EOF
[Unit]
Description=$CORE_NAME reverse tunnel over $LINK_LABEL
After=$core_after
Requires=$LINK_SVC
${core_wants}
PartOf=$LINK_SVC
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStartPre=$CTL_SH prestart
ExecStart=$CORE_BIN -c $CORE_CONF
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

    # clean up a leftover v4.0 (ini-based) FRP install, if any
    if [[ $CORE_SVC != "$LEGACY_FRP_SVC" ]]; then
        systemctl disable "$LEGACY_FRP_SVC" >/dev/null 2>&1
        rm -f "$UNIT_DIR/$LEGACY_FRP_SVC"
    fi

    # only one core should auto-start: disable the OTHER core's unit, if it exists
    if [[ $CORE_SVC == "$BACKHAUL_SVC" ]]; then other_svc=$FRP_SVC; else other_svc=$BACKHAUL_SVC; fi
    systemctl stop "$other_svc" >/dev/null 2>&1
    systemctl disable "$other_svc" >/dev/null 2>&1

    systemctl daemon-reload
    systemctl enable "$LINK_SVC" "$CORE_SVC" >/dev/null 2>&1
    if [[ $LINK_TYPE == icmp ]]; then
        systemctl enable "$ICMP_SVC" >/dev/null 2>&1
    fi
    if uses_xfrm_nat && [[ ${XFRM_NATT:-1} == 1 ]]; then
        systemctl enable "$NATT_SVC" >/dev/null 2>&1
    fi
    if uses_ipx_bip; then
        systemctl enable "$IPX_SVC" >/dev/null 2>&1
    fi
}

stop_services() {
    local b
    systemctl stop "$BACKHAUL_SVC" "$FRP_SVC" "$LEGACY_FRP_SVC" "$IPX_SVC" "$NATT_SVC" "$LINK_SVC" "$ICMP_SVC" >/dev/null 2>&1
    for b in "$BACKHAUL_BIN" "$FRPS_BIN" "$FRPC_BIN" "$LEGACY_FRPS_BIN" "$LEGACY_FRPC_BIN"; do
        pkill -f -- "$b -c $CONFIG_DIR/" 2>/dev/null
    done
    return 0
}

# ------------------------------------------------------------------------------
# dependencies + core binaries
# ------------------------------------------------------------------------------
ensure_deps() {
    local cmd
    local -a need=()
    for cmd in ip iptables ss curl tar sha256sum systemctl journalctl; do
        command -v "$cmd" >/dev/null 2>&1 || need+=("$cmd")
    done
    if (( ${#need[@]} > 0 )); then
        info "Missing tools: ${need[*]} - trying to install..."
        if command -v apt-get >/dev/null 2>&1; then
            apt-get update -y -qq >/dev/null 2>&1
            apt-get install -y -qq iproute2 iptables curl tar coreutils iputils-ping >/dev/null 2>&1
        elif command -v dnf >/dev/null 2>&1; then
            dnf install -y -q iproute iptables curl tar coreutils iputils >/dev/null 2>&1
        elif command -v yum >/dev/null 2>&1; then
            yum install -y -q iproute iptables curl tar coreutils iputils >/dev/null 2>&1
        elif command -v apk >/dev/null 2>&1; then
            apk add --no-cache iproute2 iptables curl tar coreutils iputils >/dev/null 2>&1
        fi
        for cmd in "${need[@]}"; do
            if ! command -v "$cmd" >/dev/null 2>&1; then
                err "Required command '$cmd' is still missing - install it manually and retry."
                return 1
            fi
        done
    fi
    command -v ping >/dev/null 2>&1 || warn "'ping' not found: diagnostics will be limited (apt install iputils-ping)."
    return 0
}

ensure_python3() {
    command -v python3 >/dev/null 2>&1 && return 0
    info "python3 is required for Test connections - trying to install..."
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update -y -qq >/dev/null 2>&1
        apt-get install -y -qq python3 >/dev/null 2>&1
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y -q python3 >/dev/null 2>&1
    elif command -v yum >/dev/null 2>&1; then
        yum install -y -q python3 >/dev/null 2>&1
    elif command -v apk >/dev/null 2>&1; then
        apk add --no-cache python3 >/dev/null 2>&1
    fi
    if ! command -v python3 >/dev/null 2>&1; then
        err "python3 could not be installed - install it manually and retry."
        return 1
    fi
    return 0
}

ensure_tls_cert() {
    [[ -s $TLS_CERT && -s $TLS_KEY ]] && return 0
    if ! command -v openssl >/dev/null 2>&1; then
        info "openssl is needed for ${PROTO:-TLS} - trying to install..."
        if command -v apt-get >/dev/null 2>&1; then apt-get install -y -qq openssl >/dev/null 2>&1
        elif command -v dnf >/dev/null 2>&1; then dnf install -y -q openssl >/dev/null 2>&1
        elif command -v yum >/dev/null 2>&1; then yum install -y -q openssl >/dev/null 2>&1
        elif command -v apk >/dev/null 2>&1; then apk add --no-cache openssl >/dev/null 2>&1
        fi
    fi
    mkdir -p "$CONFIG_DIR"
    if ! openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
            -subj "/CN=localhost" -keyout "$TLS_KEY" -out "$TLS_CERT" >/dev/null 2>&1; then
        err "Could not generate the TLS certificate (is openssl installed?)."
        return 1
    fi
    chmod 600 "$TLS_KEY"
    ok "Self-signed TLS certificate created ($TLS_CERT)."
}

is_elf() { [[ -s $1 && "$(head -c4 "$1" 2>/dev/null | od -An -tx1 | tr -d ' \n')" == "7f454c46" ]]; }

install_binary_file() { # $1 = .tar.gz archive or raw ELF binary  (uses CORE_TAR_NAME / CORE_BIN)
    local src=$1 tmp found rc
    tmp=$(mktemp -d) || return 1
    if tar -tzf "$src" >/dev/null 2>&1; then
        tar -xzf "$src" -C "$tmp" || { rm -rf "$tmp"; return 1; }
        found=$(find "$tmp" -type f -name "$CORE_TAR_NAME" | head -n1)
        if [[ -z $found ]] || ! is_elf "$found"; then
            err "No valid '$CORE_TAR_NAME' executable inside the archive."
            rm -rf "$tmp"
            return 1
        fi
    elif is_elf "$src"; then
        found=$src
    else
        err "The file is neither a .tar.gz archive nor a Linux executable (an HTML error page?)."
        rm -rf "$tmp"
        return 1
    fi
    install -m 755 "$found" "$CORE_BIN.new" && mv -f "$CORE_BIN.new" "$CORE_BIN"
    rc=$?
    rm -rf "$tmp"
    return $rc
}

download_to() { # url file
    curl -fL --connect-timeout 15 --max-time 240 -o "$2" "$1" 2>/dev/null && [[ -s $2 ]]
}

bin_version() { timeout 3 "$CORE_BIN" -v 2>&1 | head -n1; }

show_bin_info() {
    local v
    if [[ ! -x $CORE_BIN ]]; then
        err "$CORE_NAME binary not installed ($CORE_BIN)."
        return 1
    fi
    v=$(bin_version)
    echo "    path    : $CORE_BIN"
    echo "    version : $v"
    echo "    size    : $(stat -c %s "$CORE_BIN") bytes"
    echo "    sha256  : $(sha256sum "$CORE_BIN" | cut -d' ' -f1)"
    warn "Iran and Kharej MUST run the same binary: compare the sha256 above on both servers."
}

fetch_core_binary() { # [force]
    local force=${1:-0} arch url tmp src
    mkdir -p "$CONFIG_DIR"
    if [[ $force != 1 ]] && [[ -x $CORE_BIN ]] && is_elf "$CORE_BIN"; then
        ok "$CORE_NAME binary already installed."
        show_bin_info
        return 0
    fi

    case "$(uname -m)" in
        x86_64|amd64)  arch="amd64" ;;
        aarch64|arm64) arch="arm64" ;;
        *) err "Unsupported architecture: $(uname -m)"; return 1 ;;
    esac
    case $CORE in
        frp)
            if [[ $arch == amd64 ]]; then
                url="$FRP_AMD64_URL"
            else
                url="$FRP_ARM64_URL"
            fi
            ;;
        *)
            if [[ $arch == amd64 ]]; then
                url="$BACKHAUL_AMD64_URL"
            else
                url="$BACKHAUL_ARM64_URL"
            fi
            ;;
    esac

    tmp=$(mktemp) || return 1
    info "Downloading $url"
    if download_to "$url" "$tmp" && install_binary_file "$tmp"; then
        rm -f "$tmp"
        ok "$CORE_NAME installed."
        show_bin_info
        return 0
    fi
    rm -f "$tmp"
    warn "GitHub download failed (blocked / offline?)."

    if [[ $CORE == backhaul ]] && [[ -x $LEGACY_BIN ]] && is_elf "$LEGACY_BIN"; then
        warn "Found an existing binary at $LEGACY_BIN (probably installed by another script)."
        if ask_yn "Copy and use it for this tunnel?" n; then
            if install_binary_file "$LEGACY_BIN"; then
                ok "Copied."
                show_bin_info
                return 0
            fi
        fi
    fi

    warn "Give a direct URL or a local path of the .tar.gz release archive (or the raw '$CORE_TAR_NAME' binary). Empty = abort."
    ask src "URL or path" ""
    [[ -n $src ]] || return 1
    if [[ -f $src ]]; then
        install_binary_file "$src" || return 1
    elif [[ $src =~ ^https?:// ]]; then
        tmp=$(mktemp) || return 1
        if download_to "$src" "$tmp" && install_binary_file "$tmp"; then
            rm -f "$tmp"
        else
            rm -f "$tmp"
            err "Download/installation failed."
            return 1
        fi
    else
        err "Not a file and not an http(s) URL."
        return 1
    fi
    ok "$CORE_NAME installed."
    show_bin_info
}

# download helper for Test connections that preserves caller globals
ensure_bench_binary() { # core(backhaul|frp) role(iran|kharej)
    local target_core=$1 target_role=$2 rc=0
    (
        CORE=$target_core
        ROLE=$target_role
        set_core_vars
        if [[ -x $CORE_BIN ]] && is_elf "$CORE_BIN"; then
            exit 0
        fi
        fetch_core_binary 0
    ) || rc=$?
    return $rc
}

# ------------------------------------------------------------------------------
# interactive choices shared by setup / update
# ------------------------------------------------------------------------------
choose_ipver() {
    local c
    echo
    info "Underlay IP version - the public IP each server uses to reach the other (must be the same on both servers):"
    echo "   1) IPv4"
    echo "   2) IPv6"
    MENU_MAX=2
    ask_valid c "Select underlay IP version" "1" valid_menu "Enter 1 or 2."
    if (( 10#$c == 2 )); then IP_VER=6; else IP_VER=4; fi
    if [[ $IP_VER == 6 ]]; then
        if ! has_ipv6; then
            err "IPv6 appears disabled in the kernel on this host - enable IPv6 first."
            return 1
        fi
        if ! command -v ip6tables >/dev/null 2>&1; then
            err "ip6tables was not found (it normally ships together with iptables) - install it and run Setup again."
            return 1
        fi
    fi
}

choose_core() {
    local i c def="1" tag=""
    local bcore="" bproto="" bscore=""
    if load_last_bench; then
        bcore=$BENCH_BEST_CORE
        bproto=$BENCH_BEST_PROTO
        bscore=$BENCH_BEST_SCORE
    fi
    echo
    info "Tunnel core (must be the same on both servers):"
    for i in "${!CORES[@]}"; do
        tag=""
        if [[ -n $bcore && ${CORES[i]} == "$bcore" ]]; then
            def=$((i + 1))
            tag=" ${GREEN}[recommended: $bcore/$bproto, score $bscore]${NC}"
        fi
        printf '   %d) %-9s %s%b\n' $((i + 1)) "${CORES[i]}" "${CORE_DESCS[i]}" "$tag"
    done
    MENU_MAX=${#CORES[@]}
    ask_valid c "Select core" "$def" valid_menu "Enter a number from 1 to $MENU_MAX."
    CORE=${CORES[$((10#$c - 1))]}
}

choose_link() {
    local i c
    echo
    info "Tunnel link type (must be the same on both servers):"
    for i in "${!LINK_TYPES[@]}"; do
        printf '   %d) %-8s %s\n' $((i + 1)) "${LINK_TYPES[i]}" "${LINK_TYPE_DESCS[i]}"
    done
    MENU_MAX=${#LINK_TYPES[@]}
    ask_valid c "Select link type" "2" valid_menu "Enter a number from 1 to $MENU_MAX."
    LINK_TYPE=${LINK_TYPES[$((10#$c - 1))]}
}

choose_ipset() {
    local c i custom_opt
    echo
    info "Local tunnel IP pair - used by the core to connect server <-> client and to carry the tunnel traffic:"
    for i in "${!IPSET_IR[@]}"; do
        printf '   %2d) Iran %-15s <->  Kharej %-15s (/%s)\n' $((i + 1)) "${IPSET_IR[i]}" "${IPSET_KH[i]}" "${IPSET_PFX[i]}"
    done
    custom_opt=$(( ${#IPSET_IR[@]} + 1 ))
    printf '   %2d) Custom IPv4 pair (use if presets conflict with your datacenter/VPN/LAN)\n' "$custom_opt"
    MENU_MAX=$custom_opt
    ask_valid c "Select IP pair (must be the same on both servers)" "1" valid_menu "Enter a number from 1 to $MENU_MAX."
    if (( 10#$c == custom_opt )); then
        ask_valid TUN_IR_IP "Enter Iran local tunnel IPv4" "192.168.88.1" valid_ipv4 "Not a valid IPv4 address."
        ask_valid TUN_KH_IP "Enter Kharej local tunnel IPv4" "192.168.88.2" valid_ipv4 "Not a valid IPv4 address."
        ask_valid PFX "Enter prefix length (e.g. 30)" "30" valid_pfx4 "Prefix must be 8-30."
        if [[ $TUN_IR_IP == "$TUN_KH_IP" ]]; then
            err "Iran and Kharej tunnel IPs cannot be identical."
            return 1
        fi
        return 0
    fi
    c=$((10#$c - 1))
    TUN_IR_IP=${IPSET_IR[c]}
    TUN_KH_IP=${IPSET_KH[c]}
    PFX=${IPSET_PFX[c]}
}

choose_proto() {
    local i c def tag="" bcore="" bproto="" bscore=""
    if load_last_bench; then
        bcore=$BENCH_BEST_CORE
        bproto=$BENCH_BEST_PROTO
        bscore=$BENCH_BEST_SCORE
    fi
    echo
    info "$CORE_NAME protocol (must be the same on both servers):"
    if [[ $CORE == frp ]]; then
        def="7"
        for i in "${!FRP_PROTOS[@]}"; do
            tag=""
            if [[ $bcore == frp && ${FRP_PROTOS[i]} == "$bproto" ]]; then
                def=$((i + 1))
                tag=" ${GREEN}[recommended from test: score $bscore]${NC}"
            fi
            printf '   %2d) %-13s %s%b\n' $((i + 1)) "${FRP_PROTOS[i]}" "${FRP_PROTO_DESCS[i]}" "$tag"
        done
        MENU_MAX=${#FRP_PROTOS[@]}
        ask_valid c "Select protocol" "$def" valid_menu "Enter a number from 1 to $MENU_MAX."
        PROTO=${FRP_PROTOS[$((10#$c - 1))]}
    else
        def="1"
        for i in "${!BACKHAUL_PROTOS[@]}"; do
            tag=""
            if [[ $bcore == backhaul && ${BACKHAUL_PROTOS[i]} == "$bproto" ]]; then
                def=$((i + 1))
                tag=" ${GREEN}[recommended from test: score $bscore]${NC}"
            fi
            printf '   %2d) %-13s %s%b\n' $((i + 1)) "${BACKHAUL_PROTOS[i]}" "${BACKHAUL_PROTO_DESCS[i]}" "$tag"
        done
        MENU_MAX=${#BACKHAUL_PROTOS[@]}
        ask_valid c "Select protocol" "$def" valid_menu "Enter a number from 1 to $MENU_MAX."
        PROTO=${BACKHAUL_PROTOS[$((10#$c - 1))]}
    fi
}

choose_profile() {
    local i c
    echo
    info "Connection profile (must be the same on both servers):"
    for i in "${!PROFILES[@]}"; do
        printf '   %d) %-9s %s\n' $((i + 1)) "${PROFILES[i]}" "${PROFILE_DESCS[i]}"
    done
    MENU_MAX=${#PROFILES[@]}
    ask_valid c "Select profile" "2" valid_menu "Enter a number from 1 to $MENU_MAX."
    PROFILE=${PROFILES[$((10#$c - 1))]}
    set_profile_vars
}

configure_frp_antidpi() {
    OBFS_KEY=""
    WS_PATH="/ws"
    WS_HOST=""
    TLS_SNI=""
    KCP_MODE="fast"
    TLS_FRAG_MIN=24
    TLS_FRAG_MAX=64
    TLS_FRAG_DELAY=8
    STEALTH_PAD_MAX=64

    [[ $CORE == frp ]] || return 0

    if frp_uses_obfs_key; then
        echo
        ask_valid OBFS_KEY "Anti-DPI obfsKey (must match both sides; Enter = reuse token)" "$TOKEN" valid_token "1-64 chars from: A-Z a-z 0-9 . _ ~ @ % + = -"
    fi

    if [[ $PROTO == wss-stealth ]]; then
        ask_valid WS_PATH "WebSocket camouflage path (must match both sides, starts with /)" "/ws" valid_ws_path "Must start with / and contain only A-Z a-z 0-9 . _ ~ / -"
        if [[ $ROLE == kharej ]]; then
            ask_valid WS_HOST "Custom HTTP Host header for wss-stealth (optional, Enter = auto)" "" valid_opt_host "Hostname chars only: A-Z a-z 0-9 . -"
        fi
    fi

    if [[ $ROLE == kharej ]] && { frp_uses_tls_frag || [[ $PROTO == quic-h3 || $PROTO == quic-h3-obfs ]]; }; then
        ask_valid TLS_SNI "Custom TLS SNI / serverName (optional, e.g. www.cloudflare.com)" "" valid_opt_host "Hostname chars only: A-Z a-z 0-9 . -"
    fi

    if frp_uses_kcp; then
        local kc def_k="1"
        case $PROFILE in
            gaming|turbo) def_k="2" ;;
            balance)      def_k="3" ;;
            *)            def_k="1" ;;
        esac
        echo
        info "KCP latency/throughput mode (same on both sides):"
        echo "   1) fast     - interval=10ms, ackNoDelay=true, win=2048 (recommended)"
        echo "   2) turbo    - interval=5ms,  ackNoDelay=true, win=4096 (lowest latency / burst)"
        echo "   3) balanced - interval=20ms, ackNoDelay=false, win=1024 (lower CPU)"
        MENU_MAX=3
        ask_valid kc "Select KCP mode" "$def_k" valid_menu "Enter 1, 2, or 3."
        case $((10#$kc)) in
            2) KCP_MODE="turbo" ;;
            3) KCP_MODE="balanced" ;;
            *) KCP_MODE="fast" ;;
        esac
    fi
}

configure_backhaul_opts() {
    BH_WS_FRAMED=0
    BH_EDGE_IP=""
    BH_ALLOW_ANY_IP=0
    BH_MUX_VERSION=2
    BH_CONN_POOL=""
    BH_KCP_CRYPT="aes-128"
    BH_KCP_DATA_SHARDS=0
    BH_KCP_PARITY_SHARDS=0
    BH_KCP_MTU=1350
    BH_QUIC_KEEPALIVE=10
    BH_QUIC_MAX_IDLE=30
    TSPU_FAKE_TTL=3
    TSPU_FAKE_SNI="www.google.com"
    TSPU_FAKE_COUNT=1
    TSPU_MULTISPLIT=1
    TSPU_DISORDER=1
    TSPU_SPLIT_POS="1,5,midsni"
    TSPU_DISORDER_DELAY_MS=2
    TLS_SNI=""
    KCP_MODE="fast"

    [[ $CORE == backhaul ]] || return 0

    if [[ $PROTO == wsmux || $PROTO == wssmux ]]; then
        echo
        info "WS framing: enable ws_framed if passing through Cloudflare/Nginx/CDN (must match on both servers)."
        ask_yn "Enable ws_framed?" n && BH_WS_FRAMED=1
    fi

    if [[ $PROTO == tcpmux || $PROTO == wsmux || $PROTO == wssmux ]]; then
        local mv
        echo
        info "SMUX version (must match on both servers):"
        echo "   1) v1 (legacy v6.4 compatible)"
        if [[ $PROFILE == default ]]; then
            echo "   2) v2 (recommended for v0.7.2-enhanced3; uses Backhaul built-in SMUX v2 buffers)"
        else
            echo "   2) v2 (recommended for v0.7.2-enhanced3; forces 8MB recv / 2MB stream window)"
        fi
        MENU_MAX=2
        ask_valid mv "Select SMUX version" "2" valid_menu "Enter 1 or 2."
        BH_MUX_VERSION=$((10#$mv))
    elif [[ $PROTO == tlsmux || $PROTO == kcp ]]; then
        BH_MUX_VERSION=2
    fi

    if [[ $ROLE == iran ]] && bh_supports_allow_any_ip; then
        echo
        ask_yn "Allow client reconnections from any source IP (CGNAT/multi-IP Kharej)?" n && BH_ALLOW_ANY_IP=1
    fi

    if [[ $PROTO == tspu ]]; then
        if [[ $LINK_TYPE != direct ]]; then
            warn "Anti-TSPU 2026 ('tspu') is designed for Direct links over filtered ISP paths (it still works inside $LINK_TYPE)."
        fi
        if [[ $ROLE == kharej ]]; then
            echo
            info "Anti-TSPU 2026 settings (Enter = preset defaults: -f -1 -t 3 -p www.google.com + MultiSplit + Disorder):"
            ask_valid TSPU_FAKE_TTL "Fake packet TTL (-t)" "3" valid_tspu_ttl "Enter a number from 1 to 64."
            ask_valid TSPU_FAKE_SNI "Fake SNI host (-p)" "www.google.com" valid_opt_host "Hostname chars only: A-Z a-z 0-9 . -"
            [[ -n $TSPU_FAKE_SNI ]] || TSPU_FAKE_SNI="www.google.com"
            ask_valid TSPU_FAKE_COUNT "Fake ClientHello count (-f -1 => 1)" "1" valid_tspu_count "Enter a number from 0 to 5."
            ask_yn "Enable MultiSplit?" y && TSPU_MULTISPLIT=1 || TSPU_MULTISPLIT=0
            ask_yn "Enable Disorder (MultiDisorder)?" y && TSPU_DISORDER=1 || TSPU_DISORDER=0
            ask_valid TSPU_SPLIT_POS "MultiSplit offsets" "1,5,midsni" valid_split_pos "Allowed chars: 0-9 a-z , _ - (e.g. 1,5,midsni)"
            ask_valid TSPU_DISORDER_DELAY_MS "Disorder delay (ms)" "2" valid_tspu_delay "Enter a number from 1 to 50."
        else
            info "Iran side runs a TLS listener for 'tspu'; fake TTL/MultiSplit/Disorder run on the Kharej client (as root)."
        fi
    fi

    if [[ $PROTO == kcp ]]; then
        local kc
        echo
        info "Backhaul KCP mode (must match on both servers):"
        echo "   1) fast   (recommended balance)"
        echo "   2) fast2  (lower latency, 10ms interval)"
        echo "   3) fast3  (most aggressive, lowest latency)"
        echo "   4) normal (lowest overhead)"
        MENU_MAX=4
        ask_valid kc "Select KCP mode" "1" valid_menu "Enter 1 to 4."
        case $((10#$kc)) in
            2) KCP_MODE="fast2" ;;
            3) KCP_MODE="fast3" ;;
            4) KCP_MODE="normal" ;;
            *) KCP_MODE="fast" ;;
        esac

        info "Backhaul KCP encryption (must match on both servers):"
        echo "   1) aes-128 (recommended, fast)"
        echo "   2) aes     (AES-256)"
        echo "   3) salsa20"
        echo "   4) none"
        MENU_MAX=4
        ask_valid kc "Select KCP encryption" "1" valid_menu "Enter 1 to 4."
        case $((10#$kc)) in
            2) BH_KCP_CRYPT="aes" ;;
            3) BH_KCP_CRYPT="salsa20" ;;
            4) BH_KCP_CRYPT="none" ;;
            *) BH_KCP_CRYPT="aes-128" ;;
        esac

        ask_valid BH_KCP_DATA_SHARDS "KCP FEC data shards (0 = off, e.g. 10 for lossy links)" "0" valid_kcp_shards "Enter 0 to 255."
        ask_valid BH_KCP_PARITY_SHARDS "KCP FEC parity shards (0 = off, e.g. 3 for lossy links)" "0" valid_kcp_shards "Enter 0 to 255."
        ask_valid BH_KCP_MTU "KCP MTU" "1350" valid_kcp_mtu "Enter 576 to 1500."
    fi

    if [[ $PROTO == quic ]]; then
        echo
        ask_valid BH_QUIC_KEEPALIVE "QUIC keepalive period (seconds)" "10" valid_quic_ka "Enter 1 to 120."
        ask_valid BH_QUIC_MAX_IDLE "QUIC max idle timeout (seconds)" "30" valid_quic_idle "Enter 5 to 300."
    fi

    if [[ $ROLE == kharej ]]; then
        if bh_is_udp_tunnel; then
            if [[ $PROFILE == default ]]; then
                ask_valid BH_CONN_POOL "Backhaul connection pool size (optional, Enter = Backhaul built-in default)" "" valid_opt_bh_pool "Enter 1 to 64, or leave empty."
            else
                ask_valid BH_CONN_POOL "Backhaul connection pool size (UDP mux transports work best with 1-4)" "2" valid_bh_pool "Enter 1 to 64."
            fi
        fi
        if bh_supports_edge_ip; then
            while true; do
                ask BH_EDGE_IP "Optional CDN edge IP / host (Enter = direct connection)" ""
                BH_EDGE_IP=$(strip_brackets "$BH_EDGE_IP")
                valid_opt_ip_or_host "$BH_EDGE_IP" && break
                err "Enter a valid IPv4/IPv6 address, hostname, or leave empty."
            done
        fi
        if bh_supports_sni; then
            ask_valid TLS_SNI "Optional TLS SNI / server name (Enter = auto)" "" valid_opt_host "Hostname chars only: A-Z a-z 0-9 . -"
        fi
    fi
}

configure_icmp_opts() {
    ICMP_MODE="client-server"
    ICMP_KEY=""
    [[ $LINK_TYPE == icmp ]] || return 0
    local im
    echo
    info "ICMP tunnel mode (must match on both servers):"
    echo "   1) client-server - Kharej Echo Request -> Iran Echo Reply + adaptive poll (recommended for NAT/firewalls)"
    echo "   2) symmetric     - Echo Request both ways (lowest latency if both servers allow inbound Echo Request)"
    MENU_MAX=2
    ask_valid im "Select ICMP mode" "1" valid_menu "Enter 1 or 2."
    if (( 10#$im == 2 )); then ICMP_MODE="symmetric"; else ICMP_MODE="client-server"; fi
    ask_valid ICMP_KEY "ICMP channel key (must match both sides; Enter = reuse token)" "$TOKEN" valid_token "1-64 chars from: A-Z a-z 0-9 . _ ~ @ % + = -"
    [[ -e /dev/net/tun ]] || warn "/dev/net/tun not found - kernel TUN support is required for ICMP tunnel."
}

configure_ipx_bip_opts() {
    BIP_PROTO=58
    IPX_TTL=64
    IPX_CRYPTO=1
    IPX_KEY=""
    IPX_BATCH=16
    IPX_IR_IP="10.201.0.1"
    IPX_KH_IP="10.201.0.2"
    IPX_PFX="30"
    uses_ipx_bip || return 0
    echo
    info "TUN + IPX + BIP options (must match on both servers):"
    if [[ $LINK_TYPE == direct && $IP_VER == 6 ]]; then
        err "tun-ipx-bip builds IPv4 headers (ver=4, IHL=5, proto=58) - use IPv4 underlay (or stack inside GRE/GRETAP/IPIP/ICMP)."
        return 1
    fi
    warn "Default BIP IPv4 protocol is 58 (0x3A). Some ISPs/datacenters drop IPv4 proto 58 (ICMPv6 number in IPv4)."
    ask_valid BIP_PROTO "Outer IPv4 protocol number (58 = 0x3A BIP default)" "58" valid_ip_proto "Enter 1 to 254."
    ask_valid IPX_TTL "Outer IPv4 TTL" "64" valid_ip_ttl "Enter 1 to 255."
    if ask_yn "Enable IPX crypto (Blake2b-CTR + 96-bit MAC + anti-replay)?" y; then
        IPX_CRYPTO=1
        ask_valid IPX_KEY "IPX shared crypto key (Enter = reuse token)" "$TOKEN" valid_token "1-64 chars from: A-Z a-z 0-9 . _ ~ @ % + = -"
    else
        IPX_CRYPTO=0
        IPX_KEY="$TOKEN"
    fi
    ask_valid IPX_BATCH "sendmmsg batch size (1-64)" "16" valid_ipx_batch "Enter 1 to 64."
    ask_valid IPX_IR_IP "IPX TUN IPv4 for IRAN (ipx1)" "10.201.0.1" valid_ipv4 "Not a valid IPv4 address."
    ask_valid IPX_KH_IP "IPX TUN IPv4 for KHAREJ (ipx1)" "10.201.0.2" valid_ipv4 "Not a valid IPv4 address."
    if [[ $IPX_IR_IP == "$IPX_KH_IP" ]]; then
        err "IPX Iran and Kharej IPs cannot be identical."
        return 1
    fi
    [[ -e /dev/net/tun ]] || warn "/dev/net/tun not found - kernel TUN support is required for tun-ipx-bip."
}

configure_xfrm_nat_opts() {
    XFRM_KEY=""
    XFRM_NATT=1
    XFRM_NATT_PORT=4500
    uses_xfrm_nat || return 0
    echo
    info "Linux kernel XFRM (IPsec ESP AES-256-GCM) + NAT/NAT-T options (must match on both servers):"
    ip xfrm help >/dev/null 2>&1 || warn "'ip xfrm' may not be supported on this kernel/VPS (OpenVZ/LXC)."
    ask_valid XFRM_KEY "XFRM shared key (Enter = reuse tunnel token)" "$TOKEN" valid_token "1-64 chars from: A-Z a-z 0-9 . _ ~ @ % + = -"
    if ask_yn "Enable NAT-T (ESP-in-UDP encapsulation for NAT/CGNAT traversal + RFC 3948 keepalive)?" y; then
        XFRM_NATT=1
        while true; do
            ask_valid XFRM_NATT_PORT "NAT-T UDP port (must match on both servers)" "4500" valid_port "Port must be 1-65535."
            if [[ $XFRM_NATT_PORT == "$CTRL_PORT" ]]; then
                err "NAT-T UDP port cannot be the same as CTRL_PORT ($CTRL_PORT)."
                continue
            fi
            break
        done
        info "NAT-T uses a lightweight Python UDP_ENCAP_ESPINUDP socket service (xfrm-natt.service) + nat exemptions + MSS clamping."
    else
        XFRM_NATT=0
        info "Raw ESP (IP protocol 50) selected (no UDP encap header; ISP/cloud must allow proto 50)."
    fi
}

prompt_ports() { # entered on Iran for Backhaul; on BOTH sides for FRP
    local raw m pub conflicts msg
    while true; do
        msg="Ports to forward (e.g. 1080,443  -  use 8443=443 for public 8443 -> Kharej 443)"
        ask raw "$msg" ""
        if ! parse_ports "$raw"; then
            err "Enter at least one valid port."
            continue
        fi
        # Only Iran binds the public forwarded ports; on Kharej (FRP) the target
        # service (Xray/SOCKS/...) is supposed to already listen on those ports.
        if [[ $ROLE != iran ]]; then
            return 0
        fi
        conflicts=""
        for m in "${PORT_MAP[@]}"; do
            pub=${m%%=*}
            if [[ ${FWD_TCP:-1} == 1 ]]; then
                conflicts+=$(listener_conflicts tcp "$pub" any | sed "s/^/tcp $pub: /")$'\n'
            fi
            if [[ ${FWD_UDP:-0} == 1 ]]; then
                conflicts+=$(listener_conflicts udp "$pub" any | sed "s/^/udp $pub: /")$'\n'
            fi
        done
        conflicts=$(echo "$conflicts" | sed '/^$/d')
        [[ -z $conflicts ]] && return 0
        warn "These ports are already used by another program on this server:"
        echo "$conflicts" | sed 's/^/        /'
        warn "The core cannot bind them, and the other program would answer instead of the tunnel."
        ask_yn "Enter a different port list?" y || return 0
    done
}

print_summary() {
    echo
    echo -e "${CYAN}--------------- configuration summary ($ROLE) ---------------${NC}"
    if [[ -n $IFACE ]]; then
        echo "  Link      : $LINK_LABEL ($IFACE)   public IPs: this $LOCAL_IP <-> peer $REMOTE_IP"
    else
        echo "  Link      : $LINK_LABEL   public IPs: this $LOCAL_IP <-> peer $REMOTE_IP"
    fi
    if [[ $LINK_TYPE == direct ]]; then
        echo "  Addressing: direct - the core binds/connects straight on the public IPs above"
    else
        echo "  Tunnel IPs: Iran $TUN_IR_IP <-> Kharej $TUN_KH_IP (/$PFX)   this server: $SELF_IP"
    fi
    echo "  Core      : $CORE_NAME   protocol: $PROTO   profile: $PROFILE_LABEL"
    if [[ $LINK_TYPE != direct ]]; then
        echo "  MTU/MSS   : $MTU_VAL / $MSS_VAL (fixed for IPv$IP_VER, same regardless of profile)"
    fi
    if uses_ipx_bip; then
        echo "  Control   : $(ctrl_bind_ip):$CTRL_PORT (inside $IPX_IFACE)"
    elif [[ $LINK_TYPE == direct ]]; then
        echo "  Control   : $(bracket_addr "$TUN_IR_IP"):$CTRL_PORT"
    else
        echo "  Control   : $TUN_IR_IP:$CTRL_PORT (inside the tunnel)"
    fi
    echo "  Token     : $TOKEN"
    if [[ $CORE == frp ]]; then
        frp_uses_obfs_key && echo "  ObfsKey   : ${OBFS_KEY:-$TOKEN}"
        [[ $PROTO == wss-stealth ]] && echo "  WS path   : ${WS_PATH:-/ws}${WS_HOST:+   host: $WS_HOST}"
        [[ -n ${TLS_SNI:-} ]] && echo "  TLS SNI   : $TLS_SNI"
        frp_uses_kcp && echo "  KCP mode  : ${KCP_MODE:-fast}"
        frp_uses_dedicated_tcp_port && [[ $ROLE == iran && -n ${FRP_AUX_PORT:-} ]] && echo "  Aux port  : $FRP_AUX_PORT (internal unused frps bindPort, not exposed)"
    else
        if bh_is_mux; then
            if [[ $PROFILE == default ]]; then
                echo "  SMUX ver  : v${BH_MUX_VERSION:-2} (built-in core buffers)"
            else
                echo "  SMUX ver  : v${BH_MUX_VERSION:-2}$([[ ${BH_MUX_VERSION:-2} == 2 ]] && echo ' (8MB recv / 2MB stream)')"
            fi
        fi
        [[ $PROTO == wsmux || $PROTO == wssmux ]] && echo "  WS framed : $([[ ${BH_WS_FRAMED:-0} == 1 ]] && echo yes || echo no)"
        bh_supports_allow_any_ip && [[ $ROLE == iran && ${BH_ALLOW_ANY_IP:-0} == 1 ]] && echo "  Any srcIP : yes"
        [[ -n ${BH_EDGE_IP:-} ]] && echo "  Edge IP   : $BH_EDGE_IP"
        [[ -n ${TLS_SNI:-} ]] && echo "  TLS SNI   : $TLS_SNI"
        [[ $PROTO == kcp ]] && echo "  KCP opts  : mode=${KCP_MODE:-fast} crypt=${BH_KCP_CRYPT:-aes-128} fec=${BH_KCP_DATA_SHARDS:-0}/${BH_KCP_PARITY_SHARDS:-0} mtu=${BH_KCP_MTU:-1350}"
        [[ $PROTO == quic ]] && echo "  QUIC opts : keepalive=${BH_QUIC_KEEPALIVE:-10}s max_idle=${BH_QUIC_MAX_IDLE:-30}s"
        [[ $PROTO == tspu && $ROLE == kharej ]] && echo "  TSPU opts : ttl=${TSPU_FAKE_TTL:-3} sni=${TSPU_FAKE_SNI:-www.google.com} fake=${TSPU_FAKE_COUNT:-1} split=${TSPU_SPLIT_POS:-1,5,midsni} multisplit=${TSPU_MULTISPLIT:-1} disorder=${TSPU_DISORDER:-1} delay=${TSPU_DISORDER_DELAY_MS:-2}ms"
        bh_is_udp_tunnel && [[ $ROLE == kharej && -n ${BH_CONN_POOL:-} ]] && echo "  Pool      : $BH_CONN_POOL"
    fi
    if [[ $LINK_TYPE == icmp ]]; then
        echo "  ICMP opts : mode=${ICMP_MODE:-client-server}   key set (chan_id derived via SHA-256)"
    fi
    if uses_xfrm_nat; then
        if [[ ${XFRM_NATT:-1} == 1 ]]; then
            echo "  XFRM/NAT  : ESP AES-256-GCM (mode transport) + NAT-T UDP/${XFRM_NATT_PORT:-4500} + MSS clamp"
        else
            echo "  XFRM/NAT  : ESP AES-256-GCM (mode transport, raw IP proto 50) + MSS clamp"
        fi
    fi
    if uses_ipx_bip; then
        echo "  IPX/BIP   : $IPX_IFACE ($IPX_IR_IP <-> $IPX_KH_IP /$IPX_PFX) | IPv4 proto ${BIP_PROTO:-58} | TTL ${IPX_TTL:-64} | crypto=$([[ ${IPX_CRYPTO:-1} == 1 ]] && echo on || echo off) | sendmmsg batch=${IPX_BATCH:-16}"
    fi
    if [[ -n ${PORTS:-} ]]; then
        if [[ $ROLE == iran ]]; then
            echo "  Fwd bind  : $(bracket_addr "${FWD_BIND_IP:-0.0.0.0}") (dual-stack IPv4+IPv6: $([[ ${FWD_BIND_IP:-} == "::" ]] && echo yes || echo IPv4-only))"
        fi
        echo "  Ports     : ${PORTS// /, }   (TCP: $([[ ${FWD_TCP:-1} == 1 ]] && echo yes || echo no), UDP: $([[ ${FWD_UDP:-0} == 1 ]] && echo yes || echo no))"
    fi
    echo -e "${CYAN}-------------------------------------------------------------${NC}"
}

# ------------------------------------------------------------------------------
# setup
# ------------------------------------------------------------------------------
setup_tunnel() { # iran | kharej
    ROLE=$1
    local def_ip def_port c lbl_local lbl_remote start_ts
    if [[ $ROLE == iran ]]; then
        lbl_local="IRAN server"; lbl_remote="KHAREJ client"
    else
        lbl_local="KHAREJ client"; lbl_remote="IRAN server"
    fi
    echo -e "\n${CYAN}--- Configuring $lbl_local ---${NC}"
    if load_last_bench; then
        ok "Last Test connections winner: $BENCH_BEST_CORE / $BENCH_BEST_PROTO (score $BENCH_BEST_SCORE/100, ping ${BENCH_BEST_PING}ms, DL ${BENCH_BEST_DL} / UL ${BENCH_BEST_UL} Mbps) - pre-selected below."
    else
        info "Tip: run menu option 10 (Test connections) to benchmark all Backhaul & FRP protocols and auto-recommend the best default."
    fi

    ensure_deps || return 1

    choose_ipver || return 1
    choose_core
    choose_link
    set_link_vars
    set_core_vars
    if [[ $LINK_TYPE != direct ]]; then
        choose_ipset || return 1
    else
        TUN_IR_IP=""
        TUN_KH_IP=""
        PFX=""
    fi
    set_role_ips
    choose_proto
    choose_profile

    local ip_validator="valid_ipv4"
    [[ $IP_VER == 6 ]] && ip_validator="valid_ipv6"

    echo
    def_ip=$(detect_ip)
    ask_valid LOCAL_IP "Enter $lbl_local public IP" "$def_ip" "$ip_validator" "Not a valid IPv$IP_VER address."
    ask_valid REMOTE_IP "Enter $lbl_remote public IP" "" "$ip_validator" "Not a valid IPv$IP_VER address."
    LOCAL_IP=$(canon_ip "$LOCAL_IP")
    REMOTE_IP=$(canon_ip "$REMOTE_IP")
    if [[ $LOCAL_IP == "$REMOTE_IP" ]]; then
        err "Local and remote IP are identical."
        return 1
    fi

    if [[ $LINK_TYPE == direct ]]; then
        if [[ $ROLE == iran ]]; then
            TUN_IR_IP=$LOCAL_IP
            TUN_KH_IP=$REMOTE_IP
        else
            TUN_IR_IP=$REMOTE_IP
            TUN_KH_IP=$LOCAL_IP
        fi
        PFX=""
        set_role_ips
    fi

    def_port=3080
    while true; do
        ask_valid CTRL_PORT "$CORE_NAME control port (reached INSIDE the tunnel, or directly in Direct mode)" "$def_port" valid_port "Port must be 1-65535."
        [[ $ROLE == iran ]] || break
        c=$(ctrl_conflicts)
        [[ -z $c ]] && break
        err "Port $CTRL_PORT is already used on this server by:"
        echo "$c" | sed 's/^/        /'
        err "The $CORE_NAME client would connect to THAT program, which hangs up or ignores it."
        warn "Pick another port (for example $(pick_free_port))."
    done

    ask_valid TOKEN "Tunnel secret token (must be identical on both sides)" "123456" valid_token "1-64 chars from: A-Z a-z 0-9 . _ ~ @ % + = -"
    [[ $TOKEN == "123456" ]] && warn "Using the default token. The control port is only reachable inside the tunnel (or directly, in Direct mode), but a custom token is better."

    configure_frp_antidpi
    configure_backhaul_opts
    configure_icmp_opts
    configure_xfrm_nat_opts
    configure_ipx_bip_opts || return 1

    ACCEPT_UDP=0
    PORTS=""
    if [[ $CORE == frp ]]; then
        ask_yn "Also forward UDP on those ports, besides TCP? (same answer on both servers)" n && ACCEPT_UDP=1
    else
        if bh_supports_accept_udp; then
            ask_yn "Also forward UDP on those ports (Backhaul UDP-over-${PROTO^^})? (same answer on both servers)" n && ACCEPT_UDP=1
        elif [[ $PROTO == udp ]]; then
            info "Backhaul 'udp' transport forwards UDP ports only (no TCP)."
        fi
    fi
    set_fwd_flags
    if [[ $ROLE == iran ]]; then
        prompt_ports
        PORTS="${PORT_MAP[*]}"
    elif [[ $CORE == frp ]]; then
        warn "FRP needs the port list entered again here: unlike Backhaul, frpc (the Kharej client) - not the server - is what declares each forwarded port."
        prompt_ports
        PORTS="${PORT_MAP[*]}"
    fi
    FRP_AUX_PORT=""
    ensure_frp_aux_port
    print_summary
    ask_yn "Apply this configuration now?" y || { warn "Aborted - nothing was changed."; return 1; }

    fetch_core_binary 0 || { err "Cannot continue without the $CORE_NAME binary."; return 1; }
    if [[ $LINK_TYPE == icmp ]] || uses_ipx_bip || { uses_xfrm_nat && [[ ${XFRM_NATT:-1} == 1 ]]; }; then
        ensure_python3 || return 1
    fi
    if [[ $ROLE == iran ]] && bh_needs_tls_cert; then
        ensure_tls_cert || return 1
    fi

    start_ts=$(date '+%Y-%m-%d %H:%M:%S')
    info "Stopping old services (their own stop hooks remove old firewall rules)..."
    stop_services
    # one-time cleanup of a v4.0 (ini-based) FRP install, if this box ever had one
    rm -f "$LEGACY_FRPS_BIN" "$LEGACY_FRPC_BIN"
    if [[ $CORE_SVC != "$LEGACY_FRP_SVC" ]]; then
        systemctl disable "$LEGACY_FRP_SVC" >/dev/null 2>&1
        rm -f "$UNIT_DIR/$LEGACY_FRP_SVC"
    fi
    systemctl daemon-reload
    rm -f "$CONFIG_DIR/gretap-up.sh" "$CONFIG_DIR/gretap-down.sh" \
          "$CONFIG_DIR/config.toml" "$CONFIG_DIR/frp.toml" "$CONFIG_DIR/frps.toml" "$CONFIG_DIR/frpc.toml"

    save_conf
    write_core_conf
    write_ctl_script
    write_units

    info "Starting $LINK_LABEL + $CORE_NAME..."
    if [[ $LINK_TYPE == icmp ]]; then
        if ! systemctl restart "$ICMP_SVC"; then
            err "$ICMP_SVC failed to start:"
            journalctl -u "$ICMP_SVC" -n 15 --no-pager -o cat
            return 1
        fi
    fi
    if ! systemctl restart "$LINK_SVC"; then
        err "$LINK_LABEL service failed to start:"
        journalctl -u "$LINK_SVC" -n 15 --no-pager -o cat
        return 1
    fi
    if uses_xfrm_nat && [[ ${XFRM_NATT:-1} == 1 ]]; then
        if ! systemctl restart "$NATT_SVC"; then
            err "$NATT_SVC failed to start:"
            journalctl -u "$NATT_SVC" -n 15 --no-pager -o cat
            return 1
        fi
    fi
    if uses_ipx_bip; then
        if ! systemctl restart "$IPX_SVC"; then
            err "$IPX_SVC failed to start:"
            journalctl -u "$IPX_SVC" -n 15 --no-pager -o cat
            return 1
        fi
    fi
    systemctl restart "$CORE_SVC"

    verify_setup "$start_ts"

    echo
    echo -e "${CYAN}Enter the SAME values on the other server:${NC}"
    if [[ $LINK_TYPE == direct ]]; then
        echo "  underlay: IPv$IP_VER | core: $CORE | link type: direct | protocol: $PROTO | profile: $PROFILE | control port: $CTRL_PORT | token: $TOKEN"
    else
        echo "  underlay: IPv$IP_VER | core: $CORE | link type: $LINK_TYPE | IP pair: $TUN_IR_IP / $TUN_KH_IP | protocol: $PROTO | profile: $PROFILE | control port: $CTRL_PORT | token: $TOKEN"
    fi
    if [[ $CORE == frp ]]; then
        if frp_uses_obfs_key; then
            echo "  obfsKey: ${OBFS_KEY:-$TOKEN}$([[ $PROTO == wss-stealth ]] && echo " | wsPath: ${WS_PATH:-/ws}")$(frp_uses_kcp && echo " | kcpMode: ${KCP_MODE:-fast}")"
        elif frp_uses_kcp; then
            echo "  kcpMode: ${KCP_MODE:-fast}"
        fi
        info "FRP needs its port list entered on BOTH servers (Iran for the allow-list, Kharej for the actual proxies) - unlike Backhaul, which only needs it on Iran."
    else
        if bh_is_mux; then
            echo "  mux_version: ${BH_MUX_VERSION:-2}$([[ $PROTO == wsmux || $PROTO == wssmux ]] && echo " | ws_framed: $([[ ${BH_WS_FRAMED:-0} == 1 ]] && echo true || echo false)")"
        fi
        if [[ $PROTO == kcp ]]; then
            echo "  kcp: mode=${KCP_MODE:-fast} | crypt=${BH_KCP_CRYPT:-aes-128} | fec=${BH_KCP_DATA_SHARDS:-0}/${BH_KCP_PARITY_SHARDS:-0} | mtu=${BH_KCP_MTU:-1350}"
        elif [[ $PROTO == quic ]]; then
            echo "  quic: keepalive=${BH_QUIC_KEEPALIVE:-10}s | max_idle=${BH_QUIC_MAX_IDLE:-30}s"
        elif [[ $PROTO == tspu ]]; then
            info "For 'tspu', check 'journalctl -u $CORE_SVC -n 20' on Kharej for 'Anti-TSPU 2026 active' (requires root/CAP_NET_RAW)."
        fi
        info "The forwarded port list is only ever entered on the IRAN server - Kharej does not need it."
    fi
    if [[ $LINK_TYPE == icmp ]]; then
        echo "  icmpMode: ${ICMP_MODE:-client-server} | icmpKey: ${ICMP_KEY:-$TOKEN}"
    fi
    if uses_xfrm_nat; then
        echo "  xfrmKey: ${XFRM_KEY:-$TOKEN} | xfrmNatt: $([[ ${XFRM_NATT:-1} == 1 ]] && echo "yes (UDP/${XFRM_NATT_PORT:-4500})" || echo "no (raw ESP proto 50)")"
    fi
    if uses_ipx_bip; then
        echo "  bipProto: ${BIP_PROTO:-58} | ipxTtl: ${IPX_TTL:-64} | ipxCrypto: ${IPX_CRYPTO:-1} | ipxKey: ${IPX_KEY:-$TOKEN} | ipxTun: ${IPX_IR_IP}/${IPX_KH_IP}"
    fi
    if [[ $ROLE == kharej ]]; then
        echo
        warn "The core forwards every tunneled port to 127.0.0.1:<target port> ON THIS (Kharej) MACHINE."
        warn "A real service (SOCKS/Xray/...) must listen there, otherwise the tunnel is up but the forwarded connection is refused."
    else
        echo
        info "Forwarded ports on this server are opened by the core only AFTER the Kharej client has connected."
    fi
}

core_log() { # n [since]
    journalctl -u "$CORE_SVC" ${2:+--since "$2"} -n "${1:-200}" --no-pager -o cat 2>/dev/null | strip_ansi
}

# is the control port really owned by our core, for the chosen protocol?
# Note: Backhaul 'udp' listens on TCP CTRL_PORT first and opens UDP CTRL_PORT after handshake.
ctrl_ok() {
    local tcp udp
    tcp=$(ss -H -ltnp "sport = :$CTRL_PORT" 2>/dev/null | grep -c "$CORE_PROC")
    udp=$(ss -H -lunp "sport = :$CTRL_PORT" 2>/dev/null | grep -c "$CORE_PROC")
    if bh_uses_both_ctrl; then (( tcp > 0 ))
    elif ctrl_proto_is_udp; then (( udp > 0 ))
    else (( tcp > 0 )); fi
}

# quick check without long blocking waits
verify_setup() { # start_ts
    local ts=$1 log
    sleep 1
    echo
    info "Quick check (keep an eye on menu option 3 / 4 if this isn't confirmed yet)..."
    if [[ $ROLE == iran ]]; then
        if systemctl is-active -q "$CORE_SVC" && ctrl_ok; then
            res ok "$CORE_NAME server is listening on $(bracket_addr "$(ctrl_bind_ip)"):$CTRL_PORT ($PROTO)"
            return 0
        fi
        res warn "Not confirmed yet - the service keeps retrying in the background. Check again in a few seconds (menu 3 / 4)."
        return 0
    fi

    log=$(core_log 300 "$ts")
    if grep -qiE "$LOG_OK_RE" <<< "$log"; then
        res ok "Control channel established with $(bracket_addr "$(ctrl_bind_ip)"):$CTRL_PORT"
        return 0
    fi
    if grep -qE "$LOG_ERR_RE" <<< "$log"; then
        res warn "Last log line(s) below - the client keeps retrying automatically:"
        grep -E "$LOG_ERR_RE" <<< "$log" | tail -n 3 | sed 's/^/        /'
        if grep -qi "refused" <<< "$log"; then
            echo "    -> 'connection refused': the Iran $CORE_NAME server is not running/listening on $(bracket_addr "$TUN_IR_IP"):$CTRL_PORT."
        elif grep -qi "token" <<< "$log"; then
            echo "    -> token mismatch: use the same token on both servers."
        elif grep -q "EOF" <<< "$log"; then
            echo "    -> 'EOF': TCP connects but the other end hangs up at once. Most common causes:"
            echo "       a) another program owns port $CTRL_PORT on the Iran server (Diagnose on Iran shows it)"
            echo "       b) token, obfsKey, wsPath, ws_framed, mux_version, kcp_mode/crypt, profile, or protocol differ between the two servers"
            echo "       c) the two servers run different binaries/versions (menu option 7)"
        elif grep -qiE "timeout|timed out" <<< "$log"; then
            echo "    -> timeouts: packets get lost inside the tunnel (MTU / GRE or IPIP filtering, or a blocked path in Direct mode). Run Diagnose."
        fi
    else
        res warn "No result yet - check again with menu option 3 / 4 in a few seconds."
    fi
    return 0
}

# ------------------------------------------------------------------------------
# status / diagnose
# ------------------------------------------------------------------------------
client_state() { # up | down | unknown (based on recent client log lines)
    local log last_ok last_err
    log=$(core_log 200)
    last_ok=$(grep -n -i -E "$LOG_OK_RE" <<< "$log" | tail -n1 | cut -d: -f1)
    last_err=$(grep -n -E "$LOG_ERR_RE" <<< "$log" | tail -n1 | cut -d: -f1)
    if [[ -n $last_ok ]] && { [[ -z $last_err ]] || (( last_ok > last_err )); }; then
        echo up
    elif [[ -n $last_err ]]; then
        echo down
    else
        echo unknown
    fi
}

show_status() {
    load_conf || { err "Not configured yet - run option 1 or 2 first."; return 1; }
    echo -e "\n${CYAN}================ TUNNEL STATUS ($ROLE) ================${NC}"
    if [[ -n $IFACE ]]; then
        echo "  Link       : $LINK_LABEL ($IFACE)   public: local $LOCAL_IP <-> peer $REMOTE_IP"
    else
        echo "  Link       : $LINK_LABEL   public: local $LOCAL_IP <-> peer $REMOTE_IP"
    fi
    if [[ $LINK_TYPE == direct ]]; then
        echo "  Addressing : direct (public IPs used as-is): $SELF_IP <-> $PEER_IP"
    else
        echo "  Tunnel IPs : $SELF_IP <-> $PEER_IP (/$PFX)"
    fi
    echo "  Core       : $CORE_NAME   protocol: $PROTO   profile: $PROFILE_LABEL"
    if [[ $CORE == frp ]]; then
        frp_uses_obfs_key && echo "  Anti-DPI   : obfsKey set$([[ $PROTO == wss-stealth ]] && echo ", wsPath=${WS_PATH:-/ws}")$(frp_uses_kcp && echo ", kcpMode=${KCP_MODE:-fast}")"
        [[ -n ${TLS_SNI:-} ]] && echo "  TLS SNI    : $TLS_SNI"
    else
        if bh_is_mux; then
            if [[ $PROFILE == default ]]; then
                echo "  SMUX       : v${BH_MUX_VERSION:-2} (built-in buffers)$([[ $PROTO == wsmux || $PROTO == wssmux ]] && echo ", ws_framed=$([[ ${BH_WS_FRAMED:-0} == 1 ]] && echo true || echo false)")"
            else
                echo "  SMUX       : v${BH_MUX_VERSION:-2}$([[ $PROTO == wsmux || $PROTO == wssmux ]] && echo ", ws_framed=$([[ ${BH_WS_FRAMED:-0} == 1 ]] && echo true || echo false)")"
            fi
        fi
        [[ -n ${BH_EDGE_IP:-} ]] && echo "  Edge IP    : $BH_EDGE_IP"
        [[ -n ${TLS_SNI:-} ]] && echo "  TLS SNI    : $TLS_SNI"
        [[ $PROTO == kcp ]] && echo "  KCP        : mode=${KCP_MODE:-fast}, crypt=${BH_KCP_CRYPT:-aes-128}, fec=${BH_KCP_DATA_SHARDS:-0}/${BH_KCP_PARITY_SHARDS:-0}, mtu=${BH_KCP_MTU:-1350}"
        [[ $PROTO == quic ]] && echo "  QUIC       : keepalive=${BH_QUIC_KEEPALIVE:-10}s, max_idle=${BH_QUIC_MAX_IDLE:-30}s"
        [[ $PROTO == tspu && $ROLE == kharej ]] && echo "  Anti-TSPU  : ttl=${TSPU_FAKE_TTL:-3}, sni=${TSPU_FAKE_SNI:-www.google.com}, fake=${TSPU_FAKE_COUNT:-1}, split=${TSPU_SPLIT_POS:-1,5,midsni}"
    fi
    if uses_xfrm_nat; then
        echo "  XFRM/NAT   : ESP AES-256-GCM ($([[ ${XFRM_NATT:-1} == 1 ]] && echo "NAT-T UDP/${XFRM_NATT_PORT:-4500}" || echo "raw ESP proto 50"))"
    fi
    if uses_ipx_bip; then
        echo "  IPX/BIP    : $IPX_IFACE ($IPX_IR_IP <-> $IPX_KH_IP) | IPv4 proto ${BIP_PROTO:-58} | crypto=$([[ ${IPX_CRYPTO:-1} == 1 ]] && echo on || echo off)"
        if [[ -s $IPX_HEALTH_FILE ]]; then
            echo "  IPX health : $(cat "$IPX_HEALTH_FILE" 2>/dev/null)"
        fi
    fi
    if uses_ipx_bip; then
        echo "  Control    : $(ctrl_bind_ip):$CTRL_PORT   (inside $IPX_IFACE, MTU/MSS: $MTU_VAL/$MSS_VAL)"
    elif [[ $LINK_TYPE == direct ]]; then
        echo "  Control    : $(bracket_addr "$TUN_IR_IP"):$CTRL_PORT   (direct mode: no MTU/MSS clamp applied)"
    else
        echo "  Control    : $TUN_IR_IP:$CTRL_PORT   MTU/MSS: $MTU_VAL/$MSS_VAL (fixed for IPv$IP_VER)"
    fi
    if [[ -n ${PORTS:-} ]]; then
        echo "  Forwarded  : $PORTS   (bind: $(bracket_addr "${FWD_BIND_IP:-0.0.0.0}"), TCP: $([[ $FWD_TCP == 1 ]] && echo yes || echo no), UDP: $([[ $FWD_UDP == 1 ]] && echo yes || echo no))"
    fi

    echo
    if [[ $LINK_TYPE == direct ]]; then
        echo -e "  ${CYAN}[*] Direct mode: no virtual interface is used; the public IP ($SELF_IP) is used as-is${NC}"
        if ping_peer "$PEER_IP" -c 2 -W 2 >/dev/null 2>&1; then
            echo -e "  ${GREEN}[*] ping $PEER_IP: SUCCESS${NC}"
        else
            echo -e "  ${RED}[x] ping $PEER_IP: FAILED${NC}"
        fi
    elif ip link show "$IFACE" >/dev/null 2>&1 && ip -4 addr show dev "$IFACE" | grep -q "inet $SELF_IP/"; then
        echo -e "  ${GREEN}[*] $IFACE: UP ($SELF_IP, mtu $(cat /sys/class/net/$IFACE/mtu 2>/dev/null))${NC}"
        if ping_peer "$PEER_IP" -c 2 -W 2 >/dev/null 2>&1; then
            echo -e "  ${GREEN}[*] ping $PEER_IP: SUCCESS${NC}"
        else
            echo -e "  ${RED}[x] ping $PEER_IP: FAILED${NC}"
        fi
    else
        echo -e "  ${RED}[x] $IFACE: DOWN / no $SELF_IP${NC}"
    fi

    local s
    local -a svcs=()
    [[ $LINK_TYPE == icmp ]] && svcs+=("$ICMP_SVC")
    svcs+=("$LINK_SVC")
    uses_xfrm_nat && [[ ${XFRM_NATT:-1} == 1 ]] && svcs+=("$NATT_SVC")
    uses_ipx_bip && svcs+=("$IPX_SVC")
    svcs+=("$CORE_SVC")
    for s in "${svcs[@]}"; do
        if systemctl is-active -q "$s"; then
            echo -e "  ${GREEN}[*] $s: active${NC}"
        else
            echo -e "  ${RED}[x] $s: $(systemctl is-active "$s")${NC}"
        fi
    done

    if [[ $ROLE == iran ]]; then
        echo -e "\n${CYAN}[*] Listeners (control port + forwarded ports):${NC}"
        ss -H -ltunp 2>/dev/null | grep "$CORE_PROC" | awk '{print "    " $1 "  " $5}' || true
    else
        echo -e "\n  Tunnel state (from client log): $(client_state)"
    fi

    echo -e "\n${CYAN}[*] Recent $CORE_NAME log:${NC}"
    core_log 10 | sed 's/^/    /'

    echo -e "\n${CYAN}[*] Firewall rules owned by this tunnel (tag BHGT):${NC}"
    local t
    for t in filter nat mangle; do
        iptables -t "$t" -S 2>/dev/null | grep -- "--comment" | grep BHGT | sed "s/-m comment --comment \"\\?BHGT\"\\? //; s/^/    [$t] /"
    done
    if command -v ip6tables >/dev/null 2>&1; then
        for t in filter nat mangle; do
            ip6tables -t "$t" -S 2>/dev/null | grep -- "--comment" | grep BHGT | sed "s/-m comment --comment \"\\?BHGT\"\\? //; s/^/    [ip6 $t] /"
        done
    fi
    echo -e "${CYAN}===============================================${NC}\n"
}

diagnose() {
    load_conf || { err "Not configured yet - run option 1 or 2 first."; return 1; }
    local outer_proto_desc="47 (GRE)"
    [[ $LINK_TYPE == ipip ]] && outer_proto_desc="4 (IPIP)"
    if [[ $LINK_TYPE == icmp ]]; then
        [[ $IP_VER == 6 ]] && outer_proto_desc="58 (ICMPv6)" || outer_proto_desc="1 (ICMP)"
    fi
    echo -e "\n${CYAN}================ DIAGNOSE ($ROLE | $LINK_LABEL | $CORE_NAME/$PROTO) ================${NC}"

    echo -e "\n${CYAN}1) Binary${NC}"
    if [[ -x $CORE_BIN ]] && is_elf "$CORE_BIN"; then
        res ok "$CORE_BIN  [$(bin_version | cut -c1-50)]  sha256=$(sha256sum "$CORE_BIN" | cut -c1-16)..."
        echo "      (compare the version/sha256 with the other server)"
    else
        res bad "$CORE_NAME binary missing/invalid: $CORE_BIN  -> menu option 7"
    fi

    echo -e "\n${CYAN}2) Services${NC}"
    if [[ $LINK_TYPE == icmp ]]; then
        if systemctl is-active -q "$ICMP_SVC"; then res ok "$ICMP_SVC active (mode=${ICMP_MODE:-client-server})"; else res bad "$ICMP_SVC is $(systemctl is-active "$ICMP_SVC")"; fi
    fi
    if systemctl is-active -q "$LINK_SVC"; then res ok "$LINK_SVC active"; else res bad "$LINK_SVC is $(systemctl is-active "$LINK_SVC")"; fi
    if systemctl is-active -q "$CORE_SVC"; then
        res ok "$CORE_SVC active (restarts so far: $(systemctl show -p NRestarts --value "$CORE_SVC" 2>/dev/null || echo '?'))"
    else
        res bad "$CORE_SVC is $(systemctl is-active "$CORE_SVC") (crash loop? see the log below)"
    fi

    echo -e "\n${CYAN}3) $LINK_LABEL link${NC}"
    if [[ $LINK_TYPE == direct ]]; then
        res ok "Direct mode: no virtual interface is used; $SELF_IP (this host's own public IP) is used as-is"
        if ping_peer "$PEER_IP" -c 2 -W 2 >/dev/null 2>&1; then
            res ok "ping $PEER_IP works"
        else
            res bad "ping $PEER_IP fails: check that $CTRL_PORT (and the forwarded ports) are reachable; the peer may simply block ICMP even if the tunnel itself works"
        fi
    elif ip -4 addr show dev "$IFACE" 2>/dev/null | grep -q "inet $SELF_IP/"; then
        local cur_mtu max_pl
        cur_mtu=$(cat "/sys/class/net/$IFACE/mtu" 2>/dev/null || echo "$MTU_VAL")
        max_pl=$((cur_mtu - 28))
        res ok "$IFACE has $SELF_IP (mtu $cur_mtu)"
        if [[ $LINK_TYPE == icmp ]]; then
            [[ -e /dev/net/tun ]] && res ok "/dev/net/tun available" || res bad "/dev/net/tun missing"
        elif ! ip -d link show "$IFACE" 2>/dev/null | grep -q "remote $REMOTE_IP"; then
            res warn "$IFACE does not point at remote $REMOTE_IP (wrong peer IP, or the link type differs from the other server)"
        fi
        # Check exact route to PEER_IP (catches overlapping DC/VPN/Docker routes)
        local rt_dev phys_if phys_rp all_rp rx_pkts tx_pkts neigh_line
        rt_dev=$(ip -4 route get "$PEER_IP" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n1)
        if [[ $rt_dev == "$IFACE" ]]; then
            res ok "route to $PEER_IP goes through $IFACE"
        else
            res bad "route to $PEER_IP goes through '${rt_dev:-none}' instead of $IFACE (overlapping subnet! Restart service or choose another preset like 192.168.88.1/2)"
        fi
        # Check rp_filter on both all and physical egress NIC
        if [[ $IP_VER == 6 ]]; then
            phys_if=$(ip -6 route get "$REMOTE_IP" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n1)
            ip -6 addr show 2>/dev/null | grep -qi "inet6 ${LOCAL_IP}/" || res warn "LOCAL_IP $LOCAL_IP is not directly on this host (1:1 NAT?)"
        else
            phys_if=$(ip -4 route get "$REMOTE_IP" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n1)
            ip -4 addr show 2>/dev/null | grep -q "inet ${LOCAL_IP}/" || res warn "LOCAL_IP $LOCAL_IP is not directly on this host (1:1 NAT?)"
        fi
        all_rp=$(cat /proc/sys/net/ipv4/conf/all/rp_filter 2>/dev/null || echo "?")
        phys_rp=$([[ -n $phys_if ]] && cat "/proc/sys/net/ipv4/conf/$phys_if/rp_filter" 2>/dev/null || echo "?")
        if [[ $all_rp == 0 && ( -z $phys_if || $phys_rp == 0 ) ]]; then
            res ok "rp_filter disabled (all=$all_rp, ${phys_if:-nic}=$phys_rp)"
        else
            res warn "rp_filter is active (all=$all_rp, ${phys_if:-nic}=$phys_rp) - run menu 6 to reload (max(all,nic) must be 0)"
        fi
        if ping_peer "$PEER_IP" -c 2 -W 2 >/dev/null 2>&1; then
            res ok "ping $PEER_IP works"
            local sz best=0
            for sz in "$max_pl" 1340 1300 1240 1200 1100 1000; do
                (( sz > max_pl )) && continue
                if ping -4 -M "do" -c 1 -W 2 -s "$sz" "$PEER_IP" >/dev/null 2>&1; then best=$sz; break; fi
            done
            if (( best == max_pl )); then
                res ok "full-size packets (mtu $cur_mtu) pass without fragmentation"
            elif (( best > 0 )); then
                res warn "largest unfragmented ping payload is $best (< $max_pl): real path MTU is below $cur_mtu -> lower MTU_VAL"
            else
                res bad "even 1000-byte DF pings are lost: MTU black hole or IP proto $outer_proto_desc filtering for larger packets"
            fi
        else
            rx_pkts=$(cat "/sys/class/net/$IFACE/statistics/rx_packets" 2>/dev/null || echo "?")
            tx_pkts=$(cat "/sys/class/net/$IFACE/statistics/tx_packets" 2>/dev/null || echo "?")
            res bad "ping $PEER_IP fails (counters: tx_packets=$tx_pkts rx_packets=$rx_pkts)"
            if [[ $LINK_TYPE == gretap ]]; then
                neigh_line=$(ip -4 neigh show "$PEER_IP" dev "$IFACE" 2>/dev/null | head -n1)
                echo "      gretap ARP state: ${neigh_line:-no entry}"
            fi
            if [[ $tx_pkts =~ ^[0-9]+$ && $rx_pkts =~ ^[0-9]+$ ]] && (( tx_pkts > 0 && rx_pkts == 0 )); then
                echo "      -> Packets leave $IFACE but 0 packets come back! Most common causes:"
                echo "         a) ISP / datacenter / cloud security-group blocks IP protocol $outer_proto_desc"
                echo "         b) Peer server link type differs (e.g. gre vs gretap vs ipip)"
                echo "         c) Peer server has wrong REMOTE_IP or is behind 1:1 NAT with mismatched public IP"
                echo "         d) If protocol $outer_proto_desc is blocked upstream, try another link type or 'direct' + Test connections (menu 10)!"
            fi
        fi
    else
        res bad "$IFACE missing or has no $SELF_IP"
    fi

    local m pub owners proto fl bind_list
    if [[ $ROLE == iran ]]; then
        echo -e "\n${CYAN}4) Control port $CTRL_PORT on this server${NC}"
        owners=$(ss -H -ltunp "sport = :$CTRL_PORT" 2>/dev/null)
        if [[ -z $owners ]]; then
            res bad "NOTHING listens on port $CTRL_PORT -> the Kharej client gets 'connection refused'"
        elif ctrl_ok; then
            res ok "$CORE_PROC listens: $(awk '{print $1 " " $5}' <<< "$owners" | paste -sd, -)"
        elif grep -q "$CORE_PROC" <<< "$owners"; then
            res warn "$CORE_PROC listens only partly for protocol '$PROTO':"
            echo "$owners" | sed 's/^/        /'
        else
            res bad "Port $CTRL_PORT is owned by ANOTHER program (the Kharej client talks to it, not to $CORE_NAME):"
            echo "$owners" | sed 's/^/        /'
            echo "      -> stop that program or run setup again with a different control port."
        fi

        echo -e "\n${CYAN}5) Forwarded ports (dual-stack IPv4 + IPv6)${NC}"
        for m in $PORTS; do
            pub=${m%%=*}
            for proto in tcp udp; do
                [[ $proto == tcp && $FWD_TCP != 1 ]] && continue
                [[ $proto == udp && $FWD_UDP != 1 ]] && continue
                fl="-ltnpH"; [[ $proto == udp ]] && fl="-lunpH"
                if iptables -t filter -S INPUT 2>/dev/null | grep -q -- "-p $proto .*--dport $pub .*BHGT"; then
                    res ok "IPv4 firewall ACCEPT rule for $proto port $pub present"
                else
                    res bad "IPv4 firewall ACCEPT rule for $proto port $pub missing (menu 6 to reload)"
                fi
                if has_ipv6 && command -v ip6tables >/dev/null 2>&1; then
                    if ip6tables -t filter -S INPUT 2>/dev/null | grep -q -- "-p $proto .*--dport $pub .*BHGT"; then
                        res ok "IPv6 firewall ACCEPT rule for $proto port $pub present"
                    else
                        res bad "IPv6 firewall ACCEPT rule for $proto port $pub missing (menu 6 to reload)"
                    fi
                fi
                bind_list=$(ss $fl "sport = :$pub" 2>/dev/null | grep "$CORE_PROC" | awk '{print $4}' | paste -sd, -)
                if [[ -n $bind_list ]]; then
                    res ok "$CORE_NAME listens on $proto port $pub ($bind_list)"
                elif [[ -n $(ss $fl "sport = :$pub" 2>/dev/null) ]]; then
                    res bad "$proto port $pub is held by another program: $(ss $fl "sport = :$pub" | awk '{print $6}' | head -n1)"
                else
                    res warn "nothing listens on $proto $pub yet (normal until the Kharej client has connected)"
                fi
            done
        done
    else
        echo -e "\n${CYAN}4) Reaching the Iran control port${NC}"
        local state rc
        state=$(client_state)
        if [[ $state == up ]]; then
            res ok "Tunnel is established (client log); skipping the raw probe so it cannot disturb live traffic"
        elif { [[ $CORE == frp ]] && ctrl_proto_is_udp; } || bh_is_udp_tunnel; then
            res warn "UDP-based transport ($PROTO) cannot be probed with a plain TCP connect - read the client log below"
        else
            local probe_ip
            probe_ip=$(ctrl_peer_ip)
            timeout 3 bash -c "exec 3<>/dev/tcp/$probe_ip/$CTRL_PORT" 2>/dev/null
            rc=$?
            case $rc in
                0)   res warn "TCP connect to $(bracket_addr "$probe_ip"):$CTRL_PORT works but no tunnel is established -> the program there hangs up (port owner / token / obfsKey / wsPath / protocol / profile / binary mismatch). Run Diagnose on the IRAN server." ;;
                124) res bad "TCP connect to $(bracket_addr "$probe_ip"):$CTRL_PORT TIMED OUT (packets dropped: MTU/firewall, or a blocked path in Direct mode)" ;;
                *)   res bad "TCP connect to $(bracket_addr "$probe_ip"):$CTRL_PORT REFUSED: nothing listens there (Iran $CORE_NAME not running / different port)" ;;
            esac
        fi
        echo
        if ask_yn "Test local target ports on this Kharej server? (e.g. is your SOCKS/Xray listening)" n; then
            local raw
            ask raw "Target ports, comma separated" "${PORTS// /,}"
            if parse_ports "$raw"; then
                for m in "${PORT_MAP[@]}"; do
                    pub=${m#*=}
                    if timeout 2 bash -c "exec 3<>/dev/tcp/127.0.0.1/$pub" 2>/dev/null; then
                        res ok "127.0.0.1:$pub accepts connections"
                    else
                        res bad "127.0.0.1:$pub refuses connections: forwarded traffic to it will fail"
                    fi
                done
            fi
        fi
    fi

    if uses_xfrm_nat; then
        echo -e "\n${CYAN}XFRM (IPsec ESP) + NAT-T state${NC}"
        if [[ ${XFRM_NATT:-1} == 1 ]]; then
            if systemctl is-active -q "$NATT_SVC"; then
                res ok "$NATT_SVC active (UDP/${XFRM_NATT_PORT:-4500} encap espinudp)"
            else
                res bad "$NATT_SVC is $(systemctl is-active "$NATT_SVC") - NAT-T packets will drop!"
            fi
        fi
        local xst
        xst=$(ip -s xfrm state list 2>/dev/null | grep -A 6 "reqid $XFRM_REQID" | head -n 20)
        if [[ -n $xst ]]; then
            res ok "XFRM states (reqid $XFRM_REQID) present:"
            echo "$xst" | sed 's/^/        /'
        else
            res bad "No XFRM states found for reqid $XFRM_REQID - run menu 6 to reload"
        fi
    fi

    if uses_ipx_bip; then
        echo -e "\n${CYAN}TUN + IPX + BIP health service ($IPX_IFACE, IPv4 proto ${BIP_PROTO:-58})${NC}"
        if systemctl is-active -q "$IPX_SVC"; then
            res ok "$IPX_SVC active"
        else
            res bad "$IPX_SVC is $(systemctl is-active "$IPX_SVC") - check: journalctl -u $IPX_SVC -n 20"
        fi
        if [[ -s $IPX_HEALTH_FILE ]] && command -v python3 >/dev/null 2>&1; then
            python3 - "$IPX_HEALTH_FILE" <<'IPXHEOF'
import json, sys
d = json.load(open(sys.argv[1], "r", encoding="utf-8"))
st = d.get("state", "?")
print("  [HEALTH] state=%s proto=%s(%s) phys=%s(l2=%s) bpf=%s sendmmsg=%s rtt=%sms tx=%s rx=%s auth_fail=%s replay_drop=%s" % (
    st, d.get("proto"), d.get("proto_hex"), d.get("phys_if"), d.get("l2_len"),
    d.get("bpf_attached"), d.get("sendmmsg_ok"), d.get("rtt_ms"),
    d.get("tx_pkts"), d.get("rx_pkts"), d.get("auth_fail"), d.get("replay_drop"),
))
if d.get("warning"):
    print("  [WARN]   " + d["warning"])
IPXHEOF
        else
            res warn "No health JSON yet at $IPX_HEALTH_FILE"
        fi
    fi

    echo -e "\n${CYAN}Other NAT rules that could hijack traffic${NC}"
    local foreign
    foreign=$(iptables -t nat -S 2>/dev/null | grep -E -- "-j (DNAT|REDIRECT)" | grep -v BHGT | head -n 8)
    if [[ -n $foreign ]]; then
        res warn "foreign DNAT/REDIRECT rules exist (tunnel traffic is exempted, but check them):"
        echo "$foreign" | sed 's/^/        /'
    else
        res ok "none"
    fi

    echo -e "\n${CYAN}Recent $CORE_NAME log${NC}"
    core_log 12 | sed 's/^/    /'

    echo -e "\n${CYAN}How to read common errors${NC}"
    echo "    'failed to read message length ... EOF' on the Kharej client: the TCP connection worked, then the other end"
    echo "    closed it at once. With matching tokens the thing answering is not your core server (port owner, see Iran"
    echo "    step 4), uses another protocol/profile/obfsKey, or is a different build (compare sha256 in step 1 on both servers)."
    echo -e "${CYAN}======================================================${NC}\n"
}

# ------------------------------------------------------------------------------
# Test connections: benchmark ALL Backhaul & FRP protocols end-to-end
# ------------------------------------------------------------------------------
test_connections() {
    echo -e "\n${CYAN}================ TEST CONNECTIONS (ALL PROTOCOLS BENCHMARK) ================${NC}"
    info "This benchmarks Backhaul (16 protocols) and FRP (13 protocols) between Iran and Kharej,"
    info "measures ping, jitter, download & upload speed (Mbps), loss and connect time,"
    info "scores every working protocol (0-100), and suggests the best one as the default tunnel."
    warn "Does NOT modify tunnel.conf or stop your existing tunnel services (uses temp BHTEST firewall rules)."
    echo

    ensure_deps || return 1
    ensure_python3 || return 1

    # Load existing tunnel.conf values into locals only so we never mutate active globals.
    local cfg_role="" cfg_link="" cfg_ipver="4" cfg_local="" cfg_remote="" cfg_self="" cfg_peer="" cfg_iface="" cfg_ctrl="" cfg_ports=""
    if [[ -f $CONF_FILE ]]; then
        eval "$(
            ROLE="" LINK_TYPE="" IP_VER=4 LOCAL_IP="" REMOTE_IP="" SELF_IP="" PEER_IP="" IFACE="" CTRL_PORT="" PORTS=""
            # shellcheck disable=SC1090
            source "$CONF_FILE" 2>/dev/null || true
            printf 'cfg_role=%q cfg_link=%q cfg_ipver=%q cfg_local=%q cfg_remote=%q cfg_self=%q cfg_peer=%q cfg_iface=%q cfg_ctrl=%q cfg_ports=%q\n' \
                "$ROLE" "$LINK_TYPE" "${IP_VER:-4}" "$LOCAL_IP" "$REMOTE_IP" "$SELF_IP" "$PEER_IP" "$IFACE" "$CTRL_PORT" "$PORTS"
        )"
    fi

    local def_role="1" b_role="iran" rc
    [[ $cfg_role == kharej ]] && def_role="2"
    echo "   1) IRAN server   (start this FIRST - listens for Kharej & drives scoring)"
    echo "   2) KHAREJ client (start this SECOND - connects to Iran & echoes benchmark traffic)"
    MENU_MAX=2
    ask_valid rc "Select role for this test" "$def_role" valid_menu "Enter 1 or 2."
    if (( 10#$rc == 2 )); then b_role="kharej"; else b_role="iran"; fi

    local b_link="direct" b_ipver="4" b_bind="" b_peer="" path_choice="2" ip_validator="valid_ipv4"
    if [[ -n $cfg_link && $cfg_link != direct && -n $cfg_self && -n $cfg_peer ]]; then
        echo
        info "Test path:"
        echo "   1) Over current $cfg_link tunnel ($cfg_iface: $cfg_self <-> $cfg_peer)"
        echo "   2) Direct over public IPs (recommended to compare raw ISP/anti-DPI protocols)"
        MENU_MAX=2
        ask_valid path_choice "Select test path" "2" valid_menu "Enter 1 or 2."
    fi

    if [[ $path_choice == 1 && -n $cfg_link && $cfg_link != direct && -n $cfg_self && -n $cfg_peer ]]; then
        b_link="$cfg_link"
        b_ipver="4"
        b_bind="$cfg_self"
        b_peer="$cfg_peer"
        if ! ip -4 addr show dev "$cfg_iface" 2>/dev/null | grep -q "inet ${cfg_self}/"; then
            warn "$cfg_iface does not currently have $cfg_self - the test over this link may fail unless the link is up."
        fi
    else
        b_link="direct"
        local def_iv="1"
        [[ $cfg_ipver == 6 ]] && def_iv="2"
        echo
        echo "   1) IPv4"
        echo "   2) IPv6"
        MENU_MAX=2
        ask_valid rc "Select IP version for the test path" "$def_iv" valid_menu "Enter 1 or 2."
        if (( 10#$rc == 2 )); then b_ipver="6"; ip_validator="valid_ipv6"; fi
        if [[ $b_ipver == 6 ]] && ! has_ipv6; then
            err "IPv6 is disabled on this host."
            return 1
        fi
        local def_local=""
        if [[ $cfg_ipver == "$b_ipver" && -n $cfg_local ]]; then
            def_local="$cfg_local"
        else
            def_local=$(IP_VER="$b_ipver" detect_ip)
        fi
        local def_remote=""
        [[ $cfg_ipver == "$b_ipver" && -n $cfg_remote ]] && def_remote="$cfg_remote"
        if [[ $b_role == iran ]]; then
            ask_valid b_bind "IRAN bind IP for benchmark" "$def_local" "$ip_validator" "Not a valid IPv$b_ipver address."
            ask_valid b_peer "KHAREJ public IP (optional firewall restriction, Enter = allow any)" "$def_remote" valid_opt_ip_or_host "Enter a valid IPv4/IPv6 address or leave empty."
            b_bind=$(canon_ip "$b_bind")
            [[ -n $b_peer ]] && b_peer=$(canon_ip "$b_peer")
        else
            ask_valid b_peer "IRAN server IP to connect to" "$def_remote" "$ip_validator" "Not a valid IPv$b_ipver address."
            b_peer=$(canon_ip "$b_peer")
            b_bind="$def_local"
        fi
    fi

    local excl_ports="${cfg_ctrl:-}" m
    for m in ${cfg_ports:-}; do
        excl_ports+=" ${m%%=*}"
    done
    local def_sync b_sync b_token b_suite="all" b_mb="12" b_secs="2.5" b_pings="10"
    if [[ $b_role == iran ]]; then
        def_sync=$(pick_free_port "$excl_ports" 39090)
        ask_valid b_sync "Sync coordination port (TCP, must match on Kharej)" "$def_sync" valid_port "Port must be 1-65535."
    else
        ask_valid b_sync "Sync coordination port (same as shown on Iran)" "39090" valid_port "Port must be 1-65535."
    fi
    ask_valid b_token "Temporary test token (must match on both sides)" "bench1234" valid_token "1-64 chars from: A-Z a-z 0-9 . _ ~ @ % + = -"

    if [[ $b_role == iran ]]; then
        local sc
        echo
        info "Protocol suite to benchmark:"
        echo "   1) All Backhaul + FRP protocols (29 total: 16 Backhaul + 13 FRP)"
        echo "   2) Backhaul only (16 protocols)"
        echo "   3) FRP only (13 protocols)"
        echo "   4) Quick top set (15 key protocols: tcp, tls, tlsmux, quic, kcp, h2, tspu, wssmux + FRP tcp, stealth, tls-frag, wss-stealth, obfs-kcp, quic-h3, quic-h3-obfs)"
        MENU_MAX=4
        ask_valid sc "Select suite" "1" valid_menu "Enter 1 to 4."
        case $((10#$sc)) in
            2) b_suite="backhaul" ;;
            3) b_suite="frp" ;;
            4) b_suite="quick" ;;
            *) b_suite="all" ;;
        esac
        ask_valid b_mb "Max transfer per direction per protocol (MB)" "12" valid_bench_mb "Enter 1 to 200."
        ask_valid b_secs "Max duration per direction per protocol (seconds)" "2.5" valid_bench_secs "Enter 1 to 15."
        ask_valid b_pings "Ping probes per protocol (for RTT & jitter)" "10" valid_bench_pings "Enter 3 to 50."
    fi

    # Check/download binaries for selected cores without altering tunnel.conf
    local has_bh=0 has_frp=0 need_bh=1 need_frp=1
    if [[ $b_role == iran ]]; then
        [[ $b_suite == frp ]] && need_bh=0
        [[ $b_suite == backhaul ]] && need_frp=0
    fi
    if (( need_bh )); then
        if [[ -x $BACKHAUL_BIN ]] && is_elf "$BACKHAUL_BIN"; then
            has_bh=1
            ok "Backhaul binary ready ($BACKHAUL_BIN)."
        elif ask_yn "Backhaul binary not installed yet - download it now to test Backhaul protocols?" y; then
            if ensure_bench_binary backhaul "$b_role"; then has_bh=1; else warn "Skipping Backhaul protocols."; fi
        else
            warn "Skipping Backhaul protocols."
        fi
    fi
    local frp_path="$FRPS_BIN"
    [[ $b_role == kharej ]] && frp_path="$FRPC_BIN"
    if (( need_frp )); then
        if [[ -x $frp_path ]] && is_elf "$frp_path"; then
            has_frp=1
            ok "FRP binary ready ($frp_path)."
        elif ask_yn "FRP binary ($frp_path) not installed yet - download it now to test FRP protocols?" y; then
            if ensure_bench_binary frp "$b_role"; then has_frp=1; else warn "Skipping FRP protocols."; fi
        else
            warn "Skipping FRP protocols."
        fi
    fi
    if (( has_bh == 0 && has_frp == 0 )); then
        err "Neither Backhaul nor FRP binary is available - cannot run benchmark."
        return 1
    fi

    local b_ctrl="" b_fwd="" b_aux="" b_tgt="" b_natt=""
    if [[ $b_role == iran ]]; then
        b_ctrl=$(pick_free_port "$excl_ports $b_sync" 39091)
        b_fwd=$(pick_free_port "$excl_ports $b_sync $b_ctrl" 39092)
        b_aux=$(pick_free_port "$excl_ports $b_sync $b_ctrl $b_fwd" 39093)
        b_natt=$(pick_free_port "$excl_ports $b_sync $b_ctrl $b_fwd $b_aux" 39095)
        if (( has_bh )) && ! [[ -s $TLS_CERT && -s $TLS_KEY ]] && ! command -v openssl >/dev/null 2>&1; then
            warn "openssl not found - TLS-based Backhaul tests may need openssl."
        fi
    else
        b_tgt=$(pick_free_port "$excl_ports $b_sync" 39094)
        b_natt=$(pick_free_port "$excl_ports $b_sync $b_tgt" 39095)
    fi

    local tmpdir bench_py ipx_bench_py cert_arg="" key_arg=""
    tmpdir=$(mktemp -d) || return 1
    bench_py="$tmpdir/bench.py"
    ipx_bench_py="$tmpdir/ipx-bip.py"
    write_ipx_helper "$ipx_bench_py"
    if [[ -s $TLS_CERT && -s $TLS_KEY ]]; then
        cert_arg="$TLS_CERT"
        key_arg="$TLS_KEY"
    fi

    cat <<'BENCH_EOF' > "$bench_py"
import argparse
import hashlib
import hmac
import json
import os
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

TAG = "BHTEST"
PAYLOAD_BUF = os.urandom(65536)

BACKHAUL_ALL = [
    "tcp", "tcpmux", "udp", "ws", "wsmux", "wss", "wssmux",
    "tls", "tlsmux", "quic", "kcp", "h2", "h2c", "tspu", "tcp-xfrm-nat", "tun-ipx-bip",
]
FRP_ALL = [
    "tcp", "kcp", "quic", "websocket", "wss", "tls-frag",
    "stealth", "wss-stealth", "obfs-kcp", "quic-h3", "quic-h3-obfs", "tcp-xfrm-nat", "tun-ipx-bip",
]
BENCH_XFRM_REQID = 10048
BENCH_IPX_IFACE = "ipx-b1"
BENCH_IPX_IR = "10.201.99.1"
BENCH_IPX_KH = "10.201.99.2"
BENCH_BIP_PROTO = 58
SOL_UDP = 17
UDP_ENCAP = 100
UDP_ENCAP_ESPINUDP = 2
QUICK_BH = ["tcp", "tls", "tlsmux", "quic", "kcp", "h2", "tspu", "wssmux"]
QUICK_FRP = ["tcp", "stealth", "tls-frag", "wss-stealth", "obfs-kcp", "quic-h3", "quic-h3-obfs"]

BH_TLS_PROTOS = {"wss", "wssmux", "tls", "tlsmux", "tspu", "quic", "h2"}
BH_WS_PROTOS = {"ws", "wss", "wsmux", "wssmux"}
BH_MUX_PROTOS = {"tcpmux", "tlsmux", "wsmux", "wssmux", "kcp"}
BH_UDP_TUNNEL = {"quic", "kcp"}
FRP_OBFS_PROTOS = {"stealth", "wss-stealth", "obfs-kcp", "quic-h3-obfs"}
FRP_DEDICATED_TCP = {"stealth", "wss-stealth"}
FRP_UDP_PROTOS = {"kcp", "quic", "obfs-kcp", "quic-h3", "quic-h3-obfs"}
FRP_KCP_PROTOS = {"kcp", "obfs-kcp"}
FRP_TLS_FRAG_PROTOS = {"tls-frag", "wss-stealth"}


def fmt_addr(host, port):
    if ":" in host:
        return "[%s]:%d" % (host, port)
    return "%s:%d" % (host, port)


def is_ipv6(ip):
    return bool(ip and ":" in ip)


def run_quiet(cmd):
    try:
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=5)
    except Exception:
        return None


def detect_ipt_cmd(binary):
    if not shutil.which(binary):
        return None
    r = run_quiet([binary, "-w", "5", "-L", "-n"])
    if r is not None and r.returncode == 0:
        return [binary, "-w", "5"]
    return [binary]


IPT4 = detect_ipt_cmd("iptables")
IPT6 = detect_ipt_cmd("ip6tables")


def ipt_insert(cmd, args):
    if not cmd:
        return
    pre, post = [], []
    for i, a in enumerate(args):
        if a == "-j":
            pre = args[:i]
            post = args[i:]
            break
    spec = pre + ["-m", "comment", "--comment", TAG] + post
    chk = run_quiet(cmd + ["-t", "filter", "-C"] + spec)
    if chk is None or chk.returncode != 0:
        run_quiet(cmd + ["-t", "filter", "-I", spec[0], "1"] + spec[1:])


def fw_apply(role, ipver, bind_ip, peer_ip, sync_port, ctrl_port):
    cmd = IPT6 if ipver == 6 else IPT4
    if not cmd:
        return
    if role == "iran":
        base = []
        if peer_ip and ((ipver == 6) == is_ipv6(peer_ip)):
            base += ["-s", peer_ip]
        ipt_insert(cmd, ["INPUT"] + base + ["-p", "tcp", "--dport", str(sync_port), "-j", "ACCEPT"])
        if ctrl_port:
            ipt_insert(cmd, ["INPUT"] + base + ["-p", "tcp", "--dport", str(ctrl_port), "-j", "ACCEPT"])
            ipt_insert(cmd, ["INPUT"] + base + ["-p", "udp", "--dport", str(ctrl_port), "-j", "ACCEPT"])
    else:
        base_out = ["-d", peer_ip] if peer_ip else []
        base_in = ["-s", peer_ip] if peer_ip else []
        ipt_insert(cmd, ["OUTPUT"] + base_out + ["-p", "tcp", "--dport", str(sync_port), "-j", "ACCEPT"])
        ipt_insert(cmd, ["INPUT"] + base_in + ["-p", "tcp", "--sport", str(sync_port), "-j", "ACCEPT"])
        if ctrl_port:
            ipt_insert(cmd, ["OUTPUT"] + base_out + ["-p", "tcp", "--dport", str(ctrl_port), "-j", "ACCEPT"])
            ipt_insert(cmd, ["INPUT"] + base_in + ["-p", "tcp", "--sport", str(ctrl_port), "-j", "ACCEPT"])
            ipt_insert(cmd, ["OUTPUT"] + base_out + ["-p", "udp", "--dport", str(ctrl_port), "-j", "ACCEPT"])
            ipt_insert(cmd, ["INPUT"] + base_in + ["-p", "udp", "--sport", str(ctrl_port), "-j", "ACCEPT"])


def fw_purge():
    for cmd in (IPT4, IPT6):
        if not cmd:
            continue
        for tbl in ("filter", "mangle", "nat"):
            r = run_quiet(cmd + ["-t", tbl, "-S"])
            if not r or r.returncode != 0:
                continue
            for line in r.stdout.splitlines():
                if "--comment" not in line:
                    continue
                try:
                    toks = shlex.split(line)
                except Exception:
                    toks = line.replace('"', "").split()
                if "-A" not in toks:
                    continue
                matched = False
                for i in range(len(toks) - 1):
                    if toks[i] == "--comment" and toks[i + 1] == TAG:
                        matched = True
                        break
                if matched:
                    toks[0] = "-D"
                    run_quiet(cmd + ["-t", tbl] + toks)


def norm_ip(ip):
    if ip and ip.startswith("::ffff:") and "." in ip:
        return ip[7:]
    return ip


def bench_xfrm_derive(token):
    def h(label):
        return hashlib.sha256((label + token).encode("utf-8")).hexdigest()
    spi_ir = (int(h("BENCH|IR2KH|SPI|")[:8], 16) & 0x6FFFFFFF) | 0x10000000
    spi_kh = (int(h("BENCH|KH2IR|SPI|")[:8], 16) & 0x6FFFFFFF) | 0x10000000
    if spi_kh == spi_ir:
        spi_kh = (spi_kh + 1) & 0x7FFFFFFF
    k_ir = "0x" + h("BENCH|IR2KH|KEY|") + h("BENCH|IR2KH|SALT|")[:8]
    k_kh = "0x" + h("BENCH|KH2IR|KEY|") + h("BENCH|KH2IR|SALT|")[:8]
    return "0x%08x" % spi_ir, "0x%08x" % spi_kh, k_ir, k_kh


def bench_xfrm_up(role, local_ip, remote_ip, ctrl_port, local_natt, remote_natt, token):
    local_ip = norm_ip(local_ip)
    remote_ip = norm_ip(remote_ip)
    is_v6 = is_ipv6(local_ip) or is_ipv6(remote_ip)
    pfx = "128" if is_v6 else "32"
    oaddr = "::" if is_v6 else "0.0.0.0"
    for mod in ("xfrm_user", "xfrm_algo", "esp4", "esp6", "xfrm4_mode_transport", "xfrm6_mode_transport", "gcm", "aes", "udp_tunnel"):
        run_quiet(["modprobe", mod])

    # Open temporary UDP_ENCAP_ESPINUDP socket so kernel passes incoming ESP-in-UDP to XFRM.
    fam = socket.AF_INET6 if is_v6 else socket.AF_INET
    usock = socket.socket(fam, socket.SOCK_DGRAM)
    usock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        usock.bind((local_ip, local_natt))
    except OSError:
        usock.bind(("::" if is_v6 else "0.0.0.0", local_natt))
    usock.setsockopt(SOL_UDP, UDP_ENCAP, struct.pack("I", UDP_ENCAP_ESPINUDP))

    # Open firewall for NAT-T UDP port under BHTEST tag
    cmd = IPT6 if is_v6 else IPT4
    if cmd:
        if role == "iran":
            ipt_insert(cmd, ["INPUT", "-s", remote_ip, "-p", "udp", "--dport", str(local_natt), "-j", "ACCEPT"])
            ipt_insert(cmd, ["OUTPUT", "-d", remote_ip, "-p", "udp", "--sport", str(local_natt), "-j", "ACCEPT"])
            ipt_insert(cmd, ["INPUT", "-s", remote_ip, "-p", "udp", "--sport", str(remote_natt), "-j", "ACCEPT"])
            ipt_insert(cmd, ["OUTPUT", "-d", remote_ip, "-p", "udp", "--dport", str(remote_natt), "-j", "ACCEPT"])
        else:
            ipt_insert(cmd, ["OUTPUT", "-d", remote_ip, "-p", "udp", "--dport", str(remote_natt), "-j", "ACCEPT"])
            ipt_insert(cmd, ["INPUT", "-s", remote_ip, "-p", "udp", "--sport", str(remote_natt), "-j", "ACCEPT"])
            ipt_insert(cmd, ["OUTPUT", "-d", remote_ip, "-p", "udp", "--sport", str(local_natt), "-j", "ACCEPT"])
            ipt_insert(cmd, ["INPUT", "-s", remote_ip, "-p", "udp", "--dport", str(local_natt), "-j", "ACCEPT"])
        for ch, fl in (("OUTPUT", "--dport"), ("OUTPUT", "--sport"), ("INPUT", "--dport"), ("INPUT", "--sport")):
            run_quiet(cmd + ["-t", "mangle", "-I", ch, "1", "-p", "tcp", fl, str(ctrl_port), "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", TAG, "-j", "TCPMSS", "--set-mss", "1200"])

    spi_ir, spi_kh, k_ir, k_kh = bench_xfrm_derive(token)
    if role == "iran":
        cmds = [
            ["ip", "xfrm", "state", "add", "src", local_ip, "dst", remote_ip, "proto", "esp", "spi", spi_ir, "reqid", str(BENCH_XFRM_REQID), "mode", "transport", "replay-window", "64", "aead", "rfc4106(gcm(aes))", k_ir, "128", "encap", "espinudp", str(local_natt), str(remote_natt), oaddr],
            ["ip", "xfrm", "state", "add", "src", remote_ip, "dst", local_ip, "proto", "esp", "spi", spi_kh, "reqid", str(BENCH_XFRM_REQID), "mode", "transport", "replay-window", "64", "aead", "rfc4106(gcm(aes))", k_kh, "128", "encap", "espinudp", str(remote_natt), str(local_natt), oaddr],
            ["ip", "xfrm", "policy", "add", "src", "%s/%s" % (remote_ip, pfx), "dst", "%s/%s" % (local_ip, pfx), "proto", "tcp", "dport", str(ctrl_port), "dir", "in", "priority", "110", "tmpl", "src", remote_ip, "dst", local_ip, "proto", "esp", "spi", spi_kh, "reqid", str(BENCH_XFRM_REQID), "mode", "transport"],
            ["ip", "xfrm", "policy", "add", "src", "%s/%s" % (local_ip, pfx), "dst", "%s/%s" % (remote_ip, pfx), "proto", "tcp", "sport", str(ctrl_port), "dir", "out", "priority", "110", "tmpl", "src", local_ip, "dst", remote_ip, "proto", "esp", "spi", spi_ir, "reqid", str(BENCH_XFRM_REQID), "mode", "transport"],
        ]
    else:
        cmds = [
            ["ip", "xfrm", "state", "add", "src", local_ip, "dst", remote_ip, "proto", "esp", "spi", spi_kh, "reqid", str(BENCH_XFRM_REQID), "mode", "transport", "replay-window", "64", "aead", "rfc4106(gcm(aes))", k_kh, "128", "encap", "espinudp", str(local_natt), str(remote_natt), oaddr],
            ["ip", "xfrm", "state", "add", "src", remote_ip, "dst", local_ip, "proto", "esp", "spi", spi_ir, "reqid", str(BENCH_XFRM_REQID), "mode", "transport", "replay-window", "64", "aead", "rfc4106(gcm(aes))", k_ir, "128", "encap", "espinudp", str(remote_natt), str(local_natt), oaddr],
            ["ip", "xfrm", "policy", "add", "src", "%s/%s" % (local_ip, pfx), "dst", "%s/%s" % (remote_ip, pfx), "proto", "tcp", "dport", str(ctrl_port), "dir", "out", "priority", "110", "tmpl", "src", local_ip, "dst", remote_ip, "proto", "esp", "spi", spi_kh, "reqid", str(BENCH_XFRM_REQID), "mode", "transport"],
            ["ip", "xfrm", "policy", "add", "src", "%s/%s" % (remote_ip, pfx), "dst", "%s/%s" % (local_ip, pfx), "proto", "tcp", "sport", str(ctrl_port), "dir", "in", "priority", "110", "tmpl", "src", remote_ip, "dst", local_ip, "proto", "esp", "spi", spi_ir, "reqid", str(BENCH_XFRM_REQID), "mode", "transport"],
        ]
    ctx = {"role": role, "local_ip": local_ip, "remote_ip": remote_ip, "pfx": pfx, "ctrl_port": ctrl_port, "spi_ir": spi_ir, "spi_kh": spi_kh, "usock": usock}
    try:
        for c in cmds:
            r = subprocess.run(c, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=5)
            if r.returncode != 0:
                bench_xfrm_down(ctx)
                err_m = (r.stderr or r.stdout or "ip xfrm failed").strip().splitlines()[-1]
                return None, err_m[:90]
    except Exception as e:
        bench_xfrm_down(ctx)
        return None, str(e)[:90]
    return ctx, ""


def bench_xfrm_down(ctx):
    if not ctx:
        return
    role = ctx["role"]
    li = ctx["local_ip"]
    ri = ctx["remote_ip"]
    pfx = ctx["pfx"]
    cp = str(ctx["ctrl_port"])
    if role == "iran":
        dels = [
            ["ip", "xfrm", "policy", "delete", "src", "%s/%s" % (ri, pfx), "dst", "%s/%s" % (li, pfx), "proto", "tcp", "dport", cp, "dir", "in"],
            ["ip", "xfrm", "policy", "delete", "src", "%s/%s" % (li, pfx), "dst", "%s/%s" % (ri, pfx), "proto", "tcp", "sport", cp, "dir", "out"],
            ["ip", "xfrm", "state", "delete", "src", li, "dst", ri, "proto", "esp", "spi", ctx["spi_ir"]],
            ["ip", "xfrm", "state", "delete", "src", ri, "dst", li, "proto", "esp", "spi", ctx["spi_kh"]],
        ]
    else:
        dels = [
            ["ip", "xfrm", "policy", "delete", "src", "%s/%s" % (li, pfx), "dst", "%s/%s" % (ri, pfx), "proto", "tcp", "dport", cp, "dir", "out"],
            ["ip", "xfrm", "policy", "delete", "src", "%s/%s" % (ri, pfx), "dst", "%s/%s" % (li, pfx), "proto", "tcp", "sport", cp, "dir", "in"],
            ["ip", "xfrm", "state", "delete", "src", li, "dst", ri, "proto", "esp", "spi", ctx["spi_kh"]],
            ["ip", "xfrm", "state", "delete", "src", ri, "dst", li, "proto", "esp", "spi", ctx["spi_ir"]],
        ]
    for c in dels:
        run_quiet(c)
    usock = ctx.get("usock")
    if usock is not None:
        try:
            usock.close()
        except Exception:
            pass


def bench_ipx_up(role, ipx_py, local_ip, remote_ip, token, tmpdir):
    local_ip = norm_ip(local_ip)
    remote_ip = norm_ip(remote_ip)
    if is_ipv6(local_ip) or is_ipv6(remote_ip):
        return None, "tun-ipx-bip requires IPv4 underlay (IPv4 proto 58)"
    if not ipx_py or not os.path.isfile(ipx_py):
        return None, "missing ipx-bip.py helper"
    if not os.path.exists("/dev/net/tun"):
        return None, "/dev/net/tun unavailable"
    self_ip = BENCH_IPX_IR if role == "iran" else BENCH_IPX_KH
    peer_ip = BENCH_IPX_KH if role == "iran" else BENCH_IPX_IR
    health_p = os.path.join(tmpdir, "ipx-bench-health.json")
    log_p = os.path.join(tmpdir, "ipx-bench.log")
    if os.path.exists(health_p):
        try:
            os.remove(health_p)
        except Exception:
            pass
    if IPT4:
        ipt_insert(IPT4, ["INPUT", "-s", remote_ip, "-p", str(BENCH_BIP_PROTO), "-j", "ACCEPT"])
        ipt_insert(IPT4, ["OUTPUT", "-d", remote_ip, "-p", str(BENCH_BIP_PROTO), "-j", "ACCEPT"])
        ipt_insert(IPT4, ["INPUT", "-i", BENCH_IPX_IFACE, "-j", "ACCEPT"])
        ipt_insert(IPT4, ["OUTPUT", "-o", BENCH_IPX_IFACE, "-j", "ACCEPT"])
        for ch, flag in (("OUTPUT", "-o"), ("INPUT", "-i")):
            run_quiet(IPT4 + ["-t", "mangle", "-I", ch, "1", flag, BENCH_IPX_IFACE, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "comment", "--comment", TAG, "-j", "TCPMSS", "--set-mss", "1240"])
    log_f = open(log_p, "w", encoding="utf-8")
    proc = subprocess.Popen(
        [
            sys.executable, ipx_py,
            "--role", role,
            "--iface", BENCH_IPX_IFACE,
            "--local", local_ip,
            "--remote", remote_ip,
            "--self-ip", self_ip,
            "--peer-ip", peer_ip,
            "--pfx", "30",
            "--mtu", "1400",
            "--bip-proto", str(BENCH_BIP_PROTO),
            "--ttl", "64",
            "--crypto", "1",
            "--key", "BENCH|" + token,
            "--batch", "16",
            "--health-file", health_p,
        ],
        stdout=log_f,
        stderr=subprocess.STDOUT,
    )
    log_f.close()
    end_t = time.monotonic() + 4.0
    while time.monotonic() < end_t:
        if proc.poll() is not None:
            return None, tail_log(log_p, 90) or "ipx-bip exited"
        r = run_quiet(["ip", "-4", "addr", "show", "dev", BENCH_IPX_IFACE])
        if r and ("inet %s/" % self_ip) in r.stdout:
            return {"proc": proc, "health_p": health_p, "log_p": log_p}, ""
        time.sleep(0.15)
    stop_proc(proc)
    return None, tail_log(log_p, 90) or "ipx-b1 timed out"


def bench_ipx_diag(ctx):
    if not ctx:
        return ""
    try:
        with open(ctx["health_p"], "r", encoding="utf-8") as f:
            d = json.load(f)
        if d.get("tx_pkts", 0) > 0 and d.get("rx_pkts", 0) == 0:
            return "IPv4 proto %s blocked (tx=%s rx=0)" % (d.get("proto", BENCH_BIP_PROTO), d.get("tx_pkts"))
        if d.get("warning"):
            return str(d["warning"])[:90]
    except Exception:
        pass
    return ""


def bench_ipx_down(ctx):
    if not ctx:
        return
    stop_proc(ctx.get("proc"))
    run_quiet(["ip", "link", "del", BENCH_IPX_IFACE])


def stop_proc(proc):
    if proc is None:
        return
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=1.5)
    except Exception:
        pass


def port_listening(proto, port):
    flag = "-lun" if proto == "udp" else "-ltn"
    r = run_quiet(["ss", "-H", flag, "sport = :%d" % port])
    return bool(r and r.stdout.strip())


def wait_port_free(port, timeout=2.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if not port_listening("tcp", port) and not port_listening("udp", port):
            return True
        time.sleep(0.1)
    return False


def tail_log(path, max_len=140):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = [ln.strip() for ln in f.read().splitlines() if ln.strip()]
        if not lines:
            return ""
        for ln in reversed(lines):
            low = ln.lower()
            if any(k in low for k in ("error", "fail", "fatal", "panic", "refused", "denied", "invalid", "mismatch")):
                return ln[:max_len]
        return lines[-1][:max_len]
    except Exception:
        return ""


def ensure_cert(tmpdir, cert_path, key_path):
    if cert_path and key_path and os.path.isfile(cert_path) and os.path.isfile(key_path):
        if os.path.getsize(cert_path) > 0 and os.path.getsize(key_path) > 0:
            return cert_path, key_path
    out_c = os.path.join(tmpdir, "bench.crt")
    out_k = os.path.join(tmpdir, "bench.key")
    if not shutil.which("openssl"):
        return "", ""
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "3", "-subj", "/CN=localhost",
            "-keyout", out_k, "-out", out_c,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if os.path.isfile(out_c) and os.path.isfile(out_k):
        return out_c, out_k
    return "", ""


def write_bh_conf(path, role, proto, bind_or_remote, ctrl_port, fwd_port, tgt_port, token, cert, key):
    bh_proto = "tcp" if proto in ("tcp-xfrm-nat", "tun-ipx-bip") else proto
    lines = []
    if role == "iran":
        lines += [
            "[server]",
            'bind_addr = "%s"' % fmt_addr(bind_or_remote, ctrl_port),
            'transport = "%s"' % bh_proto,
            'token = "%s"' % token,
            "keepalive_period = 30",
            "nodelay = true",
            "heartbeat = 15",
            "channel_size = 2048",
            "sniffer = false",
            'log_level = "info"',
        ]
        if proto in BH_MUX_PROTOS:
            lines += [
                "mux_con = 8",
                "mux_version = 2",
                "mux_framesize = 32768",
                "mux_recievebuffer = 8388608",
                "mux_streambuffer = 2097152",
            ]
        if proto in BH_WS_PROTOS:
            lines.append("ws_compression = false")
            if proto in ("wsmux", "wssmux"):
                lines.append("ws_framed = false")
        if proto == "kcp":
            lines += [
                'kcp_mode = "fast"',
                'kcp_crypt = "aes-128"',
                "kcp_data_shards = 0",
                "kcp_parity_shards = 0",
                "kcp_mtu = 1350",
            ]
        if proto == "quic":
            lines += ["quic_keepalive = 10", "quic_max_idle = 30"]
        if proto in BH_TLS_PROTOS:
            lines += ['tls_cert = "%s"' % cert, 'tls_key = "%s"' % key]
        lines += [
            "ports = [",
            '    "127.0.0.1:%d=127.0.0.1:%d",' % (fwd_port, tgt_port),
            "]",
        ]
    else:
        pool = 2 if proto in BH_UDP_TUNNEL else 4
        lines += [
            "[client]",
            'remote_addr = "%s"' % fmt_addr(bind_or_remote, ctrl_port),
            'transport = "%s"' % bh_proto,
            'token = "%s"' % token,
            "connection_pool = %d" % pool,
            "aggressive_pool = false",
            "keepalive_period = 30",
            "dial_timeout = 5",
            "retry_interval = 1",
            "nodelay = true",
            "sniffer = false",
            'log_level = "info"',
        ]
        if proto in BH_MUX_PROTOS:
            lines += [
                "mux_version = 2",
                "mux_framesize = 32768",
                "mux_recievebuffer = 8388608",
                "mux_streambuffer = 2097152",
            ]
        if proto in BH_WS_PROTOS:
            lines.append("ws_compression = false")
            if proto in ("wsmux", "wssmux"):
                lines.append("ws_framed = false")
        if proto == "kcp":
            lines += [
                'kcp_mode = "fast"',
                'kcp_crypt = "aes-128"',
                "kcp_data_shards = 0",
                "kcp_parity_shards = 0",
                "kcp_mtu = 1350",
            ]
        if proto == "quic":
            lines += ["quic_keepalive = 10", "quic_max_idle = 30"]
        if proto == "tspu":
            lines += [
                "tspu_fake_ttl = 3",
                'tspu_fake_sni = "www.google.com"',
                "tspu_fake_count = 1",
                "tspu_multisplit = true",
                "tspu_disorder = true",
                'tspu_split_pos = "1,5,midsni"',
                "tspu_disorder_delay_ms = 2",
            ]
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def write_frp_conf(path, role, proto, bind_or_remote, ctrl_port, aux_port, fwd_port, tgt_port, token, obfs_key):
    lines = []
    if role == "iran":
        lines.append('bindAddr = "%s"' % bind_or_remote)
        if proto in FRP_DEDICATED_TCP:
            lines.append("bindPort = %d" % aux_port)
        else:
            lines.append("bindPort = %d" % ctrl_port)
        lines.append('proxyBindAddr = "127.0.0.1"')
        if proto == "kcp":
            lines.append("kcpBindPort = %d" % ctrl_port)
        elif proto in ("quic", "quic-h3"):
            lines.append("quicBindPort = %d" % ctrl_port)
        elif proto == "stealth":
            lines.append("stealthBindPort = %d" % ctrl_port)
        elif proto == "wss-stealth":
            lines.append("wssStealthBindPort = %d" % ctrl_port)
        elif proto == "obfs-kcp":
            lines.append("obfsKcpBindPort = %d" % ctrl_port)
        elif proto == "quic-h3-obfs":
            lines.append("obfsQuicBindPort = %d" % ctrl_port)
        lines += ["transport.tcpMux = false", "transport.heartbeatTimeout = 30"]
        if proto in FRP_OBFS_PROTOS:
            lines.append('transport.antiDPI.obfsKey = "%s"' % obfs_key)
        if proto == "wss-stealth":
            lines.append('transport.antiDPI.wsPath = "/ws"')
        if proto in ("stealth", "obfs-kcp", "quic-h3-obfs"):
            lines.append("transport.antiDPI.paddingMax = 64")
        if proto in FRP_KCP_PROTOS:
            lines.append('transport.antiDPI.kcpMode = "fast"')
        lines += [
            'auth.method = "token"',
            'auth.token = "%s"' % token,
            'log.level = "info"',
            "allowPorts = [",
            "  { single = %d }," % fwd_port,
            "]",
        ]
    else:
        cli_proto = "quic-h3" if proto == "quic-h3-obfs" else ("tcp" if proto in ("tcp-xfrm-nat", "tun-ipx-bip") else proto)
        lines += [
            'serverAddr = "%s"' % bind_or_remote,
            "serverPort = %d" % ctrl_port,
            'transport.protocol = "%s"' % cli_proto,
            "transport.heartbeatInterval = 10",
            "transport.heartbeatTimeout = 30",
            "transport.poolCount = 4",
            "transport.tcpMux = false",
        ]
        if proto in FRP_OBFS_PROTOS:
            lines.append('transport.antiDPI.obfsKey = "%s"' % obfs_key)
        if proto == "wss-stealth":
            lines.append('transport.antiDPI.wsPath = "/ws"')
        if proto in FRP_TLS_FRAG_PROTOS:
            lines += [
                "transport.antiDPI.tlsFragEnable = true",
                "transport.antiDPI.tlsFragMin = 24",
                "transport.antiDPI.tlsFragMax = 64",
                "transport.antiDPI.tlsFragDelayMs = 8",
            ]
        if proto in ("stealth", "obfs-kcp", "quic-h3-obfs"):
            lines.append("transport.antiDPI.paddingMax = 64")
        if proto in FRP_KCP_PROTOS:
            lines.append('transport.antiDPI.kcpMode = "fast"')
        lines += [
            'auth.method = "token"',
            'auth.token = "%s"' % token,
            'log.level = "info"',
            "",
            "[[proxies]]",
            'name = "bench_tcp"',
            'type = "tcp"',
            'localIP = "127.0.0.1"',
            "localPort = %d" % tgt_port,
            "remotePort = %d" % fwd_port,
        ]
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


# ---------------- framed TCP benchmark server (runs on Kharej) ----------------
def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def recv_line(sock):
    buf = bytearray()
    while len(buf) < 4096:
        b = sock.recv(1)
        if not b:
            return None
        if b == b"\n":
            return buf.decode("utf-8", errors="ignore").strip()
        buf.extend(b)
    return None


def handle_tcp_bench(conn):
    try:
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        conn.settimeout(20.0)
        while True:
            line = recv_line(conn)
            if not line:
                break
            parts = line.split()
            cmd = parts[0]
            if cmd == "PING":
                seq = parts[1] if len(parts) > 1 else "0"
                conn.sendall(("PONG %s\n" % seq).encode("utf-8"))
            elif cmd == "UL":
                total = 0
                t0 = None
                t1 = None
                while True:
                    hdr = recv_exact(conn, 4)
                    if not hdr:
                        break
                    sz = struct.unpack("!I", hdr)[0]
                    if sz == 0:
                        t1 = time.monotonic()
                        break
                    if sz > 1048576:
                        break
                    data = recv_exact(conn, sz)
                    if data is None:
                        break
                    if t0 is None:
                        t0 = time.monotonic()
                    total += len(data)
                if t0 is None:
                    elapsed = 0.0
                else:
                    if t1 is None:
                        t1 = time.monotonic()
                    elapsed = max(0.0, t1 - t0)
                conn.sendall((json.dumps({"bytes": total, "elapsed": elapsed}) + "\n").encode("utf-8"))
            elif cmd == "DL":
                max_bytes = int(parts[1])
                max_secs = float(parts[2])
                sent = 0
                t0 = time.monotonic()
                while sent < max_bytes and (time.monotonic() - t0) < max_secs:
                    n = min(32768, max_bytes - sent)
                    conn.sendall(struct.pack("!I", n))
                    conn.sendall(PAYLOAD_BUF[:n])
                    sent += n
                conn.sendall(struct.pack("!I", 0))
            elif cmd == "QUIT":
                break
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def start_tcp_bench_server(port, stop_evt):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(32)
    srv.settimeout(0.5)

    def loop():
        while not stop_evt.is_set():
            try:
                c, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=handle_tcp_bench, args=(c,), daemon=True)
            t.start()
        try:
            srv.close()
        except Exception:
            pass

    th = threading.Thread(target=loop, daemon=True)
    th.start()
    return th


# ---------------- UDP benchmark server (runs on Kharej for Backhaul udp) ----------------
def start_udp_bench_server(port, stop_evt):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4194304)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4194304)
    sock.bind(("127.0.0.1", port))
    sock.settimeout(0.5)
    ul_sessions = {}

    def send_dl(addr, tid, max_bytes, max_secs):
        sent = 0
        count = 0
        t0 = time.monotonic()
        prefix = ("D|%s|" % tid).encode("ascii")
        chunk_body = PAYLOAD_BUF[:1150]
        while sent < max_bytes and (time.monotonic() - t0) < max_secs:
            pkt = prefix + ("%d|" % count).encode("ascii") + chunk_body
            try:
                sock.sendto(pkt, addr)
                sent += len(pkt)
                count += 1
            except OSError:
                time.sleep(0.001)
            if count % 16 == 0:
                time.sleep(0.00015)
        end_pkt = ("DL_END|%s|%d|%d" % (tid, count, sent)).encode("ascii")
        for _ in range(5):
            try:
                sock.sendto(end_pkt, addr)
            except OSError:
                pass
            time.sleep(0.02)

    def loop():
        while not stop_evt.is_set():
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            if data.startswith(b"PING|"):
                parts = data.split(b"|", 3)
                if len(parts) >= 3:
                    reply = b"PONG|" + parts[1] + b"|" + parts[2] + b"|" + (b"x" * 16)
                    try:
                        sock.sendto(reply, addr)
                    except OSError:
                        pass
            elif data.startswith(b"UL_BEGIN|"):
                parts = data.decode("ascii", errors="ignore").split("|")
                if len(parts) >= 2:
                    tid = parts[1]
                    ul_sessions[tid] = {"bytes": 0, "count": 0, "t0": None, "t1": None}
                    try:
                        sock.sendto(("UL_READY|%s" % tid).encode("ascii"), addr)
                    except OSError:
                        pass
            elif data.startswith(b"D|"):
                parts = data.split(b"|", 3)
                if len(parts) >= 4:
                    tid = parts[1].decode("ascii", errors="ignore")
                    st = ul_sessions.get(tid)
                    if st is not None:
                        now = time.monotonic()
                        if st["t0"] is None:
                            st["t0"] = now
                        st["t1"] = now
                        st["bytes"] += len(data)
                        st["count"] += 1
            elif data.startswith(b"UL_END|"):
                parts = data.decode("ascii", errors="ignore").split("|")
                if len(parts) >= 2:
                    tid = parts[1]
                    st = ul_sessions.get(tid, {"bytes": 0, "count": 0, "t0": None, "t1": None})
                    elapsed = 0.0
                    if st["t0"] is not None and st["t1"] is not None:
                        elapsed = max(0.0, st["t1"] - st["t0"])
                    res = ("UL_RES|%s|%d|%d|%.6f" % (tid, st["bytes"], st["count"], elapsed)).encode("ascii")
                    for _ in range(5):
                        try:
                            sock.sendto(res, addr)
                        except OSError:
                            pass
                        time.sleep(0.015)
            elif data.startswith(b"DL_REQ|"):
                parts = data.decode("ascii", errors="ignore").split("|")
                if len(parts) >= 4:
                    tid = parts[1]
                    try:
                        mb = int(parts[2])
                        ms = float(parts[3])
                    except ValueError:
                        continue
                    threading.Thread(target=send_dl, args=(addr, tid, mb, ms), daemon=True).start()
        try:
            sock.close()
        except Exception:
            pass

    th = threading.Thread(target=loop, daemon=True)
    th.start()
    return th


# ---------------- Iran-side measurements ----------------
def measure_tcp(fwd_port, ping_count, max_bytes, max_secs, hs_timeout, srv_proc, srv_log):
    t_start = time.monotonic()
    sock = None
    connect_ms = 0.0
    deadline = t_start + hs_timeout
    last_err = "handshake timeout"
    while time.monotonic() < deadline:
        if srv_proc.poll() is not None:
            return {"status": "FAIL", "error": tail_log(srv_log) or "server exited"}
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.settimeout(1.2)
            s.connect(("127.0.0.1", fwd_port))
            s.sendall(b"PING 0\n")
            resp = recv_line(s)
            if resp == "PONG 0":
                connect_ms = (time.monotonic() - t_start) * 1000.0
                sock = s
                break
            last_err = "no echo response (EOF)"
        except Exception as e:
            last_err = str(e)[:80]
        if s is not None:
            try:
                s.close()
            except Exception:
                pass
        time.sleep(0.25)

    if sock is None:
        log_hint = tail_log(srv_log, 90)
        msg = "handshake timeout"
        if log_hint and "starting" not in log_hint.lower() and "listening" not in log_hint.lower():
            msg = log_hint
        elif last_err and "refused" not in last_err.lower():
            msg = last_err
        return {"status": "FAIL", "error": msg}

    try:
        sock.settimeout(5.0)
        rtts = []
        for seq in range(1, ping_count + 1):
            t0 = time.monotonic()
            sock.sendall(("PING %d\n" % seq).encode("utf-8"))
            resp = recv_line(sock)
            t1 = time.monotonic()
            if resp == ("PONG %d" % seq):
                rtts.append((t1 - t0) * 1000.0)
        if not rtts:
            return {"status": "FAIL", "error": "all ping probes failed"}

        ping_ms = sum(rtts) / len(rtts)
        ping_min = min(rtts)
        if len(rtts) >= 2:
            jitter_ms = sum(abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))) / (len(rtts) - 1)
        else:
            jitter_ms = 0.0
        loss_pct = 100.0 * (ping_count - len(rtts)) / float(ping_count)

        # Upload: Iran -> Kharej
        sock.settimeout(max(10.0, max_secs + 10.0))
        sock.sendall(("UL %d %.2f\n" % (max_bytes, max_secs)).encode("utf-8"))
        t_ul0 = time.monotonic()
        sent = 0
        while sent < max_bytes and (time.monotonic() - t_ul0) < max_secs:
            n = min(32768, max_bytes - sent)
            sock.sendall(struct.pack("!I", n))
            sock.sendall(PAYLOAD_BUF[:n])
            sent += n
        sock.sendall(struct.pack("!I", 0))
        ul_ack = recv_line(sock)
        t_ul1 = time.monotonic()
        if not ul_ack:
            return {"status": "FAIL", "error": "upload ACK lost"}
        ul_info = json.loads(ul_ack)
        ul_bytes = int(ul_info.get("bytes", 0))
        ul_rx_el = float(ul_info.get("elapsed", 0.0))
        ul_wall = max(0.0, (t_ul1 - t_ul0) - (ping_ms / 1000.0))
        ul_elapsed = max(0.01, ul_rx_el, ul_wall)
        ul_mbps = (ul_bytes * 8.0) / (ul_elapsed * 1_000_000.0) if ul_bytes > 0 else 0.0

        # Download: Kharej -> Iran
        sock.sendall(("DL %d %.2f\n" % (max_bytes, max_secs)).encode("utf-8"))
        dl_bytes = 0
        t_dl0 = None
        t_dl1 = None
        while True:
            hdr = recv_exact(sock, 4)
            if not hdr:
                break
            sz = struct.unpack("!I", hdr)[0]
            if sz == 0:
                t_dl1 = time.monotonic()
                break
            if sz > 1048576:
                break
            data = recv_exact(sock, sz)
            if data is None:
                break
            if t_dl0 is None:
                t_dl0 = time.monotonic()
            dl_bytes += len(data)
        if t_dl0 is None:
            return {"status": "FAIL", "error": "download received 0 bytes"}
        if t_dl1 is None:
            t_dl1 = time.monotonic()
        dl_elapsed = max(0.01, t_dl1 - t_dl0)
        dl_mbps = (dl_bytes * 8.0) / (dl_elapsed * 1_000_000.0)

        try:
            sock.sendall(b"QUIT\n")
        except Exception:
            pass
        if dl_mbps <= 0 or ul_mbps <= 0:
            return {"status": "FAIL", "error": "zero throughput"}
        return {
            "status": "PASS",
            "ping_ms": round(ping_ms, 2),
            "ping_min_ms": round(ping_min, 2),
            "jitter_ms": round(jitter_ms, 2),
            "dl_mbps": round(dl_mbps, 2),
            "ul_mbps": round(ul_mbps, 2),
            "loss_pct": round(loss_pct, 1),
            "connect_ms": round(connect_ms, 0),
            "error": "",
        }
    except Exception as e:
        return {"status": "FAIL", "error": str(e)[:90]}
    finally:
        try:
            sock.close()
        except Exception:
            pass


def measure_udp(fwd_port, ping_count, max_bytes, max_secs, hs_timeout, srv_proc, srv_log):
    t_start = time.monotonic()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4194304)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4194304)
    sock.bind(("127.0.0.1", 0))
    target = ("127.0.0.1", fwd_port)
    try:
        # Handshake / wait for UDP echo
        nonce = "%d" % (int(time.time() * 1000) & 0xFFFFF)
        deadline = t_start + hs_timeout
        ready = False
        sock.settimeout(0.5)
        while time.monotonic() < deadline:
            if srv_proc.poll() is not None:
                return {"status": "FAIL", "error": tail_log(srv_log) or "server exited"}
            try:
                sock.sendto(("PING|0|%s|%s" % (nonce, "p" * 16)).encode("ascii"), target)
                data, _ = sock.recvfrom(4096)
                if data.startswith(("PONG|0|%s|" % nonce).encode("ascii")):
                    ready = True
                    break
            except socket.timeout:
                continue
            except OSError:
                time.sleep(0.2)
        if not ready:
            return {"status": "FAIL", "error": tail_log(srv_log, 90) or "UDP handshake timeout"}
        connect_ms = (time.monotonic() - t_start) * 1000.0

        # Ping / Jitter
        sock.settimeout(0.9)
        rtts = []
        for seq in range(1, ping_count + 1):
            t0 = time.monotonic()
            sock.sendto(("PING|%d|%s|%s" % (seq, nonce, "p" * 16)).encode("ascii"), target)
            expected = ("PONG|%d|%s|" % (seq, nonce)).encode("ascii")
            end_w = t0 + 0.9
            while time.monotonic() < end_w:
                try:
                    data, _ = sock.recvfrom(4096)
                    if data.startswith(expected):
                        rtts.append((time.monotonic() - t0) * 1000.0)
                        break
                except socket.timeout:
                    break
        if not rtts:
            return {"status": "FAIL", "error": "all UDP ping probes lost"}
        ping_ms = sum(rtts) / len(rtts)
        ping_min = min(rtts)
        jitter_ms = (
            sum(abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))) / (len(rtts) - 1)
            if len(rtts) >= 2 else 0.0
        )
        ping_loss = 100.0 * (ping_count - len(rtts)) / float(ping_count)

        # Upload: Iran -> Kharej
        tid_ul = "u%s" % (int(time.monotonic() * 10000) & 0xFFFFF)
        ul_ready = False
        try:
            sock.setblocking(False)
            while True:
                sock.recvfrom(65535)
        except Exception:
            pass
        sock.setblocking(True)
        sock.settimeout(0.35)
        for _ in range(5):
            sock.sendto(("UL_BEGIN|%s" % tid_ul).encode("ascii"), target)
            w_end = time.monotonic() + 0.35
            while time.monotonic() < w_end:
                try:
                    data, _ = sock.recvfrom(4096)
                    if data.startswith(("UL_READY|%s" % tid_ul).encode("ascii")):
                        ul_ready = True
                        break
                except socket.timeout:
                    break
            if ul_ready:
                break
        if not ul_ready:
            return {"status": "FAIL", "error": "UDP upload init failed"}

        prefix = ("D|%s|" % tid_ul).encode("ascii")
        chunk_body = PAYLOAD_BUF[:1150]
        sent = 0
        count = 0
        t0 = time.monotonic()
        while sent < max_bytes and (time.monotonic() - t0) < max_secs:
            pkt = prefix + ("%d|" % count).encode("ascii") + chunk_body
            try:
                sock.sendto(pkt, target)
                sent += len(pkt)
                count += 1
            except OSError:
                time.sleep(0.001)
            if count % 16 == 0:
                time.sleep(0.00015)
        end_pkt = ("UL_END|%s|%d" % (tid_ul, count)).encode("ascii")
        ul_res = None
        end_wait = time.monotonic() + 2.5
        for _ in range(5):
            sock.sendto(end_pkt, target)
            time.sleep(0.02)
        sock.settimeout(0.4)
        while time.monotonic() < end_wait:
            try:
                data, _ = sock.recvfrom(4096)
                if data.startswith(("UL_RES|%s|" % tid_ul).encode("ascii")):
                    ul_res = data.decode("ascii", errors="ignore").split("|")
                    break
            except socket.timeout:
                continue
        if not ul_res or len(ul_res) < 5:
            return {"status": "FAIL", "error": "UDP upload result lost"}
        ul_rx_bytes = int(ul_res[2])
        ul_rx_cnt = int(ul_res[3])
        ul_el = max(0.05, float(ul_res[4]))
        ul_mbps = (ul_rx_bytes * 8.0) / (ul_el * 1_000_000.0) if ul_rx_bytes > 0 else 0.0
        ul_loss = 100.0 * max(0, count - ul_rx_cnt) / float(max(1, count))

        # Download: Kharej -> Iran
        tid_dl = "d%s" % (int(time.monotonic() * 10000) & 0xFFFFF)
        req_pkt = ("DL_REQ|%s|%d|%.2f" % (tid_dl, max_bytes, max_secs)).encode("ascii")
        dl_prefix = ("D|%s|" % tid_dl).encode("ascii")
        dl_end_prefix = ("DL_END|%s|" % tid_dl).encode("ascii")
        dl_bytes = 0
        dl_cnt = 0
        dl_sent = 0
        t_first = None
        t_last = None
        got_any = False
        try:
            sock.setblocking(False)
            while True:
                sock.recvfrom(65535)
        except Exception:
            pass
        sock.setblocking(True)
        sock.settimeout(0.35)
        for _ in range(5):
            sock.sendto(req_pkt, target)
            w_end = time.monotonic() + 0.35
            while time.monotonic() < w_end:
                try:
                    data, _ = sock.recvfrom(65535)
                    if data.startswith(dl_prefix):
                        got_any = True
                        t_first = t_last = time.monotonic()
                        dl_bytes += len(data)
                        dl_cnt += 1
                        break
                except socket.timeout:
                    break
            if got_any:
                break
        if not got_any:
            return {"status": "FAIL", "error": "UDP download received 0 bytes"}
        dl_deadline = time.monotonic() + max_secs + 3.0
        last_pkt_ts = time.monotonic()
        sock.settimeout(0.4)
        while time.monotonic() < dl_deadline:
            try:
                data, _ = sock.recvfrom(65535)
            except socket.timeout:
                if (time.monotonic() - last_pkt_ts) > 1.2:
                    break
                continue
            if data.startswith(dl_prefix):
                now = time.monotonic()
                t_last = last_pkt_ts = now
                dl_bytes += len(data)
                dl_cnt += 1
            elif data.startswith(dl_end_prefix):
                parts = data.decode("ascii", errors="ignore").split("|")
                if len(parts) >= 3:
                    try:
                        dl_sent = int(parts[2])
                    except ValueError:
                        pass
                break
        dl_el = max(0.05, (t_last - t_first) if (t_last and t_first) else 0.05)
        dl_mbps = (dl_bytes * 8.0) / (dl_el * 1_000_000.0) if dl_bytes > 0 else 0.0
        dl_loss = 100.0 * max(0, dl_sent - dl_cnt) / float(max(1, dl_sent)) if dl_sent > 0 else 0.0

        eff_loss = max(ping_loss, min(100.0, (ul_loss + dl_loss) / 2.0))
        if dl_mbps <= 0 or ul_mbps <= 0:
            return {"status": "FAIL", "error": "zero UDP throughput"}
        return {
            "status": "PASS",
            "ping_ms": round(ping_ms, 2),
            "ping_min_ms": round(ping_min, 2),
            "jitter_ms": round(jitter_ms, 2),
            "dl_mbps": round(dl_mbps, 2),
            "ul_mbps": round(ul_mbps, 2),
            "loss_pct": round(eff_loss, 1),
            "connect_ms": round(connect_ms, 0),
            "error": ("ul_loss=%.0f%% dl_loss=%.0f%%" % (ul_loss, dl_loss)) if eff_loss > 0.5 else "",
        }
    except Exception as e:
        return {"status": "FAIL", "error": str(e)[:90]}
    finally:
        sock.close()


# ---------------- Scoring & output ----------------
def score_results(results):
    passed = [r for r in results if r.get("status") == "PASS"]
    if not passed:
        for r in results:
            r["score"] = 0.0
        return results, None, None
    max_dl = max(r["dl_mbps"] for r in passed) or 1.0
    max_ul = max(r["ul_mbps"] for r in passed) or 1.0
    min_ping = min(r["ping_ms"] for r in passed) or 1.0
    min_jit = min(r["jitter_ms"] for r in passed)
    for r in results:
        if r.get("status") != "PASS":
            r["score"] = 0.0
            continue
        s_dl = 35.0 * (r["dl_mbps"] / max_dl)
        s_ul = 25.0 * (r["ul_mbps"] / max_ul)
        s_ping = 25.0 * min(1.0, min_ping / max(0.1, r["ping_ms"]))
        s_jit = 15.0 * min(1.0, (min_jit + 0.5) / (r["jitter_ms"] + 0.5))
        penalty = max(0.0, 1.0 - (r.get("loss_pct", 0.0) / 100.0))
        r["score"] = round((s_dl + s_ul + s_ping + s_jit) * penalty, 1)

    ranked = sorted(
        results,
        key=lambda r: (
            0 if r.get("status") == "PASS" else 1,
            -r["score"],
            r.get("ping_ms", 999999.0),
            -(r.get("dl_mbps", 0.0) + r.get("ul_mbps", 0.0)),
            r.get("jitter_ms", 999999.0),
        ),
    )
    best = ranked[0] if ranked[0].get("status") == "PASS" else None
    best_tcp = None
    for r in ranked:
        if r.get("status") == "PASS" and not (r["core"] == "backhaul" and r["proto"] == "udp"):
            best_tcp = r
            break
    return ranked, best, best_tcp


def print_and_save_report(results, link_label, report_path, save_rec_path):
    ranked, best, best_tcp = score_results(results)
    lines = []
    lines.append("================ TEST CONNECTIONS SCOREBOARD ================")
    lines.append("Path: %s | Weights: DL 35%%, UL 25%%, Ping 25%%, Jitter 15%% (minus loss%%)" % link_label)
    lines.append("")
    hdr = "%-4s  %-8s  %-13s  %6s  %8s  %10s  %8s  %8s  %6s  %8s  %s" % (
        "Rank", "Core", "Protocol", "Score", "Ping(ms)", "Jitter(ms)", "DL(Mbps)", "UL(Mbps)", "Loss%", "Conn(ms)", "Status"
    )
    lines.append(hdr)
    lines.append("-" * len(hdr))
    rank_num = 1
    for r in ranked:
        if r.get("status") == "PASS":
            rk = str(rank_num)
            rank_num += 1
            st = "PASS" + ((" (%s)" % r["error"]) if r.get("error") else "")
            lines.append(
                "%-4s  %-8s  %-13s  %6.1f  %8.2f  %10.2f  %8.2f  %8.2f  %6.1f  %8.0f  %s" % (
                    rk, r["core"], r["proto"], r["score"],
                    r["ping_ms"], r["jitter_ms"], r["dl_mbps"], r["ul_mbps"],
                    r["loss_pct"], r["connect_ms"], st
                )
            )
        else:
            lines.append(
                "%-4s  %-8s  %-13s  %6s  %8s  %10s  %8s  %8s  %6s  %8s  FAIL (%s)" % (
                    "-", r["core"], r["proto"], "0.0", "-", "-", "-", "-", "-", "-",
                    (r.get("error") or "failed")[:55]
                )
            )
    lines.append("")
    if best:
        lines.append(
            "RECOMMENDED DEFAULT: %s / %s  (score %.1f/100 | ping %.2f ms | jitter %.2f ms | DL %.2f Mbps | UL %.2f Mbps)" % (
                best["core"], best["proto"], best["score"], best["ping_ms"],
                best["jitter_ms"], best["dl_mbps"], best["ul_mbps"],
            )
        )
        if best_tcp and best_tcp is not best:
            lines.append(
                "BEST TCP-CAPABLE   : %s / %s  (score %.1f/100 | ping %.2f ms | DL %.2f Mbps | UL %.2f Mbps)" % (
                    best_tcp["core"], best_tcp["proto"], best_tcp["score"],
                    best_tcp["ping_ms"], best_tcp["dl_mbps"], best_tcp["ul_mbps"],
                )
            )
        top3 = [r for r in ranked if r.get("status") == "PASS"][:3]
        if len(top3) > 1:
            summary = ", ".join("#%d %s/%s (%.1f)" % (i + 1, x["core"], x["proto"], x["score"]) for i, x in enumerate(top3))
            lines.append("Top 3              : %s" % summary)
    else:
        lines.append("No protocol passed. Check connectivity, firewall, ISP filtering, or binary versions.")
    lines.append("=============================================================")
    text = "\n".join(lines)
    print("\n" + text + "\n", flush=True)
    if report_path:
        try:
            os.makedirs(os.path.dirname(report_path), exist_ok=True)
            with open(report_path, "w", encoding="utf-8") as f:
                f.write(text + "\n")
        except Exception:
            pass
    if best and save_rec_path:
        rec = best_tcp if (best["core"] == "backhaul" and best["proto"] == "udp" and best_tcp) else best
        try:
            with open(save_rec_path, "w", encoding="utf-8") as f:
                f.write(json.dumps(rec))
        except Exception:
            pass
    return best


def send_json(conn, obj):
    conn.sendall((json.dumps(obj) + "\n").encode("utf-8"))


def build_jobs(suite, use_bh, use_frp):
    jobs = []
    if suite == "backhaul":
        if use_bh:
            jobs += [{"core": "backhaul", "proto": p} for p in BACKHAUL_ALL]
    elif suite == "frp":
        if use_frp:
            jobs += [{"core": "frp", "proto": p} for p in FRP_ALL]
    elif suite == "quick":
        if use_bh:
            jobs += [{"core": "backhaul", "proto": p} for p in QUICK_BH]
        if use_frp:
            jobs += [{"core": "frp", "proto": p} for p in QUICK_FRP]
    else:
        if use_bh:
            jobs += [{"core": "backhaul", "proto": p} for p in BACKHAUL_ALL]
        if use_frp:
            jobs += [{"core": "frp", "proto": p} for p in FRP_ALL]
    return jobs


def print_live_row(idx, total, core, proto, res):
    if res.get("status") == "PASS":
        extra = (" | " + res["error"]) if res.get("error") else ""
        print(
            "[%2d/%2d] %-8s/%-13s -> PASS | ping %6.2fms | jit %5.2fms | DL %7.2f | UL %7.2f Mbps | loss %4.1f%% | conn %4.0fms%s" % (
                idx, total, core, proto,
                res["ping_ms"], res["jitter_ms"], res["dl_mbps"], res["ul_mbps"],
                res["loss_pct"], res["connect_ms"], extra,
            ),
            flush=True,
        )
    else:
        print("[%2d/%2d] %-8s/%-13s -> FAIL (%s)" % (idx, total, core, proto, res.get("error") or "failed"), flush=True)


def run_iran(args):
    active_proc = [None]
    active_xfrm = [None]
    active_ipx = [None]
    fw_apply("iran", args.ipver, args.bind, args.peer, args.sync_port, args.ctrl_port)
    cert, key = ("", "")
    if args.has_bh:
        cert, key = ensure_cert(args.tmpdir, args.cert, args.key)

    fam = socket.AF_INET6 if is_ipv6(args.bind) else socket.AF_INET
    srv = socket.socket(fam, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((args.bind, args.sync_port))
    except OSError:
        bind_any = "::" if fam == socket.AF_INET6 else "0.0.0.0"
        print("WARN: cannot bind sync port on %s (1:1 NAT?); binding on %s instead." % (args.bind, bind_any), flush=True)
        srv.bind((bind_any, args.sync_port))
    srv.listen(1)
    srv.settimeout(180.0)
    print("\n[*] Waiting up to 180s for KHAREJ client on %s (token=%s)..." % (fmt_addr(args.bind, args.sync_port), args.token), flush=True)
    print("[*] Now run menu option 10 (Test connections) -> role 2 (KHAREJ client) on the Kharej server.", flush=True)
    print("[*] Press Ctrl+C to cancel.\n", flush=True)

    conn = None
    try:
        conn, caddr = srv.accept()
        srv.close()
        conn.settimeout(60.0)
        f_in = conn.makefile("r", encoding="utf-8")
        line = f_in.readline()
        if not line:
            print("[x] Kharej closed connection before HELLO.", flush=True)
            return 1
        hello = json.loads(line)
        if not hmac.compare_digest(str(hello.get("token", "")), args.token):
            send_json(conn, {"ok": False, "error": "token mismatch"})
            print("[x] Token mismatch from %s." % (caddr[0],), flush=True)
            return 1
        tgt_port = int(hello["tgt_port"])
        kh_natt = int(hello.get("natt_port", args.natt_port))
        ir_local_ip = norm_ip(conn.getsockname()[0])
        kh_peer_ip = norm_ip(args.peer or caddr[0])
        use_bh = bool(args.has_bh and hello.get("has_bh"))
        use_frp = bool(args.has_frp and hello.get("has_frp"))
        jobs = build_jobs(args.suite, use_bh, use_frp)
        if not jobs:
            send_json(conn, {"ok": False, "error": "no common core binaries between Iran and Kharej for selected suite"})
            print("[x] No common core binaries available between Iran and Kharej for suite '%s'." % args.suite, flush=True)
            return 1

        max_bytes = int(args.max_mb) * 1024 * 1024
        max_secs = float(args.max_secs)
        hs_timeout = 12.0
        obfs_key = args.token
        send_json(conn, {
            "ok": True,
            "jobs": jobs,
            "ctrl_port": args.ctrl_port,
            "fwd_port": args.fwd_port,
            "natt_port": args.natt_port,
            "tgt_port": tgt_port,
            "token": args.token,
            "obfs_key": obfs_key,
            "ping_count": args.pings,
            "max_bytes": max_bytes,
            "max_secs": max_secs,
            "hs_timeout": hs_timeout,
            "link_label": args.link_label,
        })
        print("[+] Kharej connected from %s. Testing %d protocol(s) (max %d MB / %.1fs per dir, %d pings)...\n" % (
            caddr[0], len(jobs), args.max_mb, max_secs, args.pings
        ), flush=True)

        results = []
        total = len(jobs)
        for idx, job in enumerate(jobs, 1):
            core = job["core"]
            proto = job["proto"]
            raw = f_in.readline()
            if not raw:
                print("[!] Kharej disconnected unexpectedly.", flush=True)
                break
            msg = json.loads(raw)
            if msg.get("cmd") != "start":
                break

            stop_proc(active_proc[0])
            active_proc[0] = None
            bench_xfrm_down(active_xfrm[0])
            active_xfrm[0] = None
            bench_ipx_down(active_ipx[0])
            active_ipx[0] = None
            wait_port_free(args.ctrl_port, 2.0)
            wait_port_free(args.fwd_port, 1.5)

            eff_bind = args.bind
            if proto == "tun-ipx-bip":
                ictx, ierr = bench_ipx_up("iran", args.ipx_py, ir_local_ip, kh_peer_ip, args.token, args.tmpdir)
                if not ictx:
                    res = {"core": core, "proto": proto, "status": "FAIL", "error": "IPX: " + ierr}
                    send_json(conn, {"ok": False, "error": res["error"]})
                    results.append(res)
                    print_live_row(idx, total, core, proto, res)
                    continue
                active_ipx[0] = ictx
                eff_bind = BENCH_IPX_IR

            if proto == "tcp-xfrm-nat":
                xctx, xerr = bench_xfrm_up("iran", ir_local_ip, kh_peer_ip, args.ctrl_port, args.natt_port, kh_natt, args.token)
                if not xctx:
                    res = {"core": core, "proto": proto, "status": "FAIL", "error": "XFRM: " + xerr}
                    send_json(conn, {"ok": False, "error": res["error"]})
                    results.append(res)
                    print_live_row(idx, total, core, proto, res)
                    continue
                active_xfrm[0] = xctx

            if core == "backhaul" and proto in BH_TLS_PROTOS and (not cert or not key):
                res = {"core": core, "proto": proto, "status": "FAIL", "error": "missing TLS cert (install openssl)"}
                send_json(conn, {"ok": False, "error": res["error"]})
                results.append(res)
                print_live_row(idx, total, core, proto, res)
                continue

            conf_p = os.path.join(args.tmpdir, "srv_%s_%s.toml" % (core, proto))
            log_p = os.path.join(args.tmpdir, "srv_%s_%s.log" % (core, proto))
            if core == "backhaul":
                write_bh_conf(conf_p, "iran", proto, eff_bind, args.ctrl_port, args.fwd_port, tgt_port, args.token, cert, key)
                bin_p = args.bh_bin
                chk_proto = "udp" if proto in BH_UDP_TUNNEL else "tcp"
            else:
                write_frp_conf(conf_p, "iran", proto, eff_bind, args.ctrl_port, args.aux_port, args.fwd_port, tgt_port, args.token, obfs_key)
                bin_p = args.frps_bin
                chk_proto = "udp" if proto in FRP_UDP_PROTOS else "tcp"

            log_f = open(log_p, "w", encoding="utf-8")
            proc = subprocess.Popen([bin_p, "-c", conf_p], stdout=log_f, stderr=subprocess.STDOUT)
            log_f.close()
            active_proc[0] = proc

            started = False
            s_end = time.monotonic() + 3.5
            while time.monotonic() < s_end:
                if proc.poll() is not None:
                    break
                if port_listening(chk_proto, args.ctrl_port):
                    started = True
                    break
                time.sleep(0.1)

            if not started:
                err_txt = tail_log(log_p, 90) or ("failed to listen on %s:%d" % (chk_proto, args.ctrl_port))
                stop_proc(proc)
                active_proc[0] = None
                bench_xfrm_down(active_xfrm[0])
                active_xfrm[0] = None
                bench_ipx_down(active_ipx[0])
                active_ipx[0] = None
                res = {"core": core, "proto": proto, "status": "FAIL", "error": err_txt}
                send_json(conn, {"ok": False, "error": err_txt})
                results.append(res)
                print_live_row(idx, total, core, proto, res)
                continue

            send_json(conn, {"ok": True})
            next_raw = f_in.readline()
            if not next_raw:
                break
            next_msg = json.loads(next_raw)
            if next_msg.get("cmd") == "client_err":
                res = {"core": core, "proto": proto, "status": "FAIL", "error": str(next_msg.get("error", "client error"))[:90]}
            else:
                if core == "backhaul" and proto == "udp":
                    m = measure_udp(args.fwd_port, args.pings, max_bytes, max_secs, hs_timeout, proc, log_p)
                else:
                    m = measure_tcp(args.fwd_port, args.pings, max_bytes, max_secs, hs_timeout, proc, log_p)
                res = {"core": core, "proto": proto}
                res.update(m)
                if proto == "tun-ipx-bip" and res.get("status") != "PASS":
                    hint = bench_ipx_diag(active_ipx[0])
                    if hint:
                        res["error"] = hint

            stop_proc(proc)
            active_proc[0] = None
            bench_xfrm_down(active_xfrm[0])
            active_xfrm[0] = None
            bench_ipx_down(active_ipx[0])
            active_ipx[0] = None
            results.append(res)
            print_live_row(idx, total, core, proto, res)
            send_json(conn, {"cmd": "result", "result": res})

        try:
            send_json(conn, {"cmd": "done", "results": results})
        except Exception:
            pass
        print_and_save_report(results, args.link_label, args.report_path, args.rec_json)
        return 0
    finally:
        stop_proc(active_proc[0])
        bench_xfrm_down(active_xfrm[0])
        bench_ipx_down(active_ipx[0])
        if conn:
            try:
                conn.close()
            except Exception:
                pass
        try:
            srv.close()
        except Exception:
            pass
        fw_purge()


def run_kharej(args):
    active_proc = [None]
    active_xfrm = [None]
    active_ipx = [None]
    stop_evt = threading.Event()
    start_tcp_bench_server(args.tgt_port, stop_evt)
    start_udp_bench_server(args.tgt_port, stop_evt)
    fw_apply("kharej", args.ipver, args.bind, args.peer, args.sync_port, 0)

    fam = socket.AF_INET6 if is_ipv6(args.peer) else socket.AF_INET
    conn = socket.socket(fam, socket.SOCK_STREAM)
    conn.settimeout(20.0)
    print("\n[*] Connecting to IRAN benchmark server at %s ..." % fmt_addr(args.peer, args.sync_port), flush=True)
    try:
        conn.connect((args.peer, args.sync_port))
        conn.settimeout(90.0)
        f_in = conn.makefile("r", encoding="utf-8")
        send_json(conn, {
            "cmd": "hello",
            "token": args.token,
            "tgt_port": args.tgt_port,
            "natt_port": args.natt_port,
            "has_bh": bool(args.has_bh),
            "has_frp": bool(args.has_frp),
        })
        resp_raw = f_in.readline()
        if not resp_raw:
            print("[x] Iran server closed connection immediately.", flush=True)
            return 1
        cfg = json.loads(resp_raw)
        if not cfg.get("ok"):
            print("[x] Handshake rejected by Iran: %s" % cfg.get("error", "unknown"), flush=True)
            return 1

        jobs = cfg["jobs"]
        ctrl_port = int(cfg["ctrl_port"])
        fwd_port = int(cfg["fwd_port"])
        ir_natt = int(cfg.get("natt_port", args.natt_port))
        kh_local_ip = norm_ip(conn.getsockname()[0])
        obfs_key = str(cfg.get("obfs_key", args.token))
        link_label = str(cfg.get("link_label", args.link_label))
        fw_apply("kharej", args.ipver, args.bind, args.peer, args.sync_port, ctrl_port)

        print("[+] Connected! Running %d protocol(s) in lockstep with Iran...\n" % len(jobs), flush=True)
        results = []
        total = len(jobs)
        for idx, job in enumerate(jobs, 1):
            core = job["core"]
            proto = job["proto"]
            send_json(conn, {"cmd": "start", "idx": idx, "core": core, "proto": proto})
            srv_ok_raw = f_in.readline()
            if not srv_ok_raw:
                print("[!] Iran server disconnected.", flush=True)
                break
            srv_ok = json.loads(srv_ok_raw)
            if not srv_ok.get("ok"):
                res = {"core": core, "proto": proto, "status": "FAIL", "error": str(srv_ok.get("error", "server error"))}
                results.append(res)
                print_live_row(idx, total, core, proto, res)
                continue

            stop_proc(active_proc[0])
            active_proc[0] = None
            bench_xfrm_down(active_xfrm[0])
            active_xfrm[0] = None
            bench_ipx_down(active_ipx[0])
            active_ipx[0] = None

            eff_peer = args.peer
            if proto == "tun-ipx-bip":
                ictx, ierr = bench_ipx_up("kharej", args.ipx_py, kh_local_ip, args.peer, args.token, args.tmpdir)
                if not ictx:
                    send_json(conn, {"cmd": "client_err", "error": "IPX: " + ierr})
                    res_raw = f_in.readline()
                    if not res_raw:
                        break
                    res = json.loads(res_raw).get("result", {"core": core, "proto": proto, "status": "FAIL", "error": "IPX: " + ierr})
                    results.append(res)
                    print_live_row(idx, total, core, proto, res)
                    continue
                active_ipx[0] = ictx
                eff_peer = BENCH_IPX_IR

            if proto == "tcp-xfrm-nat":
                xctx, xerr = bench_xfrm_up("kharej", kh_local_ip, args.peer, ctrl_port, args.natt_port, ir_natt, args.token)
                if not xctx:
                    send_json(conn, {"cmd": "client_err", "error": "XFRM: " + xerr})
                    res_raw = f_in.readline()
                    if not res_raw:
                        break
                    res = json.loads(res_raw).get("result", {"core": core, "proto": proto, "status": "FAIL", "error": "XFRM: " + xerr})
                    results.append(res)
                    print_live_row(idx, total, core, proto, res)
                    continue
                active_xfrm[0] = xctx

            conf_p = os.path.join(args.tmpdir, "cli_%s_%s.toml" % (core, proto))
            log_p = os.path.join(args.tmpdir, "cli_%s_%s.log" % (core, proto))
            if core == "backhaul":
                write_bh_conf(conf_p, "kharej", proto, eff_peer, ctrl_port, fwd_port, args.tgt_port, args.token, "", "")
                bin_p = args.bh_bin
            else:
                write_frp_conf(conf_p, "kharej", proto, eff_peer, ctrl_port, 0, fwd_port, args.tgt_port, args.token, obfs_key)
                bin_p = args.frpc_bin

            log_f = open(log_p, "w", encoding="utf-8")
            proc = subprocess.Popen([bin_p, "-c", conf_p], stdout=log_f, stderr=subprocess.STDOUT)
            log_f.close()
            active_proc[0] = proc

            time.sleep(0.2)
            if proc.poll() is not None:
                err_txt = tail_log(log_p, 90) or "client exited immediately"
                stop_proc(proc)
                active_proc[0] = None
                send_json(conn, {"cmd": "client_err", "error": err_txt})
            else:
                send_json(conn, {"cmd": "measure"})

            res_raw = f_in.readline()
            stop_proc(active_proc[0])
            active_proc[0] = None
            bench_xfrm_down(active_xfrm[0])
            active_xfrm[0] = None
            bench_ipx_down(active_ipx[0])
            active_ipx[0] = None
            if not res_raw:
                print("[!] Iran server disconnected during result.", flush=True)
                break
            res_msg = json.loads(res_raw)
            res = res_msg.get("result", {"core": core, "proto": proto, "status": "FAIL", "error": "no result"})
            results.append(res)
            print_live_row(idx, total, core, proto, res)

        # consume final "done" packet if not yet read
        try:
            done_raw = f_in.readline()
            if done_raw:
                done_msg = json.loads(done_raw)
                if done_msg.get("cmd") == "done" and done_msg.get("results"):
                    results = done_msg["results"]
        except Exception:
            pass
        print_and_save_report(results, link_label, args.report_path, args.rec_json)
        return 0
    finally:
        stop_evt.set()
        stop_proc(active_proc[0])
        bench_xfrm_down(active_xfrm[0])
        bench_ipx_down(active_ipx[0])
        try:
            conn.close()
        except Exception:
            pass
        fw_purge()


def main():
    def _sig(_s, _f):
        raise KeyboardInterrupt()

    signal.signal(signal.SIGTERM, _sig)
    ap = argparse.ArgumentParser()
    ap.add_argument("--role", required=True, choices=["iran", "kharej"])
    ap.add_argument("--ipver", required=True, type=int, choices=[4, 6])
    ap.add_argument("--bind", default="")
    ap.add_argument("--peer", default="")
    ap.add_argument("--sync-port", required=True, type=int)
    ap.add_argument("--ctrl-port", type=int, default=0)
    ap.add_argument("--fwd-port", type=int, default=0)
    ap.add_argument("--aux-port", type=int, default=0)
    ap.add_argument("--natt-port", type=int, default=39095)
    ap.add_argument("--tgt-port", type=int, default=0)
    ap.add_argument("--token", required=True)
    ap.add_argument("--suite", default="all")
    ap.add_argument("--max-mb", type=int, default=12)
    ap.add_argument("--max-secs", type=float, default=2.5)
    ap.add_argument("--pings", type=int, default=10)
    ap.add_argument("--has-bh", type=int, default=0)
    ap.add_argument("--has-frp", type=int, default=0)
    ap.add_argument("--bh-bin", default="")
    ap.add_argument("--frps-bin", default="")
    ap.add_argument("--frpc-bin", default="")
    ap.add_argument("--cert", default="")
    ap.add_argument("--key", default="")
    ap.add_argument("--link-label", default="direct")
    ap.add_argument("--tmpdir", required=True)
    ap.add_argument("--report-path", default="")
    ap.add_argument("--rec-json", default="")
    ap.add_argument("--ipx-py", default="")
    args = ap.parse_args()
    try:
        if args.role == "iran":
            return run_iran(args)
        return run_kharej(args)
    except KeyboardInterrupt:
        print("\n[!] Benchmark cancelled - temporary firewall rules and processes cleaned up.", flush=True)
        fw_purge()
        return 130


if __name__ == "__main__":
    sys.exit(main())
BENCH_EOF

    local rec_json="$tmpdir/rec.json"
    local b_link_label="$b_link (IPv$b_ipver)"
    [[ $b_link == direct ]] && b_link_label="direct (IPv$b_ipver)"
    if [[ $b_role == iran ]]; then
        info "Starting benchmark server on $(bracket_addr "$b_bind"):$b_sync (ctrl:$b_ctrl, fwd:127.0.0.1:$b_fwd)..."
    else
        info "Connecting to Iran benchmark server $(bracket_addr "$b_peer"):$b_sync (local target:127.0.0.1:$b_tgt)..."
    fi
    if [[ $b_link != direct ]]; then
        warn "Testing over $b_link: raw-socket protocols (e.g. Backhaul 'tspu') work best in Direct mode."
    fi

    python3 "$bench_py" \
        --role "$b_role" \
        --ipver "$b_ipver" \
        --bind "$b_bind" \
        --peer "$b_peer" \
        --sync-port "$b_sync" \
        --ctrl-port "${b_ctrl:-0}" \
        --fwd-port "${b_fwd:-0}" \
        --aux-port "${b_aux:-0}" \
        --natt-port "${b_natt:-39095}" \
        --tgt-port "${b_tgt:-0}" \
        --token "$b_token" \
        --suite "$b_suite" \
        --max-mb "$b_mb" \
        --max-secs "$b_secs" \
        --pings "$b_pings" \
        --has-bh "$has_bh" \
        --has-frp "$has_frp" \
        --bh-bin "$BACKHAUL_BIN" \
        --frps-bin "$FRPS_BIN" \
        --frpc-bin "$FRPC_BIN" \
        --cert "$cert_arg" \
        --key "$key_arg" \
        --link-label "$b_link_label" \
        --tmpdir "$tmpdir" \
        --report-path "$LAST_BENCH_REPORT" \
        --rec-json "$rec_json" \
        --ipx-py "$ipx_bench_py"
    local py_rc=$?

    if [[ -s $rec_json ]]; then
        local rec_core rec_proto rec_score rec_ping rec_jit rec_dl rec_ul
        eval "$(python3 - "$rec_json" <<'PYEOF'
import json, shlex, sys
d = json.load(open(sys.argv[1], "r", encoding="utf-8"))
for k, name in [
    ("core", "rec_core"),
    ("proto", "rec_proto"),
    ("score", "rec_score"),
    ("ping_ms", "rec_ping"),
    ("jitter_ms", "rec_jit"),
    ("dl_mbps", "rec_dl"),
    ("ul_mbps", "rec_ul"),
]:
    print("%s=%s" % (name, shlex.quote(str(d.get(k, "")))))
PYEOF
)"
        if [[ -n $rec_core && -n $rec_proto ]]; then
            echo
            if ask_yn "Save '$rec_core / $rec_proto' (score $rec_score/100) as the recommended default for Setup?" y; then
                mkdir -p "$CONFIG_DIR"
                {
                    echo "# generated by Test connections (gre-tunnel-manager v$VERSION)"
                    printf 'BENCH_BEST_CORE=%q\n'   "$rec_core"
                    printf 'BENCH_BEST_PROTO=%q\n'  "$rec_proto"
                    printf 'BENCH_BEST_SCORE=%q\n'  "$rec_score"
                    printf 'BENCH_BEST_PING=%q\n'   "$rec_ping"
                    printf 'BENCH_BEST_JITTER=%q\n' "$rec_jit"
                    printf 'BENCH_BEST_DL=%q\n'     "$rec_dl"
                    printf 'BENCH_BEST_UL=%q\n'     "$rec_ul"
                    printf 'BENCH_BEST_LINK=%q\n'   "$b_link"
                    printf 'BENCH_BEST_DATE=%q\n'   "$(date '+%Y-%m-%d %H:%M:%S')"
                } > "$LAST_BENCH_FILE"
                ok "Saved! Setup (menu 1 / 2) will now pre-select '$rec_core / $rec_proto' as the default."
            fi
        fi
        info "Full scoreboard saved to: $LAST_BENCH_REPORT"
    fi

    rm -rf "$tmpdir"
    return $py_rc
}

# ------------------------------------------------------------------------------
# other menu actions
# ------------------------------------------------------------------------------
update_ports() {
    load_conf || { err "Not configured yet."; return 1; }
    if [[ $ROLE != iran && $CORE != frp ]]; then
        err "Forwarded ports are configured on the IRAN server only for $CORE_NAME - nothing to update here on Kharej."
        return 1
    fi
    if [[ $ROLE != iran ]]; then
        info "FRP: updating the port list on the KHAREJ client (frpc owns the proxy definitions)."
    fi
    info "Current forwarded ports: ${PORTS:-none}"
    prompt_ports
    PORTS="${PORT_MAP[*]}"
    ensure_frp_aux_port
    save_conf
    write_core_conf
    "$CTL_SH" reload
    systemctl restart "$CORE_SVC"
    ok "Forwarded ports updated: $PORTS"
}

restart_services() {
    load_conf || { err "Not configured yet."; return 1; }
    if [[ $LINK_TYPE == icmp ]]; then
        systemctl restart "$ICMP_SVC"
    fi
    systemctl restart "$LINK_SVC"
    if uses_xfrm_nat && [[ ${XFRM_NATT:-1} == 1 ]]; then
        systemctl restart "$NATT_SVC"
    fi
    if uses_ipx_bip; then
        systemctl restart "$IPX_SVC"
    fi
    systemctl restart "$CORE_SVC"
    ok "$LINK_LABEL and $CORE_NAME restarted."
}

binary_menu() {
    local configured=1
    if ! load_conf; then
        configured=0
        set_core_vars
    fi
    echo
    info "Current $CORE_NAME binary:"
    show_bin_info
    echo
    if ask_yn "Download/replace the binary now?" n; then
        fetch_core_binary 1 || return 1
        if (( configured )) && [[ -f $CORE_CONF ]]; then
            systemctl restart "$CORE_SVC"
            ok "$CORE_NAME restarted with the new binary. Do the same on the other server!"
        fi
    fi
}

follow_log() {
    load_conf || { err "Not configured yet."; return 1; }
    journalctl -u "$CORE_SVC" -f -o cat
}

uninstall_all() {
    local b t line
    local -a words=()
    echo
    warn "This removes the tunnel, services, firewall rules and config of THIS tunnel only."
    ask_yn "Really uninstall?" n || return 0
    systemctl stop "$BACKHAUL_SVC" "$FRP_SVC" "$LEGACY_FRP_SVC" "$IPX_SVC" "$NATT_SVC" "$LINK_SVC" "$ICMP_SVC" >/dev/null 2>&1
    systemctl disable "$BACKHAUL_SVC" "$FRP_SVC" "$LEGACY_FRP_SVC" "$IPX_SVC" "$NATT_SVC" "$LINK_SVC" "$ICMP_SVC" >/dev/null 2>&1
    for b in "$BACKHAUL_BIN" "$FRPS_BIN" "$FRPC_BIN" "$LEGACY_FRPS_BIN" "$LEGACY_FRPC_BIN"; do
        pkill -f -- "$b -c $CONFIG_DIR/" 2>/dev/null
    done
    [[ -x $CTL_SH ]] && "$CTL_SH" down
    rm -f "$XFRM_STATE_FILE"
    # fallback firewall cleanup in case tunnel.conf was missing/corrupt
    for t in filter nat mangle; do
        while read -r line; do
            [[ -n $line ]] || continue
            line=${line//\"/}
            line="-D${line#-A}"
            read -ra words <<< "$line"
            iptables -t "$t" "${words[@]}" 2>/dev/null
        done < <(iptables -t "$t" -S 2>/dev/null | grep -E -- "--comment \"?(BHGT|BHTEST)\"?( |$)")
        if command -v ip6tables >/dev/null 2>&1; then
            while read -r line; do
                [[ -n $line ]] || continue
                line=${line//\"/}
                line="-D${line#-A}"
                read -ra words <<< "$line"
                ip6tables -t "$t" "${words[@]}" 2>/dev/null
            done < <(ip6tables -t "$t" -S 2>/dev/null | grep -E -- "--comment \"?(BHGT|BHTEST)\"?( |$)")
        fi
    done
    rm -f "$UNIT_DIR/$BACKHAUL_SVC" "$UNIT_DIR/$FRP_SVC" "$UNIT_DIR/$LEGACY_FRP_SVC" "$UNIT_DIR/$IPX_SVC" "$UNIT_DIR/$NATT_SVC" "$UNIT_DIR/$ICMP_SVC" "$UNIT_DIR/$LINK_SVC" "$IPX_HEALTH_FILE"
    systemctl daemon-reload
    ip link del gretun1 2>/dev/null
    ip link del gretap1 2>/dev/null
    ip link del ipip1 2>/dev/null
    ip link del icmp1 2>/dev/null
    ip link del "$IPX_IFACE" 2>/dev/null
    rm -rf "$CONFIG_DIR"
    rm -f "$BACKHAUL_BIN" "$FRPS_BIN" "$FRPC_BIN" "$LEGACY_FRPS_BIN" "$LEGACY_FRPC_BIN"
    ok "Tunnel, services and firewall rules removed (the shared $LEGACY_BIN, if any, was not touched)."
}

main_menu() {
    local choice
    while true; do
        clear
        echo -e "${CYAN}========================================================${NC}"
        echo -e "${GREEN}   GRE/GRETAP/IPIP/ICMP/Direct + Backhaul/FRP v$VERSION  ${NC}"
        if load_conf 2>/dev/null; then
            echo -e "${CYAN}   Active: $ROLE | $CORE_NAME | $LINK_LABEL | $PROTO/$PROFILE | $SELF_IP${NC}"
        else
            echo -e "${CYAN}   Not configured yet${NC}"
        fi
        if load_last_bench 2>/dev/null; then
            echo -e "${GREEN}   Best tested: $BENCH_BEST_CORE/$BENCH_BEST_PROTO (score $BENCH_BEST_SCORE | ${BENCH_BEST_PING}ms | DL ${BENCH_BEST_DL} / UL ${BENCH_BEST_UL} Mbps)${NC}"
        fi
        echo -e "${CYAN}========================================================${NC}"
        echo -e "  1) Configure ${GREEN}IRAN Server${NC}   (link + core server + port forward)"
        echo -e "  2) Configure ${YELLOW}KHAREJ Client${NC} (link + core client)"
        echo -e "  3) Status & logs"
        echo -e "  4) Diagnose connection  ${CYAN}(use this when something fails)${NC}"
        echo -e "  5) Update forwarded ports"
        echo -e "  6) Restart tunnel services"
        echo -e "  7) Check / reinstall core binary (version + sha256)"
        echo -e "  8) Follow live core log (Ctrl+C to stop)"
        echo -e "  9) ${RED}Uninstall tunnel completely${NC}"
        echo -e " 10) ${GREEN}Test connections${NC} (benchmark all Backhaul & FRP protocols + score)"
        echo -e "  0) Exit"
        echo -e "${CYAN}========================================================${NC}"
        read -r -p "Select an option [0-10]: " choice || exit 0
        case $choice in
            1) setup_tunnel iran;   pause ;;
            2) setup_tunnel kharej; pause ;;
            3) show_status;         pause ;;
            4) diagnose;            pause ;;
            5) update_ports;        pause ;;
            6) restart_services;    pause ;;
            7) binary_menu;         pause ;;
            8) follow_log ;;
            9) uninstall_all;       pause ;;
           10) test_connections;    pause ;;
            0) exit 0 ;;
            *) err "Invalid option!"; sleep 1 ;;
        esac
    done
}

# run the menu unless the file is being sourced (e.g. for testing)
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    main_menu
fi
