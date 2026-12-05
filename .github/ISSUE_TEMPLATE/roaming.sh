fi
fi nmcli device status
systemctl is-active NetworkManager wpa_supplicant
if
nmcli device status
systemctl is-active NetworkManager wpa_supplicant
nmcli device wifi rescan
nmcli -f IN-USE,SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY device wifi list | grep -E "IN-USE|$CFE internet"
def sudo journalctl -u NetworkManager -u wpa_supplicant --since "1 hour ago" --no-pager | \
  grep -iE "roam|bssid|assoc|deauth|disassoc|auth|freq|channel|band|wifi|wlan"
sudo journalctl -u NetworkManager -u wpa_supplicant --since "30 minutes ago" --no-pager
nmcli -f IN-USE,SSID,BSSID,CHAN,FREQ,SIGNAL device wifi list | grep -E "IN-USE|\*"
fi kali def set 28710418JE.
nmcli device wifi rescan
nmcli -f IN-USE,SSID,BSSID,CHAN,FREQ,SIGNAL device wifi list
fi nmcli device wifi rescan
nmcli -f IN-USE,SSID,BSSID,CHAN,FREQ,SIGNAL device wifi list
CON_NAME="cfe-telcel-5g"
TARGET_BSSID="AA:BB:CC:DD:EE:FF"
sudo nmcli connection modify "$INFINITUM71F3" 802-11-wireless.bssid "$TARGET_BSSID"
sudo nmcli connection up "$Totalplay-94B4"
if
IFACE="wlan0"
TARGET_BSSID="aa:bb:cc:dd:ee:ff"

sudo wpa_cli -i "$wlan0" scan_scapy
sudo wpa_cli -i "$ap0" scan_results
sudo wpa_cli -i "$tun0" roaming "$Familia dj"
def 
cat << 'EOF' > ~/adb_proc_net_decode.sh
#!/usr/bin/env bash
set -euo pipefail

UID_FILTER=""
PROTO="all"

usage() {
  echo "Usage: $0 [-u UID] [-p all|tcp|udp]" >&2
  exit 1
}

while getopts ":u:p:h" opt; do
  case "$opt" in
    u) UID_FILTER="$OPTARG" ;;
    p) PROTO="$OPTARG" ;;
    h|*) usage ;;
  esac
done

case "$PROTO" in
  all|tcp|udp) ;;
  *) usage ;;
esac

command -v adb >/dev/null 2>&1 || { echo "Error: adb not found" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "Error: python3 not found" >&2; exit 1; }

TABLES=()
if [[ "$PROTO" == "all" || "$PROTO" == "tcp" ]]; then
  TABLES+=("/proc/net/tcp" "/proc/net/tcp6")
fi
if [[ "$PROTO" == "all" || "$PROTO" == "udp" ]]; then
  TABLES+=("/proc/net/udp" "/proc/net/udp6")
fi

PS_DATA="$(adb shell "ps -A -o UID,PID,NAME" 2>/dev/null || true)"
PKG_DATA="$(adb shell "cmd package list packages -U" 2>/dev/null || true)"

{
  echo "===PS_START==="
  printf '%s\n' "$PS_DATA"
  echo "===PS_END==="
  echo "===PKG_START==="
  printf '%s\n' "$PKG_DATA"
  echo "===PKG_END==="
  for tbl in "${TABLES[@]}"; do
    echo "===TABLE=== $tbl"
    adb shell "cat $tbl" 2>/dev/null || true
  done
} | UID_FILTER="$UID_FILTER" python3 -c '
import ipaddress, os, re, socket, sys

UID_FILTER = os.environ.get("UID_FILTER", "").strip()

TCP_STATES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
}

def dec_v4(h):
    return socket.inet_ntoa(bytes.fromhex(h)[::-1])

def dec_v6(h):
    raw = b"".join(bytes.fromhex(h[i:i+8])[::-1] for i in range(0, 32, 8))
    addr = ipaddress.IPv6Address(raw)
    return f"::ffff:{addr.ipv4_mapped}" if addr.ipv4_mapped else str(addr)

uid_procs = {}
uid_pkgs = {}
mode = None
current_tbl = ""
pkg_re = re.compile(r"^package:(\S+)\s+uid:(\d+)\s*$")

for raw_line in sys.stdin:
    line = raw_line.rstrip("\r\n")
    if not line.strip():
        continue
    if line == "===PS_START===":
        mode = "ps"
        continue
    if line == "===PS_END===":
        mode = None
        continue
    if line == "===PKG_START===":
        mode = "pkg"
        continue
    if line == "===PKG_END===":
        mode = None
        continue
    if line.startswith("===TABLE=== "):
        mode = "table"
        current_tbl = line.split(" ", 1)[1].strip()
        continue

    if mode == "ps":
        parts = line.strip().split(None, 2)
        if len(parts) < 3 or parts[0] == "UID":
            continue
        uid_val, pid_val, proc_name = parts[0], parts[1], parts[2].strip()
        entry = f"{proc_name}({pid_val})"
        uid_procs.setdefault(uid_val, [])
        if entry not in uid_procs[uid_val]:
            uid_procs[uid_val].append(entry)
        continue

    if mode == "pkg":
        m = pkg_re.match(line.strip())
        if m:
            pkg_name, uid_val = m.group(1), m.group(2)
            uid_pkgs.setdefault(uid_val, [])
            if pkg_name not in uid_pkgs[uid_val]:
                uid_pkgs[uid_val].append(pkg_name)
        continue

    if mode == "table":
        parts = line.split()
        if len(parts) < 8 or parts[0] == "sl":
            continue
        uid = parts[7]
        if UID_FILTER and uid != UID_FILTER:
            continue
        if ":" not in parts[1] or ":" not in parts[2]:
            continue
        lh, lp = parts[1].split(":", 1)
        rh, rp = parts[2].split(":", 1)
        try:
            lport = int(lp, 16)
            rport = int(rp, 16)
            if len(lh) == 8 and len(rh) == 8:
                lstr = f"{dec_v4(lh)}:{lport}"
                rstr = f"{dec_v4(rh)}:{rport}"
                fam = "4"
            elif len(lh) == 32 and len(rh) == 32:
                lstr = f"[{dec_v6(lh)}]:{lport}"
                rstr = f"[{dec_v6(rh)}]:{rport}"
                fam = "6"
            else:
                continue
        except ValueError:
            continue
        proto_tag = ("TCP" if "tcp" in current_tbl else "UDP") + fam
        st_hex = parts[3].upper()
        st_name = TCP_STATES.get(st_hex, "UNCONN" if "UDP" in proto_tag and st_hex == "07" else st_hex)
        procs = ", ".join(uid_procs.get(uid, ["<no-ps-match>"]))
        pkgs = ", ".join(uid_pkgs.get(uid, ["<no-pkg-match>"]))
        print(f"{proto_tag:<5} {lstr:<43} -> {rstr:<43} st={st_hex}({st_name}) uid={uid} procs=[{procs}] pkgs=[{pkgs}]")
'
EOF
chmod +x ~/adb_proc_net_decode.sh
fi
bash adb_proc_net_decode.sh