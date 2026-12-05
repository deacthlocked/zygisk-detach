cat << 'EOF' > ~/adb_proc_net_decode.sh
#!/usr/bin/env bash
set -euo pipefail

UID_FILTER=""
PROTO="all"
FORMAT="text"

usage() {
  echo "Usage: $0 [-u UID] [-p all|tcp|udp] [-f text|json|csv] [--format text|json|csv]" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -u)
      [[ $# -ge 2 ]] || usage
      UID_FILTER="$2"
      shift 2
      ;;
    -p)
      [[ $# -ge 2 ]] || usage
      PROTO="$2"
      shift 2
      ;;
    -f|--format)
      [[ $# -ge 2 ]] || usage
      FORMAT="$2"
      shift 2
      ;;
    --format=*)
      FORMAT="${1#*=}"
      shift
      ;;
    -h|--help)
      usage
      ;;
    *)
      usage
      ;;
  esac
done

case "$PROTO" in
  all|tcp|udp) ;;
  *) usage ;;
esac

case "$FORMAT" in
  text|json|csv) ;;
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
} | UID_FILTER="$UID_FILTER" OUT_FORMAT="$FORMAT" python3 -c '
import csv, ipaddress, json, os, re, socket, sys

UID_FILTER = os.environ.get("UID_FILTER", "").strip()
OUT_FORMAT = os.environ.get("OUT_FORMAT", "text").strip()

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
rows = []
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
                lip, rip = dec_v4(lh), dec_v4(rh)
                lstr, rstr = f"{lip}:{lport}", f"{rip}:{rport}"
                fam = "4"
            elif len(lh) == 32 and len(rh) == 32:
                lip, rip = dec_v6(lh), dec_v6(rh)
                lstr, rstr = f"[{lip}]:{lport}", f"[{rip}]:{rport}"
                fam = "6"
            else:
                continue
        except ValueError:
            continue

        proto_tag = ("TCP" if "tcp" in current_tbl else "UDP") + fam
        st_hex = parts[3].upper()
        st_name = TCP_STATES.get(st_hex, "UNCONN" if "UDP" in proto_tag and st_hex == "07" else st_hex)
        procs_list = uid_procs.get(uid, [])
        pkgs_list = uid_pkgs.get(uid, [])

        rows.append({
            "proto": proto_tag,
            "local_ip": lip,
            "local_port": lport,
            "remote_ip": rip,
            "remote_port": rport,
            "local_endpoint": lstr,
            "remote_endpoint": rstr,
            "state_hex": st_hex,
            "state_name": st_name,
            "uid": int(uid) if uid.isdigit() else uid,
            "procs": procs_list,
            "pkgs": pkgs_list,
        })

if OUT_FORMAT == "json":
    json.dump(rows, sys.stdout, indent=2)
    sys.stdout.write("\n")
elif OUT_FORMAT == "csv":
    fieldnames = [
        "proto", "local_ip", "local_port", "remote_ip", "remote_port",
        "state_hex", "state_name", "uid", "procs", "pkgs"
    ]
    writer = csv.DictWriter(sys.stdout, fieldnames=fieldnames)
    writer.writeheader()
    for r in rows:
        writer.writerow({
            "proto": r["proto"],
            "local_ip": r["local_ip"],
            "local_port": r["local_port"],
            "remote_ip": r["remote_ip"],
            "remote_port": r["remote_port"],
            "state_hex": r["state_hex"],
            "state_name": r["state_name"],
            "uid": r["uid"],
            "procs": ";".join(r["procs"]),
            "pkgs": ";".join(r["pkgs"]),
        })
else:
    for r in rows:
        procs_str = ", ".join(r["procs"]) if r["procs"] else "<no-ps-match>"
        pkgs_str = ", ".join(r["pkgs"]) if r["pkgs"] else "<no-pkg-match>"
        print(
            f"{r[\"proto\"]:<5} {r[\"local_endpoint\"]:<43} -> {r[\"remote_endpoint\"]:<43} "
            f"st={r[\"state_hex\"]}({r[\"state_name\"]}) uid={r[\"uid\"]} procs=[{procs_str}] pkgs=[{pkgs_str}]"
        )
'
EOF
chmod +x ~/adb_proc_net_decode.sh
