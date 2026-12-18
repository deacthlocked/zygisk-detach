mkdir -p cert-decompiler/crates/{sleigh-bridge,ir-core,certifier,c-codegen,r2-shell,r2-plugin-core} cert-decompiler/specs
cd cert-decompiler

cat << 'EOF' > Cargo.toml
[workspace]
resolver = "2"
members = [
    "crates/sleigh-bridge",
    "crates/ir-core",
    "crates/certifier",
    "crates/c-codegen",
    "crates/r2-shell",
    "crates/r2-plugin-core",
]

[workspace.package]
edition = "2021"
license = "MIT OR Apache-2.0"
EOF

cat << 'EOF' > crates/ir-core/Cargo.toml
[package]
name = "ir-core"
version = "0.1.0"
edition.workspace = true

[dependencies]
EOF

cat << 'EOF' > crates/ir-core/src/lib.rs
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VarId(pub u32);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    Const { val: u64, bits: u16 },
    Var { id: VarId, bits: u16 },
    Phi { id: VarId, bits: u16, incoming: Vec<(u64, VarId)> },
    Add(Box<Expr>, Box<Expr>),
    Xor(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Load { addr: Box<Expr>, bits: u16, mem_ver: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stmt {
    Assign { dst: VarId, bits: u16, expr: Expr },
    Store { addr: Box<Expr>, val: Expr, bits: u16, mem_ver_in: u32, mem_ver_out: u32 },
    Branch { target: u64 },
    CBranch { cond: Expr, target_true: u64, target_false: u64 },
    Ret,
}

#[derive(Debug, Clone)]
pub struct BasicBlock {
    pub addr: u64,
    pub preds: Vec<u64>,
    pub succs: Vec<u64>,
    pub stmts: Vec<Stmt>,
}

#[derive(Debug, Clone, Default)]
pub struct FunctionIr {
    pub entry: u64,
    pub blocks: BTreeMap<u64, BasicBlock>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertStatus {
    Verified,
    Degraded(String),
}

pub fn check_ssa_invariants(func: &FunctionIr) -> CertStatus {
    let mut defined: BTreeSet<VarId> = BTreeSet::new();
    for (addr, bb) in &func.blocks {
        for stmt in &bb.stmts {
            match stmt {
                Stmt::Assign { dst, expr, .. } => {
                    if !defined.insert(*dst) {
                        return CertStatus::Degraded(format!(
                            "SSA violation at 0x{addr:x}: duplicate definition of v{}",
                            dst.0
                        ));
                    }
                    if let Err(msg) = check_expr_uses(expr, &defined) {
                        return CertStatus::Degraded(format!("0x{addr:x}: {msg}"));
                    }
                }
                Stmt::CBranch { cond, .. } => {
                    if let Err(msg) = check_expr_uses(cond, &defined) {
                        return CertStatus::Degraded(format!("0x{addr:x}: {msg}"));
                    }
                }
                Stmt::Store { addr: a, val, .. } => {
                    if let Err(msg) = check_expr_uses(a, &defined) {
                        return CertStatus::Degraded(format!("0x{addr:x}: {msg}"));
                    }
                    if let Err(msg) = check_expr_uses(val, &defined) {
                        return CertStatus::Degraded(format!("0x{addr:x}: {msg}"));
                    }
                }
                Stmt::Branch { .. } | Stmt::Ret => {}
            }
        }
    }
    CertStatus::Verified
}

fn check_expr_uses(expr: &Expr, defined: &BTreeSet<VarId>) -> Result<(), String> {
    match expr {
        Expr::Const { .. } => Ok(()),
        Expr::Var { id, .. } => {
            if defined.contains(id) {
                Ok(())
            } else {
                Err(format!("use before def of v{}", id.0))
            }
        }
        Expr::Phi { incoming, .. } => {
            for (_, v) in incoming {
                if !defined.contains(v) {
                    return Err(format!("phi uses undefined v{}", v.0));
                }
            }
            Ok(())
        }
        Expr::Add(l, r) | Expr::Xor(l, r) | Expr::And(l, r) => {
            check_expr_uses(l, defined)?;
            check_expr_uses(r, defined)
        }
        Expr::Load { addr, .. } => check_expr_uses(addr, defined),
    }
}
EOF

cat << 'EOF' > crates/c-codegen/Cargo.toml
[package]
name = "c-codegen"
version = "0.1.0"
edition.workspace = true

[dependencies]
ir-core = { path = "../ir-core" }
EOF

cat << 'EOF' > crates/c-codegen/src/lib.rs
use ir_core::{CertStatus, Expr, FunctionIr, Stmt};

pub fn emit_c(name: &str, func: &FunctionIr, cert: &CertStatus) -> String {
    let mut out = String::new();
    let tag = match cert {
        CertStatus::Verified => "CERTIFIED".to_string(),
        CertStatus::Degraded(reason) => format!("DEGRADED: {reason}"),
    };
    out.push_str(&format!("/* cert_status: {tag} */\n"));
    out.push_str(&format!("uint64_t {name}(void) {{\n"));
    for (addr, bb) in &func.blocks {
        out.push_str(&format!("  /* bb 0x{addr:x} */\n"));
        for stmt in &bb.stmts {
            match stmt {
                Stmt::Assign { dst, bits, expr } => {
                    out.push_str(&format!(
                        "  uint{bits}_t v{} = {};\n",
                        dst.0,
                        emit_expr(expr)
                    ));
                }
                Stmt::Store { addr, val, bits, .. } => {
                    out.push_str(&format!(
                        "  *(volatile uint{bits}_t*)(uintptr_t)({}) = {};\n",
                        emit_expr(addr),
                        emit_expr(val)
                    ));
                }
                Stmt::Branch { target } => out.push_str(&format!("  goto loc_{target:x};\n")),
                Stmt::CBranch { cond, target_true, target_false } => {
                    out.push_str(&format!(
                        "  if ({}) goto loc_{target_true:x}; else goto loc_{target_false:x};\n",
                        emit_expr(cond)
                    ));
                }
                Stmt::Ret => out.push_str("  return 0;\n"),
            }
        }
        out.push_str(&format!("loc_{addr:x}:;\n"));
    }
    out.push_str("}\n");
    out
}

fn emit_expr(expr: &Expr) -> String {
    match expr {
        Expr::Const { val, .. } => format!("0x{val:x}ULL"),
        Expr::Var { id, .. } => format!("v{}", id.0),
        Expr::Phi { id, .. } => format!("phi_v{}", id.0),
        Expr::Add(l, r) => format!("({} + {})", emit_expr(l), emit_expr(r)),
        Expr::Xor(l, r) => format!("({} ^ {})", emit_expr(l), emit_expr(r)),
        Expr::And(l, r) => format!("({} & {})", emit_expr(l), emit_expr(r)),
        Expr::Load { addr, bits, .. } => format!("(*(volatile uint{bits}_t*)(uintptr_t)({}))", emit_expr(addr)),
    }
}
EOF

cat << 'EOF' > crates/sleigh-bridge/Cargo.toml
[package]
name = "sleigh-bridge"
version = "0.1.0"
edition.workspace = true

[dependencies]
ir-core = { path = "../ir-core" }
EOF

cat << 'EOF' > crates/sleigh-bridge/src/lib.rs
use ir_core::{BasicBlock, Expr, FunctionIr, Stmt, VarId};

pub struct SleighSpecInfo {
    pub arch: String,
    pub sla_path: String,
}

/// Placeholder de elevación Sleigh: conecta aquí tu decodificador .sla / P-code
/// (p. ej. vía bindgen/FFI a Ghidra sleigh o un parser de tablas .sla).
pub fn lift_demo_function(entry: u64) -> FunctionIr {
    let mut func = FunctionIr {
        entry,
        ..Default::default()
    };
    let bb = BasicBlock {
        addr: entry,
        preds: vec![],
        succs: vec![],
        stmts: vec![
            Stmt::Assign {
                dst: VarId(1),
                bits: 64,
                expr: Expr::Const { val: 0x2a, bits: 64 },
            },
            Stmt::Assign {
                dst: VarId(2),
                bits: 64,
                expr: Expr::Add(
                    Box::new(Expr::Var { id: VarId(1), bits: 64 }),
                    Box::new(Expr::Const { val: 1, bits: 64 }),
                ),
            },
            Stmt::Ret,
        ],
    };
    func.blocks.insert(entry, bb);
    func
}
EOF

cat << 'EOF' > crates/r2-shell/Cargo.toml
[package]
name = "r2-shell"
version = "0.1.0"
edition.workspace = true

[dependencies]
ir-core = { path = "../ir-core" }
c-codegen = { path = "../c-codegen" }
sleigh-bridge = { path = "../sleigh-bridge" }
EOF

cat << 'EOF' > crates/r2-shell/src/main.rs
use c_codegen::emit_c;
use ir_core::{check_ssa_invariants, FunctionIr};
use sleigh_bridge::lift_demo_function;
use std::io::{self, BufRead, Write};

pub fn exec_r2_cmd(cmd: &str, seek: &mut u64, func: &mut FunctionIr) -> String {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some(rest) = trimmed.strip_prefix("s ") {
        if let Ok(addr) = u64::from_str_radix(rest.trim().trim_start_matches("0x"), 16) {
            *seek = addr;
            return format!("seek -> 0x{addr:x}");
        }
        return "invalid address".into();
    }
    match trimmed {
        "s" => format!("0x{:x}", *seek),
        "af" => {
            *func = lift_demo_function(*seek);
            format!("analyzed function at 0x{:x} ({} blocks)", *seek, func.blocks.len())
        }
        "pdc" | "pdc!cert" => {
            let cert = check_ssa_invariants(func);
            emit_c(&format!("fcn_{:x}", func.entry), func, &cert)
        }
        "icert" => format!("{:?}", check_ssa_invariants(func)),
        "q" => "quit".into(),
        _ => format!("unknown command: {trimmed}"),
    }
}

fn main() {
    let mut seek = 0x401000_u64;
    let mut func = lift_demo_function(seek);
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line in stdin.lock().lines() {
        let Ok(l) = line else { break; };
        let out = exec_r2_cmd(&l, &mut seek, &mut func);
        if out == "quit" {
            break;
        }
        if !out.is_empty() {
            let _ = writeln!(stdout, "{out}");
            let _ = stdout.flush();
        }
    }
}
EOF

cat << 'EOF' > crates/r2-plugin-core/Cargo.toml
[package]
name = "r2-plugin-core"
version = "0.1.0"
edition.workspace = true

[lib]
crate-type = ["cdylib", "rlib"]

[dependencies]
ir-core = { path = "../ir-core" }
c-codegen = { path = "../c-codegen" }
sleigh-bridge = { path = "../sleigh-bridge" }
EOF

cat << 'EOF' > crates/r2-plugin-core/src/lib.rs
use c_codegen::emit_c;
use ir_core::check_ssa_invariants;
use sleigh_bridge::lift_demo_function;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;

/// Punto de entrada C-ABI para un plugin nativo o shim de `radare2` (`r_core`).
/// Devuelve un string asignado con CString (liberar con `cert_r2_free_str`).
#[no_mangle]
pub extern "C" fn cert_r2_decompile_cmd(entry: u64, cmd: *const c_char) -> *mut c_char {
    let cmd_str = if cmd.is_null() {
        ""
    } else {
        unsafe { CStr::from_ptr(cmd) }.to_str().unwrap_or("")
    };

    let func = lift_demo_function(entry);
    let cert = check_ssa_invariants(&func);
    let output = match cmd_str.trim() {
        "pdc" | "pdc!cert" => emit_c(&format!("fcn_{entry:x}"), &func, &cert),
        "icert" => format!("{cert:?}"),
        _ => format!("unsupported plugin cmd: {cmd_str}"),
    };

    CString::new(output)
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn cert_r2_free_str(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }
}
EOF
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
