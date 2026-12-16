import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer  # mcp >= 2.0
except ImportError:
    from mcp.server.fastmcp import MCPServer  # mcp < 2.0 (o fastmcp)

mcp = MCPServer("rf-link-monitor")

# Directorio permitido para leer registros o capturas locales (ajustar a tu ruta)
ALLOWED_LOG_DIR = Path(os.environ.get("RF_LOG_DIR", "/var/log")).resolve()
IFACE_NAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,32}$")


def _safe_log_path(filename: str) -> Path:
    target = (ALLOWED_LOG_DIR / filename).resolve()
    if not str(target).startswith(str(ALLOWED_LOG_DIR) + os.sep):
        raise ValueError("Ruta fuera del directorio permitido.")
    if not target.is_file():
        raise FileNotFoundError(f"No existe el archivo: {target}")
    return target


@mcp.tool()
def list_network_interfaces() -> str:
    """Lista las interfaces de red y su estado operativo mediante `ip -j link`."""
    try:
        proc = subprocess.run(
            ["ip", "-j", "link"],
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        )
        data: list[dict[str, Any]] = json.loads(proc.stdout)
        summary = [
            {
                "ifname": item.get("ifname"),
                "operstate": item.get("operstate"),
                "mtu": item.get("mtu"),
                "address": item.get("address"),
            }
            for item in data
        ]
        return json.dumps(summary, indent=2, ensure_ascii=False)
    except FileNotFoundError:
        return "Error: el comando `ip` no está disponible en este entorno."
    except subprocess.SubprocessError as exc:
        return f"Error al consultar interfaces: {exc}"


@mcp.tool()
def read_wireless_proc(iface: str = "") -> str:
    """Lee `/proc/net/wireless` para revisar enlace, nivel de señal y ruido reportados por el kernel."""
    proc_path = Path("/proc/net/wireless")
    if not proc_path.exists():
        return "No existe `/proc/net/wireless` en este sistema o no hay interfaces inalámbricas activas."

    lines = proc_path.read_text(encoding="utf-8", errors="replace").splitlines()
    if not iface:
        return "\n".join(lines)

    if not IFACE_NAME_RE.match(iface):
        return "Nombre de interfaz inválido."

    filtered = lines[:2] + [line for line in lines[2:] if line.strip().startswith(f"{iface}:")]
    return "\n".join(filtered) if len(filtered) > 2 else f"Sin entradas para `{iface}`."


@mcp.tool()
def tail_telemetry_log(filename: str, lines: int = 40) -> str:
    """Lee las últimas `lines` líneas (máx. 200) de un archivo de log dentro de `RF_LOG_DIR`."""
    safe_lines = max(1, min(lines, 200))
    try:
        path = _safe_log_path(filename)
        content = path.read_text(encoding="utf-8", errors="replace").splitlines()
        return "\n".join(content[-safe_lines:])
    except Exception as exc:
        return f"Error leyendo log: {exc}"


@mcp.resource("rf://config/summary")
def get_config_summary() -> str:
    """Expone parámetros básicos de configuración del servidor MCP."""
    return json.dumps(
        {
            "server": "rf-link-monitor",
            "allowed_log_dir": str(ALLOWED_LOG_DIR),
        },
        indent=2,
        ensure_ascii=False,
    )


if __name__ == "__main__":
    mcp.run(transport="stdio")
