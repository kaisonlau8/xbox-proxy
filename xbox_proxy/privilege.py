"""macOS privilege elevation helpers via osascript and printable sudo commands."""

from __future__ import annotations

import shlex
import subprocess
from typing import Any

from .config import PROJECT_ROOT


def build_sudo_command(subcmd: str) -> str:
    """Return a copy-pasteable sudo command targeting bin/xbox-proxy."""
    launcher = shlex.quote(str(PROJECT_ROOT / "bin" / "xbox-proxy"))
    parts = [shlex.quote(tok) for tok in shlex.split(subcmd)] if subcmd else []
    suffix = (" " + " ".join(parts)) if parts else ""
    return f"sudo {launcher}{suffix}"


def _escape_applescript_string(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def run_with_osascript(
    argv: list[str],
    timeout: int = 60,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Execute argv with macOS admin privileges via /usr/bin/osascript."""
    env_prefix = ""
    if env:
        pairs = [f"{k}={shlex.quote(str(v))}" for k, v in env.items() if k and v is not None]
        if pairs:
            env_prefix = " ".join(pairs) + " "
    shell_cmd = env_prefix + " ".join(shlex.quote(str(arg)) for arg in argv)
    sudo_cmd = f"sudo {shell_cmd}"
    script = f'do shell script "{_escape_applescript_string(shell_cmd)}" with administrator privileges'
    try:
        proc = subprocess.run(
            ["/usr/bin/osascript", "-e", script],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "stdout": "",
            "stderr": f"Authorization timed out after {timeout}s.",
            "cancelled": False,
            "sudo_cmd": sudo_cmd,
        }
    except OSError as exc:
        return {
            "ok": False,
            "stdout": "",
            "stderr": str(exc),
            "cancelled": False,
            "sudo_cmd": sudo_cmd,
        }

    stderr = (proc.stderr or "").strip()
    stdout = (proc.stdout or "").strip()
    low_err = stderr.lower()
    cancelled = (
        proc.returncode != 0
        and ("-128" in stderr or "user canceled" in low_err or "user cancelled" in low_err)
    )
    return {
        "ok": proc.returncode == 0,
        "stdout": stdout,
        "stderr": stderr,
        "cancelled": cancelled,
        "sudo_cmd": sudo_cmd,
    }
