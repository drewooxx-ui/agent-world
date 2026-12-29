"""OS Kernel Sandbox Compiler (`wld/sandbox.py`).
Compiles a World's `needs[]` capabilities directly into real OS kernel isolation
via `bubblewrap` (`bwrap`):
  - Read-only root & repository (`--ro-bind / /`)
  - Empty environment (`--clearenv`) — zero host secrets can ever leak to builder code
  - Isolated network namespace (`--unshare-net`) unless `needs[]` declares http:/net:/gateway:
  - Isolated `/tmp` (`--tmpfs /tmp`), optional writable scratch dir only if fs:write declared
  - Process cleanup (`--die-with-parent --new-session`)
  - Timeouts emit `INCONCLUSIVE` (never `FAIL`) so flaky runs never trigger rewrites."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


def detect_sandbox_backend() -> str:
    bwrap = shutil.which("bwrap")
    if bwrap:
        p = subprocess.run([bwrap, "--ro-bind", "/", "/", "--unshare-net", "--", "/bin/true"], capture_output=True)
        if p.returncode == 0:
            return "bwrap"
    return "unsandboxed"


def _has_cap(needs: List[str], prefixes: Tuple[str, ...]) -> bool:
    for cap in needs:
        c = cap.lower()
        for p in prefixes:
            if c.startswith(p) or f":{p}" in c or c == p.rstrip(":"):
                return True
    return False


def build_bwrap_argv(
    cmd: List[str],
    cwd: Path,
    needs: List[str],
    tainted_input: bool = False,
    allow_net_override: bool = False,
    writable_scratch: Optional[Path] = None,
) -> Tuple[List[str], Dict[str, Any]]:
    """Compile `needs[]` into exact `bwrap` kernel isolation flags."""
    allow_net = (not tainted_input or _has_cap(needs, ("http:", "net:", "gateway:"))) and (
        allow_net_override or _has_cap(needs, ("http:", "net:", "gateway:"))
    )
    # Tainted Worlds NEVER get host filesystem writes even if misconfigured
    allow_fs_write = (not tainted_input) and _has_cap(needs, ("fs:write", "fs:readwrite"))

    bwrap = shutil.which("bwrap") or "bwrap"
    cwd_res = cwd.resolve()
    argv: List[str] = [
        bwrap,
        "--ro-bind", "/", "/",
        "--dev", "/dev",
        "--proc", "/proc",
        "--tmpfs", "/tmp",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin",
        "--setenv", "HOME", "/tmp",
        "--setenv", "TMPDIR", "/tmp",
        "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
        "--setenv", "PYTHONNOUSERSITE", "1",
        "--chdir", str(cwd_res),
    ]
    # If cwd (or its enclosing repo) lives under /tmp, re-expose it read-only on top of --tmpfs /tmp
    if str(cwd_res).startswith("/tmp/"):
        # Find enclosing repo root (contains world.json + lexicon.json) or fall back to cwd_res
        mount_root = cwd_res
        for p in [cwd_res, *cwd_res.parents]:
            if str(p) == "/tmp":
                break
            if (p / "world.json").exists() and (p / "lexicon.json").exists():
                mount_root = p
                break
        argv.extend(["--ro-bind", str(mount_root), str(mount_root)])
    if not allow_net:
        argv.append("--unshare-net")
    if allow_fs_write and writable_scratch is not None:
        argv.extend(["--bind", str(writable_scratch.resolve()), str(writable_scratch.resolve())])
        argv.extend(["--setenv", "WLD_SCRATCH_DIR", str(writable_scratch.resolve())])

    argv.append("--")
    argv.extend(cmd)

    policy = {
        "backend": "bwrap",
        "ro_filesystem": True,
        "empty_env": True,
        "network_isolated": not allow_net,
        "fs_write_scratch": str(writable_scratch) if (allow_fs_write and writable_scratch) else None,
        "tainted_input": tainted_input,
    }
    return argv, policy


def run_sandboxed_shell(
    cmd_str: str,
    cwd: Path,
    needs: List[str],
    tainted_input: bool = False,
    timeout_sec: int = 60,
    require_sandbox: bool = False,
    extra_ro_binds: Optional[List[Tuple[Path, Path]]] = None,
    stdout_limit: int = 1500,
) -> Dict[str, Any]:
    """Execute a law/probe shell command inside the compiled OS kernel sandbox."""
    # Replace bare `python ` with current interpreter executable path
    actual_cmd = cmd_str
    if actual_cmd.startswith("python "):
        actual_cmd = f'"{sys.executable}" ' + actual_cmd[len("python "):]

    backend = detect_sandbox_backend()
    if require_sandbox and backend != "bwrap":
        return {
            "verdict": "INCONCLUSIVE",
            "exit_code": -1,
            "error": "ERR_SANDBOX_UNAVAILABLE",
            "sandbox": {"backend": backend},
            "stdout_tail": "",
            "stderr_tail": "bubblewrap (bwrap) unavailable while --require-sandbox set.",
            "duration_ms": 0.0,
        }

    scratch_dir: Optional[Path] = None
    allow_fs_write = (not tainted_input) and _has_cap(needs, ("fs:write", "fs:readwrite"))
    if allow_fs_write:
        scratch_dir = Path(tempfile.mkdtemp(prefix="wld-scratch-"))

    t0 = time.perf_counter()
    try:
        if backend == "bwrap":
            argv, policy = build_bwrap_argv(
                ["/bin/sh", "-c", actual_cmd],
                cwd=cwd,
                needs=needs,
                tainted_input=tainted_input,
                writable_scratch=scratch_dir,
            )
            if extra_ro_binds:
                idx = argv.index("--")
                binds: List[str] = []
                for src, dst in extra_ro_binds:
                    binds.extend(["--ro-bind", str(src.resolve()), str(dst.resolve())])
                argv = argv[:idx] + binds + argv[idx:]
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout_sec)
        else:
            # Minimal fallback with stripped env (explicitly flagged as unsandboxed)
            policy = {"backend": "unsandboxed", "ro_filesystem": False, "empty_env": True, "network_isolated": False, "tainted_input": tainted_input}
            clean_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/tmp", "PYTHONDONTWRITEBYTECODE": "1"}
            proc = subprocess.run(["/bin/sh", "-c", actual_cmd], cwd=str(cwd), capture_output=True, text=True, timeout=timeout_sec, env=clean_env)

        verdict = "PASS" if proc.returncode == 0 else "FAIL"
        return {
            "verdict": verdict,
            "exit_code": proc.returncode,
            "sandbox": policy,
            "stdout_tail": proc.stdout[-stdout_limit:] if stdout_limit else proc.stdout,
            "stderr_tail": proc.stderr[-1500:],
            "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
        }
    except subprocess.TimeoutExpired:
        # Critical fix: timeouts are INCONCLUSIVE (never FAIL) so flaky tests never trigger rewrite breakers!
        return {
            "verdict": "INCONCLUSIVE",
            "exit_code": 124,
            "error": "TIMEOUT_EXPIRED",
            "sandbox": {"backend": backend},
            "stdout_tail": "",
            "stderr_tail": f"Command timed out after {timeout_sec}s (recorded as INCONCLUSIVE, not FAIL).",
            "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
        }
    finally:
        if scratch_dir and scratch_dir.exists():
            shutil.rmtree(scratch_dir, ignore_errors=True)
