"""Static Capability Containment & Security AST Auditor (`wld audit`).
Enforces Blood-style explicit effect discipline (needs[]) on real Python source trees:
a World cannot silently open sockets, spawn subprocesses, write files, or read wall-clock
time unless declared in world.json -> needs[]."""
from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any, Dict, List, Set

from .archetypes import resolve_effective_world
from .core import diag, discover_archetypes, discover_worlds, resolve_src_paths

NET_MODULES = {"urllib", "http", "socket", "requests", "httpx", "aiohttp", "ftplib", "smtplib", "ssl"}
EXEC_MODULES = {"subprocess", "pty", "ctypes"}
SECRET_PATTERNS = [
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), "OpenAI/Stripe-style secret key"),
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"), "GitHub personal access token"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key ID"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Private key literal"),
]
ALLOW_RE = re.compile(r"#\s*wld:allow\s+([A-Z0-9_]+)")


def _has_capability_prefix(needs: List[str], prefixes: tuple[str, ...]) -> bool:
    for cap in needs:
        c = cap.lower()
        for p in prefixes:
            if c.startswith(p) or f":{p}" in c or c == p.rstrip(":"):
                return True
    return False


def _line_allows(lines: List[str], lineno: int, code: str) -> bool:
    if 1 <= lineno <= len(lines):
        m = ALLOW_RE.search(lines[lineno - 1])
        if m and m.group(1) == code:
            return True
    return False


def audit_world_source(root: Path, wid: str, worlds: Dict[str, Dict[str, Any]], archetypes: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    winfo = worlds[wid]
    wdata = winfo["data"]
    eff = resolve_effective_world(wid, worlds, archetypes)
    needs: List[str] = wdata.get("needs", [])
    is_tainted = bool(eff["tainted_input"])
    zone = wdata.get("zone", "B")

    has_net = _has_capability_prefix(needs, ("http:", "net:", "gateway:"))
    has_exec = _has_capability_prefix(needs, ("exec:", "proc:", "fs:readwrite"))
    has_fs_write = _has_capability_prefix(needs, ("fs:write", "fs:readwrite", "db:write"))
    has_clock = _has_capability_prefix(needs, ("clock:",))

    src_paths = resolve_src_paths(root, winfo)
    py_files: List[Path] = []
    for sp in src_paths:
        if sp.is_file() and sp.suffix == ".py":
            py_files.append(sp)
        elif sp.is_dir():
            for f in sorted(sp.rglob("*.py")):
                if "__pycache__" not in f.parts:
                    py_files.append(f)

    findings: List[Dict[str, Any]] = []
    total_loc = 0
    total_functions = 0
    max_complexity = 0

    for pf in py_files:
        rel = str(pf.relative_to(root)).replace("\\", "/")
        raw = pf.read_text(encoding="utf-8")
        lines = raw.splitlines()
        total_loc += sum(1 for ln in lines if ln.strip() and not ln.strip().startswith("#"))

        # Hardcoded secret scan (never allow in any Zone)
        for lineno, ln in enumerate(lines, start=1):
            for pat, label in SECRET_PATTERNS:
                if pat.search(ln) and not _line_allows(lines, lineno, "ERR_HARDCODED_SECRET"):
                    findings.append(diag(
                        "ERR_HARDCODED_SECRET", "ERROR", f"{rel}:{lineno}",
                        f"Potential hardcoded secret detected ({label}).",
                        "Inject secrets via scoped capability providers, never embed in source.",
                    ))

        try:
            tree = ast.parse(raw, filename=rel)
        except SyntaxError as exc:
            findings.append(diag("ERR_SYNTAX_ERROR", "ERROR", rel, f"Python syntax error: {exc}", "Fix syntax error."))
            continue

        for node in ast.walk(tree):
            # Track function count & cyclomatic complexity
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                total_functions += 1
                comp = 1 + sum(
                    1 for child in ast.walk(node)
                    if isinstance(child, (ast.If, ast.For, ast.While, ast.ExceptHandler, ast.With, ast.BoolOp, ast.IfExp))
                )
                if comp > max_complexity:
                    max_complexity = comp

            lineno = getattr(node, "lineno", 1)

            # 1. Import capability checks
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                mod_names: List[str] = []
                if isinstance(node, ast.Import):
                    mod_names = [alias.name.split(".")[0] for alias in node.names]
                elif node.module:
                    mod_names = [node.module.split(".")[0]]

                for mod in mod_names:
                    if mod in NET_MODULES and not has_net and not _line_allows(lines, lineno, "ERR_UNDECLARED_NETWORK_EFFECT"):
                        findings.append(diag(
                            "ERR_UNDECLARED_NETWORK_EFFECT", "ERROR", f"{rel}:{lineno}",
                            f"Source imports network module '{mod}', but World '{wid}' does not declare an http:/net:/gateway: capability in needs[].",
                            "Declare the network capability in world.json needs[] + provide.test fake, or remove the import.",
                        ))
                    if mod in EXEC_MODULES:
                        if is_tainted:
                            findings.append(diag(
                                "ERR_TAINT_EXEC_VIOLATION", "ERROR", f"{rel}:{lineno}",
                                f"Zero-Trust violation: tainted World '{wid}' imports process/FFI module '{mod}'.",
                                "Tainted Worlds must be pure parsers/sanitizers with zero subprocess/FFI execution.",
                            ))
                        elif not has_exec and not _line_allows(lines, lineno, "ERR_UNDECLARED_EXEC_EFFECT"):
                            findings.append(diag(
                                "ERR_UNDECLARED_EXEC_EFFECT", "ERROR", f"{rel}:{lineno}",
                                f"Source imports '{mod}', but World '{wid}' does not declare an exec:/proc: capability in needs[].",
                                "Declare explicit exec capability with test fake, or remove process execution.",
                            ))

            # 2. Dangerous call & undeclared I/O checks
            if isinstance(node, ast.Call):
                func = node.func
                fname = None
                attr_chain = None
                if isinstance(func, ast.Name):
                    fname = func.id
                elif isinstance(func, ast.Attribute):
                    if isinstance(func.value, ast.Name):
                        attr_chain = f"{func.value.id}.{func.attr}"
                    else:
                        attr_chain = f"*.{func.attr}"

                # Dynamic eval/exec
                if fname in ("eval", "exec", "__import__"):
                    if is_tainted:
                        findings.append(diag(
                            "ERR_TAINT_EXEC_VIOLATION", "ERROR", f"{rel}:{lineno}",
                            f"Zero-Trust violation: tainted World '{wid}' calls dynamic '{fname}()'.",
                            "Remove dynamic code execution from tainted boundary.",
                        ))
                    elif not _line_allows(lines, lineno, "ERR_DYNAMIC_EXEC"):
                        findings.append(diag(
                            "ERR_DYNAMIC_EXEC", "ERROR", f"{rel}:{lineno}",
                            f"Dynamic '{fname}()' call detected without explicit # wld:allow ERR_DYNAMIC_EXEC justification.",
                            "Replace with safe AST evaluation or add an audited escape-hatch comment (prohibited in tainted Worlds).",
                        ))

                # os.system / os.popen
                if attr_chain in ("os.system", "os.popen"):
                    if is_tainted:
                        findings.append(diag("ERR_TAINT_EXEC_VIOLATION", "ERROR", f"{rel}:{lineno}", f"Tainted World calls '{attr_chain}'.", "Remove shell execution."))
                    elif not has_exec and not _line_allows(lines, lineno, "ERR_UNDECLARED_EXEC_EFFECT"):
                        findings.append(diag("ERR_UNDECLARED_EXEC_EFFECT", "ERROR", f"{rel}:{lineno}", f"Undeclared shell call '{attr_chain}'.", "Declare exec capability or remove."))

                # File write detection: open(..., 'w'/'a'/'x') or Path.write_text/write_bytes
                is_write_call = False
                if fname == "open" and len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                    if any(ch in node.args[1].value for ch in ("w", "a", "x", "+")):
                        is_write_call = True
                if fname == "open":
                    for kw in node.keywords:
                        if kw.arg == "mode" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                            if any(ch in kw.value.value for ch in ("w", "a", "x", "+")):
                                is_write_call = True
                if attr_chain and (attr_chain.endswith(".write_text") or attr_chain.endswith(".write_bytes") or attr_chain == "shutil.rmtree"):
                    is_write_call = True

                if is_write_call:
                    if is_tainted:
                        findings.append(diag("ERR_TAINT_WRITE_VIOLATION", "ERROR", f"{rel}:{lineno}", f"Tainted World '{wid}' attempts filesystem write.", "Tainted Worlds must be strictly read-only."))
                    elif not has_fs_write and not _line_allows(lines, lineno, "ERR_UNDECLARED_FS_WRITE"):
                        findings.append(diag(
                            "ERR_UNDECLARED_FS_WRITE", "ERROR", f"{rel}:{lineno}",
                            f"Filesystem write detected without fs:write / fs:readwrite capability in needs[].",
                            "Inject a storage provider via needs[] + provide.test fake, or declare fs:write.",
                        ))

                # Wall-clock determinism check
                if attr_chain in ("time.time", "datetime.now", "dt.now") and not has_clock and not _line_allows(lines, lineno, "ERR_UNDECLARED_CLOCK_EFFECT"):
                    sev = "ERROR" if zone == "A" else "WARN"
                    findings.append(diag(
                        "ERR_UNDECLARED_CLOCK_EFFECT", sev, f"{rel}:{lineno}",
                        f"Ambient wall-clock call '{attr_chain}' without clock: capability in needs[].",
                        "Inject clock provider via needs[] so property tests remain deterministic.",
                    ))

    err_count = sum(1 for f in findings if f["severity"] == "ERROR")
    return {
        "ok": err_count == 0,
        "world_id": wid,
        "files_scanned": len(py_files),
        "loc": total_loc,
        "functions": total_functions,
        "max_cyclomatic_complexity": max_complexity,
        "errors": err_count,
        "warnings": sum(1 for f in findings if f["severity"] == "WARN"),
        "findings": findings,
    }


def run_audit(root: Path, target_world: str | None = None) -> Dict[str, Any]:
    worlds = discover_worlds(root)
    archetypes = discover_archetypes(root)
    targets = [target_world] if target_world else sorted(worlds.keys())
    reports: Dict[str, Any] = {}
    total_errors = 0
    for wid in targets:
        if wid not in worlds:
            continue
        rep = audit_world_source(root, wid, worlds, archetypes)
        reports[wid] = rep
        total_errors += rep["errors"]
    return {
        "ok": total_errors == 0,
        "worlds_audited": len(reports),
        "total_errors": total_errors,
        "reports": reports,
    }
