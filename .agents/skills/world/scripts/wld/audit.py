"""Polyglot Static Capability Containment & Security Auditor (`wld audit`).
Enforces declared `needs[]` capabilities across Python (full AST), TypeScript/JS,
Rust, and Shell sources — with mandatory expiring waivers (`expires:YYYY-MM-DD`)."""
from __future__ import annotations

import ast
import datetime as dt
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .archetypes import resolve_effective_world
from .core import diag, discover_archetypes, discover_worlds, resolve_src_paths

PY_NET_MODULES = {"urllib", "http", "socket", "requests", "httpx", "aiohttp", "ftplib", "smtplib", "ssl"}
PY_EXEC_MODULES = {"subprocess", "pty", "ctypes"}

SECRET_PATTERNS = [
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), "API secret key"),
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"), "GitHub personal access token"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key ID"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Private key literal"),
]

# Mandatory expiring waiver syntax in real comments (requires ERR_ code + ISO date)
WAIVER_RE = re.compile(r"(?:^|\s)(?:#|//)\s*wld:allow\s+(ERR_[A-Z0-9_]+)(?:\s+expires:(\d{4}-\d{2}-\d{2}))?")

JS_NET_RE = re.compile(r"\b(?:fetch\s*\(|axios\b|XMLHttpRequest\b|WebSocket\b|from\s+['\"](?:https?|net|dgram|node:http)['\"]|require\s*\(\s*['\"](?:https?|net|axios|node-fetch)['\"])")
JS_EXEC_RE = re.compile(r"\b(?:child_process|execSync\s*\(|spawnSync\s*\(|execFile\s*\(|eval\s*\(|new\s+Function\s*\()")
JS_WRITE_RE = re.compile(r"\b(?:writeFileSync|writeFile|appendFileSync|rmSync|unlinkSync)\s*\(")

RS_NET_RE = re.compile(r"\b(?:std::net::|reqwest::|hyper::|TcpStream|UdpSocket)\b")
RS_EXEC_RE = re.compile(r"\b(?:std::process::Command|Command::new\s*\()")
RS_WRITE_RE = re.compile(r"\b(?:std::fs::write|fs::write|OpenOptions::new|File::create|remove_file|remove_dir_all)\b")
RS_UNSAFE_RE = re.compile(r"\bunsafe\s*(?:\{|fn\b|impl\b)")

SH_NET_RE = re.compile(r"\b(?:curl|wget|nc|netcat|ssh|scp)\b")
SH_EXEC_RE = re.compile(r"\b(?:eval|bash\s+-c|sh\s+-c)\s+")

SUPPORTED_EXTS = {".py", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".rs", ".sh"}


@dataclass
class AuditCtx:
    wid: str
    zone: str
    is_tainted: bool
    has_net: bool
    has_exec: bool
    has_fs_write: bool
    has_clock: bool
    has_unsafe: bool
    today: dt.date


def _has_cap(needs: List[str], prefixes: Tuple[str, ...]) -> bool:
    for cap in needs:
        c = cap.lower()
        for p in prefixes:
            if c.startswith(p) or f":{p}" in c or c == p.rstrip(":"):
                return True
    return False


def _check_waiver(lines: List[str], lineno: int, code: str, subject: str, today: dt.date) -> Tuple[bool, Optional[Dict[str, Any]]]:
    if not (1 <= lineno <= len(lines)):
        return False, None
    m = WAIVER_RE.search(lines[lineno - 1])
    if not m or m.group(1) != code:
        return False, None
    exp_str = m.group(2)
    if not exp_str:
        return False, diag(
            "ERR_WAIVER_NO_EXPIRY", "ERROR", subject,
            f"Waiver for '{code}' lacks mandatory expiry date (expires:YYYY-MM-DD).",
            "Add `expires:YYYY-MM-DD` (<=30 days) or eliminate the underlying violation.",
            "wld guide audit",
        )
    try:
        exp_date = dt.date.fromisoformat(exp_str)
    except ValueError:
        return False, diag("ERR_WAIVER_NO_EXPIRY", "ERROR", subject, f"Malformed waiver date '{exp_str}'.", "Use ISO date YYYY-MM-DD.")
    if today > exp_date:
        return False, diag(
            "ERR_WAIVER_EXPIRED", "ERROR", subject,
            f"Waiver for '{code}' expired on {exp_str} (today is {today.isoformat()}).",
            "Remove the temporary escape hatch and fix the root capability boundary.",
            "wld guide audit",
        )
    return True, None


def _emit_or_waive(
    findings: List[Dict[str, Any]],
    lines: List[str],
    lineno: int,
    code: str,
    sev: str,
    subject: str,
    msg: str,
    remedy: str,
    allow_waiver: bool,
    today: dt.date,
) -> None:
    if allow_waiver:
        ok, w_err = _check_waiver(lines, lineno, code, subject, today)
        if ok:
            return
        if w_err is not None:
            findings.append(w_err)
            return
    findings.append(diag(code, sev, subject, msg, remedy))


def _scan_secrets_and_waivers(ext: str, rel: str, lines: List[str], today: dt.date, findings: List[Dict[str, Any]]) -> None:
    for lineno, ln in enumerate(lines, start=1):
        for pat, label in SECRET_PATTERNS:
            if pat.search(ln):
                findings.append(diag("ERR_HARDCODED_SECRET", "ERROR", f"{rel}:{lineno}", f"Potential hardcoded secret detected ({label}).", "Inject secrets via scoped capability providers."))
        comment_part = None
        if ext in (".py", ".sh") and "#" in ln:
            if ln.lstrip().startswith("#") or not re.search(r"['\"][^'\"]*#[^'\"]*['\"]", ln):
                comment_part = ln[ln.index("#"):]
        elif ext in (".ts", ".tsx", ".js", ".mjs", ".cjs", ".rs") and "//" in ln:
            comment_part = ln[ln.index("//"):]
        if comment_part:
            m_w = WAIVER_RE.search(comment_part)
            if m_w:
                _, w_err = _check_waiver(lines, lineno, m_w.group(1), f"{rel}:{lineno}", today)
                if w_err is not None and not any(f["subject"] == w_err["subject"] and f["code"] == w_err["code"] for f in findings):
                    findings.append(w_err)


def _is_py_write_call(node: ast.Call, fname: Optional[str], attr_chain: Optional[str]) -> bool:
    if fname == "open":
        if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
            if any(c in node.args[1].value for c in "wax+"):
                return True
        for kw in node.keywords:
            if kw.arg == "mode" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                if any(c in kw.value.value for c in "wax+"):
                    return True
    if attr_chain and (attr_chain.endswith(".write_text") or attr_chain.endswith(".write_bytes") or attr_chain == "shutil.rmtree"):
        return True
    return False


def _audit_py_import(node: ast.AST, rel: str, lines: List[str], ctx: AuditCtx, findings: List[Dict[str, Any]]) -> None:
    lineno = getattr(node, "lineno", 1)
    subj = f"{rel}:{lineno}"
    if isinstance(node, ast.Import):
        mods = [a.name.split(".")[0] for a in node.names]
    elif isinstance(node, ast.ImportFrom) and node.module:
        mods = [node.module.split(".")[0]]
    else:
        return
    for mod in mods:
        if mod in PY_NET_MODULES and not ctx.has_net:
            _emit_or_waive(findings, lines, lineno, "ERR_UNDECLARED_NETWORK_EFFECT", "ERROR", subj, f"Imports network module '{mod}' without http:/net:/gateway: capability.", "Declare capability in needs[] + provide.test.", True, ctx.today)
        if mod in PY_EXEC_MODULES:
            if ctx.is_tainted:
                findings.append(diag("ERR_TAINT_EXEC_VIOLATION", "ERROR", subj, f"Zero-Trust violation: tainted World '{ctx.wid}' imports '{mod}'.", "Remove process/FFI execution from tainted World."))
            elif not ctx.has_exec:
                _emit_or_waive(findings, lines, lineno, "ERR_UNDECLARED_EXEC_EFFECT", "ERROR", subj, f"Imports '{mod}' without exec:/proc: capability.", "Declare exec capability or remove.", True, ctx.today)


def _audit_py_call(node: ast.Call, rel: str, lines: List[str], ctx: AuditCtx, findings: List[Dict[str, Any]]) -> None:
    lineno = getattr(node, "lineno", 1)
    subj = f"{rel}:{lineno}"
    func = node.func
    fname = func.id if isinstance(func, ast.Name) else None
    attr_chain = (f"{func.value.id}.{func.attr}" if isinstance(func.value, ast.Name) else f"*.{func.attr}") if isinstance(func, ast.Attribute) else None

    if fname in ("eval", "exec", "__import__"):
        if ctx.is_tainted:
            findings.append(diag("ERR_TAINT_EXEC_VIOLATION", "ERROR", subj, f"Tainted World calls dynamic '{fname}()'.", "Remove dynamic code execution."))
        else:
            _emit_or_waive(findings, lines, lineno, "ERR_DYNAMIC_EXEC", "ERROR", subj, f"Dynamic '{fname}()' without expiring waiver.", "Use safe parser or add an expiring wld:allow comment for ERR_DYNAMIC_EXEC (with expires:YYYY-MM-DD).", True, ctx.today)

    if attr_chain in ("os.system", "os.popen"):
        if ctx.is_tainted:
            findings.append(diag("ERR_TAINT_EXEC_VIOLATION", "ERROR", subj, f"Tainted World calls '{attr_chain}'.", "Remove shell execution."))
        elif not ctx.has_exec:
            _emit_or_waive(findings, lines, lineno, "ERR_UNDECLARED_EXEC_EFFECT", "ERROR", subj, f"Undeclared shell call '{attr_chain}'.", "Declare exec capability.", True, ctx.today)

    if _is_py_write_call(node, fname, attr_chain):
        if ctx.is_tainted:
            findings.append(diag("ERR_TAINT_WRITE_VIOLATION", "ERROR", subj, f"Tainted World '{ctx.wid}' attempts filesystem write.", "Tainted Worlds are strictly read-only."))
        elif not ctx.has_fs_write:
            _emit_or_waive(findings, lines, lineno, "ERR_UNDECLARED_FS_WRITE", "ERROR", subj, "Filesystem write without fs:write / fs:readwrite capability.", "Inject storage provider or declare fs:write.", True, ctx.today)

    if attr_chain in ("time.time", "datetime.now", "dt.now") and not ctx.has_clock:
        _emit_or_waive(findings, lines, lineno, "ERR_UNDECLARED_CLOCK_EFFECT", "ERROR" if ctx.zone == "A" else "WARN", subj, f"Ambient clock '{attr_chain}' without clock: capability.", "Inject clock provider for deterministic tests.", True, ctx.today)


def _audit_python_file(rel: str, raw: str, lines: List[str], ctx: AuditCtx, findings: List[Dict[str, Any]]) -> Tuple[int, int]:
    try:
        tree = ast.parse(raw, filename=rel)
    except SyntaxError as exc:
        findings.append(diag("ERR_SYNTAX_ERROR", "ERROR", rel, f"Python syntax error: {exc}", "Fix syntax error."))
        return 0, 0
    fn_count = 0
    max_comp = 0
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn_count += 1
            comp = 1 + sum(1 for ch in ast.walk(node) if isinstance(ch, (ast.If, ast.For, ast.While, ast.ExceptHandler, ast.With, ast.BoolOp, ast.IfExp)))
            if comp > max_comp:
                max_comp = comp
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            _audit_py_import(node, rel, lines, ctx, findings)
        elif isinstance(node, ast.Call):
            _audit_py_call(node, rel, lines, ctx, findings)
    return fn_count, max_comp


def _audit_js_ts_file(rel: str, lines: List[str], ctx: AuditCtx, findings: List[Dict[str, Any]]) -> None:
    for lineno, ln in enumerate(lines, start=1):
        if ln.strip().startswith("//"):
            continue
        subj = f"{rel}:{lineno}"
        if JS_NET_RE.search(ln) and not ctx.has_net:
            _emit_or_waive(findings, lines, lineno, "ERR_UNDECLARED_NETWORK_EFFECT", "ERROR", subj, "JS/TS network access without http:/net:/gateway: capability.", "Declare capability in needs[].", True, ctx.today)
        if JS_EXEC_RE.search(ln):
            if ctx.is_tainted:
                findings.append(diag("ERR_TAINT_EXEC_VIOLATION", "ERROR", subj, "Tainted JS/TS World attempts process/dynamic execution.", "Remove exec/eval from tainted boundary."))
            elif not ctx.has_exec:
                _emit_or_waive(findings, lines, lineno, "ERR_UNDECLARED_EXEC_EFFECT", "ERROR", subj, "JS/TS process/eval without exec: capability.", "Declare exec capability or remove.", True, ctx.today)
        if JS_WRITE_RE.search(ln):
            if ctx.is_tainted:
                findings.append(diag("ERR_TAINT_WRITE_VIOLATION", "ERROR", subj, "Tainted JS/TS World attempts filesystem write.", "Keep tainted Worlds read-only."))
            elif not ctx.has_fs_write:
                _emit_or_waive(findings, lines, lineno, "ERR_UNDECLARED_FS_WRITE", "ERROR", subj, "JS/TS filesystem write without fs:write capability.", "Declare fs:write capability.", True, ctx.today)


def _audit_rust_file(rel: str, lines: List[str], ctx: AuditCtx, findings: List[Dict[str, Any]]) -> int:
    fn_count = 0
    for lineno, ln in enumerate(lines, start=1):
        if ln.strip().startswith("//"):
            continue
        subj = f"{rel}:{lineno}"
        if re.search(r"\bfn\s+[a-zA-Z0-9_]+\s*\(", ln):
            fn_count += 1
        if RS_UNSAFE_RE.search(ln) and not ctx.has_unsafe:
            _emit_or_waive(findings, lines, lineno, "ERR_UNDECLARED_UNSAFE_RUST", "ERROR", subj, "Rust `unsafe` block/fn without unsafe:/ffi: capability in needs[].", "Eliminate unsafe Rust or declare explicit unsafe:/ffi: capability.", True, ctx.today)
        if RS_NET_RE.search(ln) and not ctx.has_net:
            _emit_or_waive(findings, lines, lineno, "ERR_UNDECLARED_NETWORK_EFFECT", "ERROR", subj, "Rust network API used without http:/net: capability.", "Declare network capability.", True, ctx.today)
        if RS_EXEC_RE.search(ln):
            if ctx.is_tainted:
                findings.append(diag("ERR_TAINT_EXEC_VIOLATION", "ERROR", subj, "Tainted Rust World spawns subprocess.", "Remove Command::new from tainted World."))
            elif not ctx.has_exec:
                _emit_or_waive(findings, lines, lineno, "ERR_UNDECLARED_EXEC_EFFECT", "ERROR", subj, "Rust subprocess without exec: capability.", "Declare exec capability.", True, ctx.today)
        if RS_WRITE_RE.search(ln):
            if ctx.is_tainted:
                findings.append(diag("ERR_TAINT_WRITE_VIOLATION", "ERROR", subj, "Tainted Rust World writes filesystem.", "Keep tainted World read-only."))
            elif not ctx.has_fs_write:
                _emit_or_waive(findings, lines, lineno, "ERR_UNDECLARED_FS_WRITE", "ERROR", subj, "Rust filesystem write without fs:write capability.", "Declare fs:write capability.", True, ctx.today)
    return fn_count


def _audit_shell_file(rel: str, lines: List[str], ctx: AuditCtx, findings: List[Dict[str, Any]]) -> None:
    for lineno, ln in enumerate(lines, start=1):
        if ln.strip().startswith("#"):
            continue
        subj = f"{rel}:{lineno}"
        if SH_NET_RE.search(ln) and not ctx.has_net:
            _emit_or_waive(findings, lines, lineno, "ERR_UNDECLARED_NETWORK_EFFECT", "ERROR", subj, "Shell script invokes network CLI without http:/net: capability.", "Declare network capability.", True, ctx.today)
        if SH_EXEC_RE.search(ln) and ctx.is_tainted:
            findings.append(diag("ERR_TAINT_EXEC_VIOLATION", "ERROR", subj, "Tainted shell script executes dynamic eval/subshell.", "Remove dynamic shell execution."))


def _collect_source_files(src_paths: List[Path]) -> List[Path]:
    files: List[Path] = []
    for sp in src_paths:
        if sp.is_file() and sp.suffix in SUPPORTED_EXTS:
            files.append(sp)
        elif sp.is_dir():
            for f in sorted(sp.rglob("*")):
                if f.is_file() and f.suffix in SUPPORTED_EXTS and "__pycache__" not in f.parts and "target" not in f.parts:
                    files.append(f)
    return files


def audit_world_source(root: Path, wid: str, worlds: Dict[str, Dict[str, Any]], archetypes: Dict[str, Dict[str, Any]], today: Optional[dt.date] = None) -> Dict[str, Any]:
    winfo = worlds[wid]
    wdata = winfo["data"]
    eff = resolve_effective_world(wid, worlds, archetypes)
    needs: List[str] = wdata.get("needs", [])
    ctx = AuditCtx(
        wid=wid,
        zone=wdata.get("zone", "B"),
        is_tainted=bool(eff["tainted_input"]),
        has_net=_has_cap(needs, ("http:", "net:", "gateway:")),
        has_exec=_has_cap(needs, ("exec:", "proc:", "fs:readwrite")),
        has_fs_write=_has_cap(needs, ("fs:write", "fs:readwrite", "db:write")),
        has_clock=_has_cap(needs, ("clock:",)),
        has_unsafe=_has_cap(needs, ("unsafe:", "ffi:")),
        today=today or dt.datetime.now(dt.timezone.utc).date(),
    )

    files = _collect_source_files(resolve_src_paths(root, winfo))
    findings: List[Dict[str, Any]] = []
    total_loc = 0
    total_functions = 0
    max_complexity = 0
    languages: Dict[str, int] = {}

    for pf in files:
        ext = pf.suffix
        languages[ext] = languages.get(ext, 0) + 1
        rel = str(pf.relative_to(root)).replace("\\", "/")
        raw = pf.read_text(encoding="utf-8", errors="replace")
        lines = raw.splitlines()
        total_loc += sum(1 for ln in lines if ln.strip() and not ln.strip().startswith(("#", "//")))
        _scan_secrets_and_waivers(ext, rel, lines, ctx.today, findings)

        if ext == ".py":
            fns, comp = _audit_python_file(rel, raw, lines, ctx, findings)
            total_functions += fns
            max_complexity = max(max_complexity, comp)
        elif ext in (".ts", ".tsx", ".js", ".mjs", ".cjs"):
            _audit_js_ts_file(rel, lines, ctx, findings)
        elif ext == ".rs":
            total_functions += _audit_rust_file(rel, lines, ctx, findings)
        elif ext == ".sh":
            _audit_shell_file(rel, lines, ctx, findings)

    err_count = sum(1 for f in findings if f["severity"] == "ERROR")
    return {
        "ok": err_count == 0,
        "world_id": wid,
        "files_scanned": len(files),
        "languages": languages,
        "loc": total_loc,
        "functions": total_functions,
        "max_cyclomatic_complexity": max_complexity,
        "errors": err_count,
        "warnings": sum(1 for f in findings if f["severity"] == "WARN"),
        "findings": findings,
    }


def run_audit(root: Path, target_world: Optional[str] = None, today: Optional[dt.date] = None) -> Dict[str, Any]:
    worlds = discover_worlds(root)
    archetypes = discover_archetypes(root)
    targets = [target_world] if target_world else sorted(worlds.keys())
    reports: Dict[str, Any] = {}
    total_errors = 0
    for wid in targets:
        if wid not in worlds:
            continue
        rep = audit_world_source(root, wid, worlds, archetypes, today=today)
        reports[wid] = rep
        total_errors += rep["errors"]
    return {"ok": total_errors == 0, "worlds_audited": len(reports), "total_errors": total_errors, "reports": reports}
