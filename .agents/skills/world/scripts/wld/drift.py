"""Automated Skill, CLI Verb, Diagnostic Code & Doc Freshness Drift Checker (`wld drift`).
Pins `.agents/skills/world/SKILL.md` and `guides/` directly against live `wld/*.py` code
so agent instructions can never silently rot."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Set

from .core import diag, discover_worlds

SUBPARSER_RE = re.compile(r'sub\.add_parser\(\s*["\']([a-z0-9_-]+)["\']')
ERR_CODE_RE = re.compile(r'["\'](ERR_[A-Z0-9_]+)["\']')
BRITTLE_LINE_REF_RE = re.compile(r'\b[A-Za-z0-9_/-]+\.(?:py|rs|ts|js|json):\d+\b')


def extract_live_cli_verbs(wld_pkg_dir: Path) -> Set[str]:
    cli_py = wld_pkg_dir / "cli.py"
    if not cli_py.exists():
        return set()
    return set(SUBPARSER_RE.findall(cli_py.read_text(encoding="utf-8")))


def extract_live_error_codes(wld_pkg_dir: Path) -> Set[str]:
    codes: Set[str] = set()
    for pyf in sorted(wld_pkg_dir.glob("*.py")):
        codes.update(ERR_CODE_RE.findall(pyf.read_text(encoding="utf-8")))
    return codes


def run_drift_check(root: Path) -> Dict[str, Any]:
    wld_pkg_dir = Path(__file__).resolve().parent
    skill_dir = root / ".agents" / "skills" / "world"
    skill_md = skill_dir / "SKILL.md"
    guides_dir = skill_dir / "guides"

    issues: List[Dict[str, Any]] = []
    live_verbs = extract_live_cli_verbs(wld_pkg_dir)
    live_codes = extract_live_error_codes(wld_pkg_dir)

    if not skill_md.exists():
        issues.append(diag("ERR_SKILL_DRIFT", "ERROR", "SKILL.md", "Missing .agents/skills/world/SKILL.md.", "Restore SKILL.md."))
        return {"ok": False, "errors": len(issues), "live_verbs": sorted(live_verbs), "live_error_codes": sorted(live_codes), "issues": issues}

    skill_text = skill_md.read_text(encoding="utf-8")
    all_guides_text = "\n".join(p.read_text(encoding="utf-8") for p in sorted(guides_dir.glob("*.md"))) if guides_dir.exists() else ""
    combined_docs = skill_text + "\n" + all_guides_text

    # 1. Every live CLI verb MUST appear in SKILL.md
    missing_verbs = sorted(v for v in live_verbs if not re.search(rf"\bwld\s+{re.escape(v)}\b|\b{re.escape(v)}\b", skill_text))
    for v in missing_verbs:
        issues.append(diag(
            "ERR_SKILL_VERB_DRIFT", "ERROR", f"SKILL.md:{v}",
            f"Live CLI verb `wld {v}` is not documented in .agents/skills/world/SKILL.md.",
            f"Document `wld {v}` in SKILL.md in the same commit as the CLI change.",
        ))

    # 2. Every live ERR_* diagnostic code MUST be documented in SKILL.md or guides/*.md
    missing_codes = sorted(c for c in live_codes if c not in combined_docs)
    for c in missing_codes:
        issues.append(diag(
            "ERR_DIAGNOSTIC_DOC_DRIFT", "ERROR", f"guides/diagnostics.md:{c}",
            f"Live diagnostic code `{c}` is undocumented in SKILL.md or guides/.",
            f"Add `{c}` to .agents/skills/world/guides/diagnostics.md.",
        ))

    # 3. Every guide listed in guides/*.md should be referenced in SKILL.md
    if guides_dir.exists():
        for gp in sorted(guides_dir.glob("*.md")):
            if gp.stem not in skill_text:
                issues.append(diag(
                    "ERR_GUIDE_INDEX_DRIFT", "ERROR", f"SKILL.md:{gp.stem}",
                    f"Offline guide '{gp.stem}' exists in guides/ but is not indexed in SKILL.md.",
                    f"Add '{gp.stem}' to the `wld guide` index line in SKILL.md.",
                ))

    # 4. Zero brittle `file.ext:line` references in AGENTS.md or SKILL.md files
    doc_files: List[Path] = []
    for wid, info in discover_worlds(root).items():
        am = info["path"] / "AGENTS.md"
        if am.exists():
            doc_files.append(am)
    for sp in sorted((root / ".agents" / "skills").glob("*/SKILL.md")):
        doc_files.append(sp)

    for df in doc_files:
        rel = str(df.relative_to(root)).replace("\\", "/")
        for m in BRITTLE_LINE_REF_RE.finditer(df.read_text(encoding="utf-8")):
            issues.append(diag(
                "ERR_BRITTLE_LINE_REF", "ERROR", rel,
                f"Brittle file:line reference '{m.group(0)}' in '{rel}'.",
                "Reference stable symbol/world names instead of line numbers that rot on edit.",
            ))

    return {
        "ok": len(issues) == 0,
        "errors": len(issues),
        "live_verbs_count": len(live_verbs),
        "live_error_codes_count": len(live_codes),
        "missing_verbs": missing_verbs,
        "missing_error_codes": missing_codes,
        "issues": issues,
    }
