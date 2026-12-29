"""Exposure-only Human Projection Surface (HTML).
Displays empirical law verdicts, mutation scores, OS sandbox status, frontier,
Blind A/B taste gates, and cost-per-verified-pass ledger."""
from __future__ import annotations

import html
from pathlib import Path
from typing import Any, Dict

from .core import discover_worlds, load_json, utc_now
from .evolve import run_trust_report
from .frontier import compute_frontier
from .linter import run_full_check


def generate_surface(root: Path, out_path: Path) -> Dict[str, Any]:
    worlds = discover_worlds(root)
    frontier = compute_frontier(root)
    chk = run_full_check(root, update_cache=False)
    tr_full = run_trust_report(root, with_mutation=False)
    trust = tr_full["worlds"]
    rel_path = root / "memory" / "reliability.json"
    reliability = load_json(rel_path) if rel_path.exists() else {"lanes": []}

    world_rows = []
    for wid, info in sorted(worlds.items()):
        w = info["data"]
        imp = chk["impact"].get(wid, {}).get("status", "UNKNOWN")
        archs = ", ".join(w.get("archetypes", [])) or "—"
        tr = trust.get(wid, {})
        mut = f"{tr['mutation_score']}%" if tr.get("mutation_score") is not None else "unmeasured"
        blind = "; ".join(tr.get("explicit_blind_spots", [])) or "—"
        world_rows.append(
            f"<tr><td><code>{html.escape(wid)}</code></td>"
            f"<td><span class='badge z-{html.escape(w.get('zone','B'))}'>Zone {html.escape(w.get('zone','?'))}</span></td>"
            f"<td><code>{html.escape(tr.get('laws_verdict','?'))} ({tr.get('laws_count',0)} laws)</code></td>"
            f"<td><code>{html.escape(mut)}</code></td>"
            f"<td><code>{html.escape(archs)}</code></td>"
            f"<td>{html.escape(blind)}</td>"
            f"<td><span class='badge'>{html.escape(imp)}</span></td></tr>"
        )

    bucket_cards = []
    for bname in ["READY", "ACTIVE", "REWRITE_RECOMMENDED", "STALE_NEEDS_REVERIFY", "AWAITING_JUDGE", "ESCALATED", "BLOCKED", "DONE"]:
        items = frontier["frontier"][bname]
        lis = "".join(
            f"<li><strong>{html.escape(i['task_id'])}</strong> · <code>{html.escape(i['world_id'])}</code> "
            f"({html.escape(i['mode'])}) — {html.escape(i['objective'])}</li>"
            for i in items
        ) or "<li class='muted'>None</li>"
        bucket_cards.append(f"<div class='card'><h3>{bname} ({len(items)})</h3><ul>{lis}</ul></div>")

    taste_cards = []
    for wid, info in sorted(worlds.items()):
        tg = info["data"].get("oracle", {}).get("human_taste_gate")
        if tg:
            taste_cards.append(f"""
            <div class='card'>
              <h3>Taste Gate · <code>{html.escape(wid)}</code> ({html.escape(tg.get('type','blind_ab'))})</h3>
              <p>{html.escape(tg.get('prompt', 'Compare candidates and record choice.'))}</p>
              <div class='btn-row'>
                <button onclick="recordTaste('{html.escape(wid)}','CANDIDATE_A')">Select A</button>
                <button onclick="recordTaste('{html.escape(wid)}','CANDIDATE_B')">Select B</button>
                <button class='danger' onclick="recordTaste('{html.escape(wid)}','REJECT_BOTH')">Reject Both</button>
              </div>
            </div>""")
    taste_html = "".join(taste_cards) or "<p class='muted'>No active taste gates.</p>"

    lane_rows = "".join(
        f"<tr><td>{html.escape(l['model'])}</td><td>{html.escape(l['harness'])}</td>"
        f"<td>{l['runs']}</td><td>{round(l['pass_rate']*100,1)}%</td>"
        f"<td>{l.get('tokens_per_pass') or '—'}</td><td>{l.get('cost_per_pass_usd') if l.get('cost_per_pass_usd') is not None else '—'}</td></tr>"
        for l in reliability.get("lanes", [])
    ) or "<tr><td colspan='6' class='muted'>No runs distilled yet. Run <code>wld distill</code>.</td></tr>"

    html_doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>WORLD v5 — Human Projection Surface</title>
<style>
  :root {{ --bg:#0a0c10; --card:#121620; --border:#232b3d; --text:#e8edf7; --muted:#8c98b3; --accent:#5eead4; --zA:#f59e0b; --zB:#38bdf8; --err:#f87171; }}
  body {{ font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background:var(--bg); color:var(--text); margin:0; padding:24px 32px; line-height:1.5; }}
  h1, h2, h3 {{ margin:0 0 12px 0; font-weight:600; }}
  .sub {{ color:var(--muted); margin-bottom:24px; font-size:14px; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(280px, 1fr)); gap:16px; margin-bottom:28px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; }}
  table {{ width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--border); border-radius:10px; overflow:hidden; margin-bottom:28px; }}
  th, td {{ text-align:left; padding:10px 14px; border-bottom:1px solid var(--border); font-size:14px; }}
  th {{ color:var(--muted); font-weight:500; }}
  code {{ background:#1b2233; padding:2px 6px; border-radius:4px; font-size:12px; color:var(--accent); }}
  .badge {{ padding:2px 8px; border-radius:999px; font-size:12px; background:#1b2233; }}
  .z-A {{ background:rgba(245,158,11,0.18); color:var(--zA); }}
  .z-B {{ background:rgba(56,189,248,0.18); color:var(--zB); }}
  .muted {{ color:var(--muted); }}
  ul {{ padding-left:18px; margin:0; }}
  li {{ margin-bottom:6px; font-size:14px; }}
  .btn-row {{ display:flex; gap:10px; margin-top:12px; flex-wrap:wrap; }}
  button {{ background:#1e293b; color:var(--text); border:1px solid var(--border); padding:8px 14px; border-radius:8px; cursor:pointer; font-weight:500; }}
  button:hover {{ border-color:var(--accent); }}
  button.danger:hover {{ border-color:var(--err); color:var(--err); }}
  pre {{ background:#0f131d; border:1px solid var(--border); padding:12px; border-radius:8px; overflow:auto; font-size:12px; display:none; }}
</style>
</head>
<body>
  <h1>WORLD v5 — Human Projection Surface</h1>
  <div class="sub">OS Sandbox: <code>{html.escape(tr_full['sandbox_backend'])}</code> · Generated {utc_now()} · Check: {"OK" if chk["ok"] else f"{chk['errors']} ERRORS"} ({chk["warnings"]} lint warnings)</div>

  <h2>1. Fractal Worlds & Empirical Evidence</h2>
  <table>
    <thead><tr><th>World ID</th><th>Zone</th><th>Laws</th><th>Mutation Score</th><th>Archetypes</th><th>Explicit Blind Spots</th><th>State</th></tr></thead>
    <tbody>{"".join(world_rows)}</tbody>
  </table>

  <h2>2. Frontier & Atomic Linear Obligations</h2>
  <div class="grid">{"".join(bucket_cards)}</div>

  <h2>3. Human Taste Gates</h2>
  <div class="grid">{taste_html}</div>
  <pre id="taste-out"></pre>

  <h2>4. Cost & Reliability Ledger (Model × Harness)</h2>
  <table>
    <thead><tr><th>Model</th><th>Harness</th><th>Runs</th><th>Pass Rate</th><th>Tokens/Pass</th><th>USD/Pass</th></tr></thead>
    <tbody>{lane_rows}</tbody>
  </table>

<script>
function recordTaste(worldId, choice) {{
  const rec = {{ world_id: worldId, choice: choice, status: choice === "REJECT_BOTH" ? "REJECTED" : "APPROVED", decided_at: new Date().toISOString() }};
  const el = document.getElementById("taste-out");
  el.style.display = "block";
  el.textContent = "// Append to memory/taste-decisions.json:\\n" + JSON.stringify(rec, null, 2);
}}
</script>
</body>
</html>
"""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html_doc, encoding="utf-8")
    return {"ok": True, "surface_file": str(out_path.relative_to(root))}
