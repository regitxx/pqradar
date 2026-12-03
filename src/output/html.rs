use crate::model::ScanReport;
use crate::output::cbom::render_cyclonedx_cbom;
use crate::util::html_escape;

/// Render a zero-dependency, self-contained interactive HTML PQC security dashboard.
/// Includes live Mosca's Theorem HNDL sliders, search/filterable findings, migration code diffs,
/// and one-click CycloneDX 1.6 CBOM JSON download.
pub fn render_html_dashboard(report: &ScanReport) -> String {
    let report_json = serde_json::to_string(report)
        .unwrap_or_else(|_| "{}".to_string())
        .replace("</", "<\\/");
    let cbom_json = serde_json::to_string_pretty(&render_cyclonedx_cbom(report))
        .unwrap_or_else(|_| "{}".to_string())
        .replace("</", "<\\/");

    let s = &report.summary;
    let grade_class = match s.grade.as_str() {
        "A+" | "A" => "grade-good",
        "B" | "C" => "grade-warn",
        _ => "grade-bad",
    };

    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>PQC Radar — {target_esc}</title>
<style>
  :root {{
    --bg: #0b1020;
    --panel: #121a30;
    --panel-2: #17213c;
    --border: #253358;
    --text: #e6edf7;
    --muted: #93a4c3;
    --accent: #38bdf8;
    --good: #22c55e;
    --warn: #f59e0b;
    --bad: #ef4444;
    --purple: #a78bfa;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
    background: radial-gradient(circle at top right, #162447, var(--bg) 55%);
    color: var(--text);
    line-height: 1.5;
  }}
  .wrap {{ max-width: 1280px; margin: 0 auto; padding: 28px 20px 64px; }}
  header {{
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 20px; margin-bottom: 24px;
  }}
  .brand h1 {{ margin: 0; font-size: 24px; letter-spacing: 0.4px; }}
  .brand .sub {{ color: var(--muted); font-size: 13px; margin-top: 4px; }}
  .actions {{ display: flex; gap: 10px; flex-wrap: wrap; }}
  button.btn {{
    background: var(--panel-2); color: var(--text); border: 1px solid var(--border);
    padding: 9px 14px; border-radius: 8px; cursor: pointer; font-weight: 600; font-size: 13px;
  }}
  button.btn:hover {{ border-color: var(--accent); color: var(--accent); }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; margin-bottom: 22px; }}
  .card {{
    background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 18px;
  }}
  .card .label {{ font-size: 12px; text-transform: uppercase; letter-spacing: 0.7px; color: var(--muted); }}
  .card .big {{ font-size: 32px; font-weight: 800; margin-top: 6px; }}
  .card .meta {{ font-size: 12px; color: var(--muted); margin-top: 6px; }}
  .grade-good {{ color: var(--good); }}
  .grade-warn {{ color: var(--warn); }}
  .grade-bad {{ color: var(--bad); }}
  .section-title {{ font-size: 16px; font-weight: 700; margin: 26px 0 12px; display: flex; align-items: center; gap: 8px; }}
  .mosca-box {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 16px; align-items: center;
  }}
  .slider-group label {{ display: flex; justify-content: space-between; font-size: 13px; color: var(--muted); margin-bottom: 6px; }}
  .slider-group input[type=range] {{ width: 100%; accent-color: var(--accent); }}
  .verdict {{
    margin-top: 14px; padding: 12px 14px; border-radius: 8px; font-size: 13px; font-weight: 600;
    border: 1px solid var(--border); background: var(--panel-2);
  }}
  .verdict.overdue {{ border-color: rgba(239,68,68,0.5); color: #fca5a5; }}
  .verdict.ok {{ border-color: rgba(34,197,94,0.45); color: #86efac; }}
  .bars {{ display: grid; gap: 8px; }}
  .bar-row {{ display: grid; grid-template-columns: 160px 1fr 48px; align-items: center; gap: 10px; font-size: 13px; }}
  .bar-track {{ background: #0c1326; border-radius: 999px; height: 10px; overflow: hidden; border: 1px solid var(--border); }}
  .bar-fill {{ height: 100%; background: linear-gradient(90deg, var(--accent), var(--purple)); }}
  .toolbar {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 12px; }}
  .toolbar input, .toolbar select {{
    background: var(--panel); color: var(--text); border: 1px solid var(--border);
    padding: 8px 12px; border-radius: 8px; font-size: 13px;
  }}
  .toolbar input {{ flex: 1; min-width: 220px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 600; font-size: 11px; text-transform: uppercase; letter-spacing: 0.6px; }}
  tr:hover td {{ background: rgba(56,189,248,0.04); }}
  .pill {{
    display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700;
  }}
  .sev-critical {{ background: rgba(239,68,68,0.2); color: #fca5a5; }}
  .sev-high {{ background: rgba(249,115,22,0.2); color: #fdba74; }}
  .sev-medium {{ background: rgba(245,158,11,0.2); color: #fcd34d; }}
  .sev-low {{ background: rgba(56,189,248,0.2); color: #7dd3fc; }}
  .sev-info {{ background: rgba(34,197,94,0.2); color: #86efac; }}
  .tag {{ display: inline-block; margin-left: 4px; padding: 1px 6px; border-radius: 4px; font-size: 10px; background: rgba(167,139,250,0.2); color: #ddd6fe; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, monospace; font-size: 12px; }}
  .recipes {{ display: grid; gap: 14px; }}
  .recipe-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-top: 10px; }}
  @media (max-width: 820px) {{ .recipe-grid {{ grid-template-columns: 1fr; }} }}
  pre {{
    margin: 6px 0 0; padding: 12px; border-radius: 8px; background: #090e1c;
    border: 1px solid var(--border); overflow-x: auto; font-size: 12px;
  }}
  .before-lbl {{ color: #fca5a5; font-size: 11px; font-weight: 700; text-transform: uppercase; }}
  .after-lbl {{ color: #86efac; font-size: 11px; font-weight: 700; text-transform: uppercase; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <h1>PQC Radar <span style="color:var(--accent);font-weight:500;">v{version}</span></h1>
      <div class="sub">Target: <code>{target_esc}</code> &bull; Mandate: {mandate} &bull; {files_scanned} files scanned in {duration_ms} ms &bull; {generated}</div>
    </div>
    <div class="actions">
      <button class="btn" onclick="downloadCbom()">Download CycloneDX 1.6 CBOM</button>
      <button class="btn" onclick="downloadReportJson()">Download Full JSON</button>
    </div>
  </header>

  <section class="grid">
    <div class="card">
      <div class="label">PQC Readiness Grade</div>
      <div class="big {grade_class}">{grade} <span style="font-size:18px;font-weight:600;color:var(--muted)">{score}/100</span></div>
      <div class="meta">{vuln} vulnerable &bull; {safe} quantum-safe ({total} total)</div>
    </div>
    <div class="card">
      <div class="label">HNDL Exposure Risk</div>
      <div class="big" style="color:{hndl_color}">{hndl}/100</div>
      <div class="meta">{hndl_count} confidentiality / KEX asset(s) exposed</div>
    </div>
    <div class="card">
      <div class="label">Crypto-Agility &amp; Lattice Hedge</div>
      <div class="big" style="color:var(--purple)">{agility}/100</div>
      <div class="meta">{lattice_safe} lattice PQC &bull; {hash_safe} hash/sym safe</div>
    </div>
    <div class="card">
      <div class="label">Mandate Violations</div>
      <div class="big" style="color:{viol_color}">{violations}</div>
      <div class="meta">CRIT:{crit} HIGH:{high} MED:{med} LOW:{low}</div>
    </div>
  </section>

  <div class="section-title">Interactive Mosca's Theorem HNDL Calculator (X + Y &gt; Z)</div>
  <section class="card">
    <div class="mosca-box">
      <div class="slider-group">
        <label><span>Data Shelf-Life (X)</span><strong><span id="mx-val">{mx}</span> yrs</strong></label>
        <input id="mx" type="range" min="1" max="25" value="{mx}" oninput="updateMosca()" />
      </div>
      <div class="slider-group">
        <label><span>Migration Time (Y)</span><strong><span id="my-val">{my}</span> yrs</strong></label>
        <input id="my" type="range" min="1" max="10" value="{my}" oninput="updateMosca()" />
      </div>
      <div class="slider-group">
        <label><span>Quantum / AI Threat Horizon (Z)</span><strong><span id="mz-val">{mz}</span> yrs</strong></label>
        <input id="mz" type="range" min="1" max="15" value="{mz}" oninput="updateMosca()" />
      </div>
    </div>
    <div id="mosca-verdict" class="verdict"></div>
  </section>

  <div class="section-title">Cryptographic Algorithm Distribution</div>
  <section class="card">
    <div id="algo-bars" class="bars"></div>
  </section>

  <div class="section-title">Findings Explorer</div>
  <section class="card">
    <div class="toolbar">
      <input id="q" type="text" placeholder="Filter by file, algorithm, context, OID, or rule ID..." oninput="renderFindings()" />
      <select id="sev" onchange="renderFindings()">
        <option value="all">All Severities</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
        <option value="info">Info (Quantum-Safe)</option>
      </select>
      <select id="hndlOnly" onchange="renderFindings()">
        <option value="all">All Assets</option>
        <option value="hndl">HNDL-Exposed Only</option>
        <option value="vuln">Vulnerable Only</option>
        <option value="safe">Quantum-Safe Only</option>
      </select>
    </div>
    <div style="overflow-x:auto;">
      <table>
        <thead>
          <tr><th>Severity</th><th>Algorithm</th><th>Impact</th><th>Location</th><th>Context &amp; Replacement</th></tr>
        </thead>
        <tbody id="findings-body"></tbody>
      </table>
    </div>
  </section>

  <div class="section-title">Prioritized Migration Playbook</div>
  <section id="recipes" class="recipes"></section>
</div>

<script>
const REPORT = {report_json};
const CBOM = {cbom_json};

function esc(s) {{
  return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}}

function updateMosca() {{
  const x = Number(document.getElementById('mx').value);
  const y = Number(document.getElementById('my').value);
  const z = Number(document.getElementById('mz').value);
  document.getElementById('mx-val').textContent = x;
  document.getElementById('my-val').textContent = y;
  document.getElementById('mz-val').textContent = z;
  const hndlCount = REPORT.summary.hndl_exposed_count;
  const margin = z - (x + y);
  const box = document.getElementById('mosca-verdict');
  if (hndlCount === 0) {{
    box.className = 'verdict ok';
    box.textContent = 'No active HNDL-exposed confidentiality assets detected in this scan.';
  }} else if (margin < 0) {{
    box.className = 'verdict overdue';
    box.textContent = `OVERDUE BY ${{-margin}} YEAR(S) (X+Y=${{x+y}} > Z=${{z}}): ${{hndlCount}} HNDL-exposed asset(s) protect data whose confidentiality outlives the threat horizon. Deploy hybrid ML-KEM immediately.`;
  }} else {{
    box.className = 'verdict ok';
    box.textContent = `Margin: +${{margin}} year(s) (X+Y=${{x+y}} <= Z=${{z}}). Begin structured migration ahead of NIST IR 8547 (2030) and CNSA 2.0 milestones.`;
  }}
}}

function renderBars() {{
  const entries = Object.entries(REPORT.summary.by_algorithm || {{}}).sort((a,b) => b[1] - a[1]);
  const max = entries.length ? entries[0][1] : 1;
  const el = document.getElementById('algo-bars');
  el.innerHTML = entries.map(([alg, count]) => `
    <div class="bar-row">
      <div><code>${{esc(alg)}}</code></div>
      <div class="bar-track"><div class="bar-fill" style="width:${{Math.round(count / max * 100)}}%"></div></div>
      <div style="text-align:right;color:var(--muted)">${{count}}</div>
    </div>
  `).join('') || '<div style="color:var(--muted)">No cryptographic assets detected.</div>';
}}

function renderFindings() {{
  const q = document.getElementById('q').value.toLowerCase();
  const sev = document.getElementById('sev').value;
  const mode = document.getElementById('hndlOnly').value;
  const rows = REPORT.findings.filter(f => {{
    if (sev !== 'all' && f.severity !== sev) return false;
    if (mode === 'hndl' && !f.hndl_exposed) return false;
    const isSafe = f.impact === 'quantum_safe_lattice' || f.impact === 'quantum_safe_hash_or_symmetric';
    if (mode === 'vuln' && isSafe) return false;
    if (mode === 'safe' && !isSafe) return false;
    if (q) {{
      const hay = `${{f.file_path}} ${{f.algorithm}} ${{f.symbol_or_context}} ${{f.rule_id}} ${{f.oid || ''}}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }}
    return true;
  }});

  document.getElementById('findings-body').innerHTML = rows.map(f => `
    <tr>
      <td><span class="pill sev-${{f.severity}}">${{esc(f.severity.toUpperCase())}}</span></td>
      <td><strong>${{esc(f.algorithm)}}</strong>${{f.key_bits ? `-${{f.key_bits}}` : ''}}
        ${{f.hndl_exposed ? '<span class="tag">HNDL</span>' : ''}}
        ${{f.in_test_code ? '<span class="tag">TEST</span>' : ''}}
      </td>
      <td><code>${{esc(f.impact)}}</code></td>
      <td><code>${{esc(f.file_path)}}${{f.line ? `:${{f.line}}` : ''}}</code></td>
      <td>
        <div>${{esc(f.symbol_or_context)}}</div>
        <div style="color:var(--muted);font-size:12px;margin-top:4px;">&rarr; ${{esc(f.recommended_replacement)}}</div>
        <div style="color:#c4b5fd;font-size:11px;margin-top:2px;">Hash fallback: ${{esc(f.hash_fallback_option)}}</div>
      </td>
    </tr>
  `).join('') || '<tr><td colspan="5" style="color:var(--muted);text-align:center;">No findings match current filter.</td></tr>';
}}

function renderRecipes() {{
  const el = document.getElementById('recipes');
  el.innerHTML = (REPORT.migration_plan || []).map(r => `
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;">
        <div><strong>[${{esc(r.id)}}] ${{esc(r.title)}}</strong></div>
        <span class="pill sev-${{r.priority}}">${{esc(r.priority.toUpperCase())}} &bull; ${{r.affected_count}} finding(s)</span>
      </div>
      <div class="meta" style="margin-top:6px;">
        <strong>Target:</strong> ${{esc(r.target_standard)}} &nbsp;|&nbsp; <strong>Hash-Based Fallback:</strong> ${{esc(r.hash_based_fallback)}}
      </div>
      <div style="font-size:13px;color:var(--muted);margin-top:6px;">${{esc(r.rationale)}}</div>
      <div class="recipe-grid">
        <div>
          <div class="before-lbl">Before (Vulnerable)</div>
          <pre><code>${{esc(r.before_snippet)}}</code></pre>
        </div>
        <div>
          <div class="after-lbl">After (NIST PQC / Crypto-Agile)</div>
          <pre><code>${{esc(r.after_snippet)}}</code></pre>
        </div>
      </div>
    </div>
  `).join('') || '<div class="card" style="color:var(--good)">No migration recipes required — target is quantum-ready!</div>';
}}

function downloadJson(obj, filename) {{
  const blob = new Blob([JSON.stringify(obj, null, 2)], {{ type: 'application/json' }});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
}}
function downloadCbom() {{ downloadJson(CBOM, 'pqradar-cbom-1.6.json'); }}
function downloadReportJson() {{ downloadJson(REPORT, 'pqradar-report.json'); }}

updateMosca();
renderBars();
renderFindings();
renderRecipes();
</script>
</body>
</html>
"##,
        version = html_escape(&report.tool_version),
        target_esc = html_escape(&report.target),
        mandate = html_escape(s.mandate.display_name()),
        files_scanned = report.files_scanned,
        duration_ms = report.scan_duration_ms,
        generated = html_escape(&report.generated_at_utc),
        grade_class = grade_class,
        grade = html_escape(&s.grade),
        score = s.readiness_score,
        vuln = s.vulnerable_assets,
        safe = s.quantum_safe_assets,
        total = s.total_assets,
        hndl = s.hndl_risk_score,
        hndl_color = if s.hndl_risk_score >= 60 {
            "var(--bad)"
        } else if s.hndl_risk_score >= 25 {
            "var(--warn)"
        } else {
            "var(--good)"
        },
        hndl_count = s.hndl_exposed_count,
        agility = s.crypto_agility_score,
        lattice_safe = s.lattice_safe_count,
        hash_safe = s.hash_or_symmetric_safe_count,
        violations = s.mandate_violations,
        viol_color = if s.mandate_violations > 0 {
            "var(--bad)"
        } else {
            "var(--good)"
        },
        crit = s.critical_count,
        high = s.high_count,
        med = s.medium_count,
        low = s.low_count,
        mx = s.mosca.shelf_life_years,
        my = s.mosca.migration_years,
        mz = s.mosca.threat_horizon_years,
        report_json = report_json,
        cbom_json = cbom_json,
    )
}
