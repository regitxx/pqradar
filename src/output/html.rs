use crate::model::ScanReport;
use crate::output::cbom::render_cyclonedx_cbom;
use crate::util::html_escape;

/// Render a clean, minimal, light-editorial offline HTML report (zero external dependencies).
pub fn render_html_dashboard(report: &ScanReport) -> String {
    let report_json = serde_json::to_string(report)
        .unwrap_or_else(|_| "{}".to_string())
        .replace("</", "<\\/");
    let cbom_json = serde_json::to_string_pretty(&render_cyclonedx_cbom(report))
        .unwrap_or_else(|_| "{}".to_string())
        .replace("</", "<\\/");

    let s = &report.summary;
    let grade_class = match s.grade.as_str() {
        "A+" | "A" => "tone-ok",
        "B" | "C" => "tone-warn",
        _ => "tone-bad",
    };

    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>PQC Radar Report — {target_esc}</title>
<style>
  :root {{
    --bg: #fafafa;
    --surface: #ffffff;
    --subtle: #f4f4f5;
    --border: #e4e4e7;
    --ink: #18181b;
    --muted: #71717a;
    --ok: #15803d;
    --ok-bg: #f0fdf4;
    --warn: #b45309;
    --warn-bg: #fffbeb;
    --bad: #b91c1c;
    --bad-bg: #fef2f2;
    --info: #1d4ed8;
    --info-bg: #eff6ff;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: var(--bg);
    color: var(--ink);
    font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Helvetica, Arial, sans-serif;
    font-size: 14px;
    line-height: 1.55;
    -webkit-font-smoothing: antialiased;
  }}
  .page {{ max-width: 1080px; margin: 0 auto; padding: 36px 24px 72px; }}
  header {{
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-end;
    gap: 16px; padding-bottom: 20px; border-bottom: 1px solid var(--border); margin-bottom: 28px;
  }}
  .title {{ margin: 0; font-size: 20px; font-weight: 600; letter-spacing: -0.02em; }}
  .title span {{ color: var(--muted); font-weight: 400; font-size: 14px; margin-left: 6px; }}
  .meta-line {{ margin-top: 4px; color: var(--muted); font-size: 13px; }}
  .actions {{ display: flex; gap: 8px; flex-wrap: wrap; }}
  button.btn {{
    background: var(--surface); color: var(--ink); border: 1px solid var(--border);
    padding: 7px 12px; border-radius: 6px; font-size: 13px; font-weight: 500; cursor: pointer;
  }}
  button.btn:hover {{ background: var(--subtle); }}
  .metrics {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 12px; margin-bottom: 28px;
  }}
  .card {{
    background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 16px 18px;
  }}
  .card-label {{ font-size: 12px; color: var(--muted); font-weight: 500; }}
  .card-value {{ font-size: 28px; font-weight: 600; letter-spacing: -0.03em; margin-top: 4px; }}
  .card-sub {{ font-size: 12px; color: var(--muted); margin-top: 4px; }}
  .tone-ok {{ color: var(--ok); }}
  .tone-warn {{ color: var(--warn); }}
  .tone-bad {{ color: var(--bad); }}
  h2 {{
    font-size: 15px; font-weight: 600; letter-spacing: -0.01em;
    margin: 28px 0 10px;
  }}
  .help {{ color: var(--muted); font-size: 13px; margin: -6px 0 12px; }}
  .mosca-grid {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 18px;
  }}
  .slider-row label {{ display: flex; justify-content: space-between; font-size: 13px; color: var(--muted); margin-bottom: 6px; }}
  .slider-row label strong {{ color: var(--ink); }}
  .slider-row input[type=range] {{ width: 100%; accent-color: var(--ink); }}
  .notice {{
    margin-top: 14px; padding: 10px 14px; border-radius: 6px; font-size: 13px;
    border: 1px solid var(--border); background: var(--subtle);
  }}
  .notice.overdue {{ background: var(--bad-bg); border-color: #fecaca; color: var(--bad); }}
  .notice.ok {{ background: var(--ok-bg); border-color: #bbf7d0; color: var(--ok); }}
  .bars {{ display: grid; gap: 8px; }}
  .bar-row {{ display: grid; grid-template-columns: 150px 1fr 40px; align-items: center; gap: 12px; font-size: 13px; }}
  .bar-track {{ height: 8px; background: var(--subtle); border-radius: 999px; overflow: hidden; }}
  .bar-fill {{ height: 100%; background: var(--ink); border-radius: 999px; }}
  .toolbar {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }}
  .toolbar input, .toolbar select {{
    background: var(--surface); color: var(--ink); border: 1px solid var(--border);
    padding: 7px 10px; border-radius: 6px; font-size: 13px;
  }}
  .toolbar input {{ flex: 1; min-width: 220px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 10px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 500; font-size: 12px; }}
  tr:last-child td {{ border-bottom: none; }}
  .badge {{
    display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 11px; font-weight: 600;
  }}
  .sev-critical {{ background: var(--bad-bg); color: var(--bad); }}
  .sev-high {{ background: #fff7ed; color: #c2410c; }}
  .sev-medium {{ background: var(--warn-bg); color: var(--warn); }}
  .sev-low {{ background: var(--info-bg); color: var(--info); }}
  .sev-info {{ background: var(--ok-bg); color: var(--ok); }}
  .tag {{
    display: inline-block; margin-left: 4px; padding: 1px 5px; border-radius: 4px;
    font-size: 10px; background: var(--subtle); color: var(--muted); border: 1px solid var(--border);
  }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, monospace; font-size: 12px; }}
  .recipes {{ display: grid; gap: 12px; }}
  .diff-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-top: 10px; }}
  @media (max-width: 780px) {{ .diff-grid {{ grid-template-columns: 1fr; }} }}
  pre {{
    margin: 4px 0 0; padding: 10px 12px; background: var(--subtle); border: 1px solid var(--border);
    border-radius: 6px; overflow-x: auto; font-size: 12px;
  }}
  .lbl {{ font-size: 11px; font-weight: 600; color: var(--muted); }}
  footer {{ margin-top: 40px; padding-top: 16px; border-top: 1px solid var(--border); font-size: 12px; color: var(--muted); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; }}
</style>
</head>
<body>
<div class="page">
  <header>
    <div>
      <h1 class="title">PQC Radar <span>v{version}</span></h1>
      <div class="meta-line">Target: <code>{target_esc}</code> &middot; {mandate} &middot; {files_scanned} files scanned in {duration_ms} ms &middot; {generated}</div>
    </div>
    <div class="actions">
      <button class="btn" onclick="downloadCbom()">Export CycloneDX 1.6 CBOM</button>
      <button class="btn" onclick="downloadReportJson()">Export JSON</button>
    </div>
  </header>

  <section class="metrics">
    <div class="card">
      <div class="card-label">Readiness Grade</div>
      <div class="card-value {grade_class}">{grade} <span style="font-size:16px;font-weight:500;color:var(--muted)">{score}/100</span></div>
      <div class="card-sub">{vuln} vulnerable &middot; {safe} quantum-safe</div>
    </div>
    <div class="card">
      <div class="card-label">Harvest-Now-Decrypt-Later Risk</div>
      <div class="card-value {hndl_class}">{hndl}/100</div>
      <div class="card-sub">{hndl_count} confidentiality / KEX asset(s)</div>
    </div>
    <div class="card">
      <div class="card-label">Crypto-Agility &amp; Hash Hedge</div>
      <div class="card-value">{agility}/100</div>
      <div class="card-sub">{lattice_safe} lattice PQC &middot; {hash_safe} hash/sym safe</div>
    </div>
    <div class="card">
      <div class="card-label">Mandate Violations</div>
      <div class="card-value {viol_class}">{violations}</div>
      <div class="card-sub">Crit {crit} &middot; High {high} &middot; Med {med} &middot; Low {low}</div>
    </div>
  </section>

  <h2>Timeline Check (Mosca's Theorem)</h2>
  <p class="help">If data shelf-life (X) + migration time (Y) is greater than the threat horizon (Z), traffic recorded today is already at risk.</p>
  <section class="card">
    <div class="mosca-grid">
      <div class="slider-row">
        <label><span>Data Shelf-Life (X)</span><strong><span id="mx-val">{mx}</span> yrs</strong></label>
        <input id="mx" type="range" min="1" max="25" value="{mx}" oninput="updateMosca()" />
      </div>
      <div class="slider-row">
        <label><span>Migration Time (Y)</span><strong><span id="my-val">{my}</span> yrs</strong></label>
        <input id="my" type="range" min="1" max="10" value="{my}" oninput="updateMosca()" />
      </div>
      <div class="slider-row">
        <label><span>Threat Horizon (Z)</span><strong><span id="mz-val">{mz}</span> yrs</strong></label>
        <input id="mz" type="range" min="1" max="15" value="{mz}" oninput="updateMosca()" />
      </div>
    </div>
    <div id="mosca-verdict" class="notice"></div>
  </section>

  <h2>Algorithms Found</h2>
  <section class="card">
    <div id="algo-bars" class="bars"></div>
  </section>

  <h2>Findings</h2>
  <section class="card">
    <div class="toolbar">
      <input id="q" type="text" placeholder="Search file, algorithm, OID, or rule..." oninput="renderFindings()" />
      <select id="sev" onchange="renderFindings()">
        <option value="all">All severities</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
        <option value="info">Safe / Info</option>
      </select>
      <select id="mode" onchange="renderFindings()">
        <option value="all">All assets</option>
        <option value="hndl">HNDL exposed</option>
        <option value="vuln">Vulnerable only</option>
        <option value="safe">Quantum-safe only</option>
      </select>
    </div>
    <div style="overflow-x:auto;">
      <table>
        <thead>
          <tr><th>Severity</th><th>Algorithm</th><th>Location</th><th>Details &amp; Fix</th></tr>
        </thead>
        <tbody id="findings-body"></tbody>
      </table>
    </div>
  </section>

  <h2>How to Migrate</h2>
  <section id="recipes" class="recipes"></section>

  <footer>
    <span>Generated locally by PQC Radar v{version} (no data uploaded)</span>
    <span>AGPL-3.0 Open Source &middot; Commercial / Enterprise licensing available</span>
  </footer>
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
    box.className = 'notice ok';
    box.textContent = 'No active Harvest-Now-Decrypt-Later confidentiality assets detected.';
  }} else if (margin < 0) {{
    box.className = 'notice overdue';
    box.textContent = `Overdue by ${{-margin}} year(s) (X + Y = ${{x+y}} > Z = ${{z}}). ${{hndlCount}} asset(s) protect data whose secrecy outlives the threat horizon. Enable hybrid ML-KEM immediately.`;
  }} else {{
    box.className = 'notice ok';
    box.textContent = `Within horizon (+${{margin}} yr margin, X + Y = ${{x+y}} <= Z = ${{z}}). Plan migration ahead of NIST IR 8547 (2030).`;
  }}
}}

function renderBars() {{
  const entries = Object.entries(REPORT.summary.by_algorithm || {{}}).sort((a,b) => b[1] - a[1]);
  const max = entries.length ? entries[0][1] : 1;
  document.getElementById('algo-bars').innerHTML = entries.map(([alg, count]) => `
    <div class="bar-row">
      <div><code>${{esc(alg)}}</code></div>
      <div class="bar-track"><div class="bar-fill" style="width:${{Math.round(count / max * 100)}}%"></div></div>
      <div style="text-align:right;color:var(--muted)">${{count}}</div>
    </div>
  `).join('') || '<div style="color:var(--muted)">No cryptographic assets found.</div>';
}}

function renderFindings() {{
  const q = document.getElementById('q').value.toLowerCase();
  const sev = document.getElementById('sev').value;
  const mode = document.getElementById('mode').value;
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
      <td><span class="badge sev-${{f.severity}}">${{esc(f.severity.toUpperCase())}}</span></td>
      <td>
        <strong>${{esc(f.algorithm)}}</strong>${{f.key_bits ? `-${{f.key_bits}}` : ''}}
        ${{f.hndl_exposed ? '<span class="tag">HNDL</span>' : ''}}
        ${{f.in_test_code ? '<span class="tag">TEST</span>' : ''}}
      </td>
      <td><code>${{esc(f.file_path)}}${{f.line ? `:${{f.line}}` : ''}}</code></td>
      <td>
        <div>${{esc(f.symbol_or_context)}}</div>
        <div style="color:var(--muted);font-size:12px;margin-top:3px;">Fix: ${{esc(f.recommended_replacement)}}</div>
      </td>
    </tr>
  `).join('') || '<tr><td colspan="4" style="color:var(--muted);text-align:center;">No findings match filter.</td></tr>';
}}

function renderRecipes() {{
  document.getElementById('recipes').innerHTML = (REPORT.migration_plan || []).map(r => `
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;">
        <strong>${{esc(r.title)}}</strong>
        <span class="badge sev-${{r.priority}}">${{r.affected_count}} finding(s)</span>
      </div>
      <div style="font-size:13px;color:var(--muted);margin-top:4px;">${{esc(r.rationale)}}</div>
      <div class="diff-grid">
        <div>
          <div class="lbl">Before</div>
          <pre><code>${{esc(r.before_snippet)}}</code></pre>
        </div>
        <div>
          <div class="lbl">After (${{esc(r.target_standard)}})</div>
          <pre><code>${{esc(r.after_snippet)}}</code></pre>
        </div>
      </div>
    </div>
  `).join('') || '<div class="card tone-ok">No migrations needed — target is quantum-ready.</div>';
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
        hndl = s.hndl_risk_score,
        hndl_class = if s.hndl_risk_score >= 60 {
            "tone-bad"
        } else if s.hndl_risk_score >= 25 {
            "tone-warn"
        } else {
            "tone-ok"
        },
        hndl_count = s.hndl_exposed_count,
        agility = s.crypto_agility_score,
        lattice_safe = s.lattice_safe_count,
        hash_safe = s.hash_or_symmetric_safe_count,
        violations = s.mandate_violations,
        viol_class = if s.mandate_violations > 0 {
            "tone-bad"
        } else {
            "tone-ok"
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
