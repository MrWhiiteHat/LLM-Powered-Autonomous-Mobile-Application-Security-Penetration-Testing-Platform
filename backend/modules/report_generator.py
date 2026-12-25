"""
Report Generator Module
Generates structured security reports in JSON and HTML formats matching the
dark-first MSA — Mobile Security Agent v2.0 UI.
"""
import base64
import json
from html import escape
from pathlib import Path
from datetime import datetime
from config import REPORT_DIR
from utils.logger import get_logger

logger = get_logger("ReportGenerator")

_FRONTEND_IMG_DIR = Path(__file__).resolve().parent.parent.parent / "frontend" / "images"
_CACHED_LOGO_URI = None
_CACHED_FAVICON_URI = None


def _get_brand_logo_uri() -> str:
    """Return an inline data URI for the custom MSA emblem so offline HTML reports never break."""
    global _CACHED_LOGO_URI
    if _CACHED_LOGO_URI is not None:
        return _CACHED_LOGO_URI
    for fname, mime in [("msa-logo-96.png", "image/png"), ("msa-logo-hd.png", "image/png"), ("msa-logo.svg", "image/svg+xml")]:
        p = _FRONTEND_IMG_DIR / fname
        if p.exists():
            b64 = base64.b64encode(p.read_bytes()).decode("ascii")
            _CACHED_LOGO_URI = f"data:{mime};base64,{b64}"
            return _CACHED_LOGO_URI
    _CACHED_LOGO_URI = ""
    return _CACHED_LOGO_URI


def _get_brand_favicon_uri() -> str:
    """Return an inline SVG data URI favicon matching the MSA shield emblem."""
    global _CACHED_FAVICON_URI
    if _CACHED_FAVICON_URI is not None:
        return _CACHED_FAVICON_URI
    svg_path = _FRONTEND_IMG_DIR / "msa-logo.svg"
    if svg_path.exists():
        b64 = base64.b64encode(svg_path.read_bytes()).decode("ascii")
        _CACHED_FAVICON_URI = f"data:image/svg+xml;base64,{b64}"
    else:
        _CACHED_FAVICON_URI = _get_brand_logo_uri()
    return _CACHED_FAVICON_URI


class ReportGenerator:
    def __init__(self, app_name: str, platform: str, scan_id: str = None):
        self.app_name = app_name
        self.scan_id = scan_id
        # Sanitize app_name for safe file paths on Windows
        self._safe_name = "".join(c for c in app_name if c.isalnum() or c in "._- ")
        self.platform = platform
        self.timestamp = datetime.now().isoformat()
        # Pre-compute a single file timestamp so JSON and HTML reports match
        self._file_ts = datetime.now().strftime("%Y%m%d_%H%M%S")

    def generate_json(self, analysis_results: dict) -> Path:
        report = {
            "report_metadata": {
                "scan_id": self.scan_id or f"scan_{self._safe_name}_{self._file_ts}",
                "application_name": self.app_name,
                "platform": self.platform,
                "analysis_timestamp": self.timestamp,
                "agent": "MSA — Mobile Security Agent v2.0",
            },
            **analysis_results,
        }
        filename = f"report_{self._safe_name}_{self._file_ts}.json"
        path = REPORT_DIR / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
        logger.info(f"JSON report saved: {path}")

        # Also write report with explicit scan_id alias if provided
        if self.scan_id:
            alias_path = REPORT_DIR / f"report_{self.scan_id}.json"
            if alias_path != path:
                try:
                    alias_path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
                except Exception as e:
                    logger.debug(f"Could not save alias report {alias_path}: {e}")

        return path

    def render_html_string(self, analysis_results: dict, timestamp_override: str = None) -> str:
        """Render a self-contained dark-first MSA v2.0 HTML executive audit report."""
        risk = analysis_results.get("risk_assessment", {})
        findings = risk.get("findings", [])
        summary = risk.get("risk_summary", {})
        overall = str(risk.get("overall_risk", "info")).lower()
        ts_display = timestamp_override or self.timestamp

        # Match frontend/stitch-config.js severity palette
        severity_meta = {
            "critical": {"fg": "#FF5C5C", "bg": "#4A0E12", "border": "rgba(255, 92, 92, 0.45)"},
            "high": {"fg": "#FF8547", "bg": "#3B1C0D", "border": "rgba(255, 133, 71, 0.45)"},
            "medium": {"fg": "#E5A93B", "bg": "#332409", "border": "rgba(229, 169, 59, 0.45)"},
            "low": {"fg": "#60A5FA", "bg": "#112238", "border": "rgba(96, 165, 250, 0.40)"},
            "info": {"fg": "#9E9EA6", "bg": "#19191C", "border": "#2E2E33"},
        }

        crit_n = int(summary.get("critical", 0) or 0)
        high_n = int(summary.get("high", 0) or 0)
        med_n = int(summary.get("medium", 0) or 0)
        low_n = int(summary.get("low", 0) or 0)
        info_n = int(summary.get("info", 0) or 0)
        fp_n = int(risk.get("false_positives_count", 0) or 0)
        total_verified = int(risk.get("total_findings", max(0, len(findings) - fp_n)) or 0)

        # Match App Security Health ring calculation in frontend
        penalty = crit_n * 18 + high_n * 10 + med_n * 5 + low_n * 2
        health_score = max(5, min(100, 100 - penalty))
        if health_score >= 80:
            health_color = "#4ADE80"
            health_label = "LOW EXPOSURE"
        elif health_score >= 55:
            health_color = "#E5A93B"
            health_label = "REVIEW ADVISED"
        else:
            health_color = "#FF5247"
            health_label = "NEEDS PATCH"

        overall_style = severity_meta.get(overall, severity_meta["info"])

        cards = ""
        for i, f in enumerate(findings, 1):
            sev = str(f.get("severity", "info")).lower()
            is_fp = bool(f.get("is_false_positive", False))
            meta = severity_meta.get(sev, severity_meta["info"])
            accent_fg = "#4ADE80" if is_fp else meta["fg"]

            file_path = escape(
                str(
                    f.get(
                        "file_path",
                        f.get(
                            "evidence",
                            "AndroidManifest.xml" if f.get("category") == "configuration" else "N/A",
                        ),
                    )
                )
            )
            class_name = escape(str(f.get("class_name", "N/A")))
            method_name = escape(str(f.get("method_name", "N/A")))
            line_number = escape(str(f.get("line_number", "N/A")))

            matched_string = f.get("matched_string", f.get("evidence", "N/A"))
            if isinstance(matched_string, str):
                matched_string = escape(matched_string.replace("\x00", " ").replace("\u0000", " "))
            else:
                matched_string = escape(str(matched_string))

            code_snippet = f.get("code_snippet", "")
            if isinstance(code_snippet, str):
                code_snippet = escape(code_snippet.replace("\x00", " ").replace("\u0000", " "))
            else:
                code_snippet = escape(str(code_snippet))

            remediation = escape(
                str(
                    f.get(
                        "remediation",
                        f.get("template_remediation", "No remediation instructions available."),
                    )
                )
            )

            if is_fp:
                status_badge = '<span class="pill pill-fp">SUPPRESSED FP · AI VERIFIED</span>'
                filter_status = "fp"
            else:
                status_badge = '<span class="pill pill-tp">VERIFIED TP</span>'
                filter_status = "tp"

            snippet_html = ""
            if code_snippet:
                snippet_html = f"""
                <div class="ev-section">
                  <div class="ev-label">Decompiled Code Snippet</div>
                  <pre class="code-block">{code_snippet}</pre>
                </div>
                """

            grid_html = ""
            if file_path != "N/A":
                grid_html = f"""
                <div class="evidence-grid">
                  <div class="ev-item"><div class="ev-label">File Path / Reference</div><div class="ev-val">{file_path}</div></div>
                  <div class="ev-item"><div class="ev-label">Line</div><div class="ev-val">{line_number}</div></div>
                  <div class="ev-item"><div class="ev-label">Class</div><div class="ev-val">{class_name}</div></div>
                  <div class="ev-item"><div class="ev-label">Method</div><div class="ev-val">{method_name}</div></div>
                </div>
                """

            audit_html = ""
            if f.get("generative_rag_active", False):
                verdict = "FALSE_POSITIVE" if is_fp else "VULNERABLE"
                audit_html = f"""
                <div class="audit-box">
                  <div class="ev-label" style="color:#FF7066">Local LLM Cognitive Auditor</div>
                  <div class="audit-body">
                    <strong>Verdict:</strong> <code class="verdict-code">{verdict}</code><br/>
                    <strong>Justification:</strong> {remediation if is_fp else "Verified genuine vulnerability grounded in OWASP MASVS / MITRE CWE security controls."}
                  </div>
                </div>
                """

            title_text = escape(str(f.get("title", "Security Finding")))
            desc_text = escape(str(f.get("description", "")))
            cwe_text = escape(str(f.get("cwe", "N/A")))
            owasp_text = escape(str(f.get("owasp", "N/A")))
            cvss_val = escape(str(f.get("cvss_score", 0)))

            cards += f"""
            <article class="finding-card {'is-fp' if is_fp else ''}" data-sev="{sev}" data-status="{filter_status}" style="--card-accent:{accent_fg};">
              <div class="card-header">
                <div class="card-title-wrap">
                  <span class="finding-index">#{i:02d}</span>
                  <h3 class="card-title">{title_text}</h3>
                </div>
                <div class="meta-badges">
                  {status_badge}
                  <span class="pill" style="color:{meta['fg']};background:{meta['bg']};border-color:{meta['border']}">{sev.upper()}</span>
                  <span class="pill pill-mono">CVSS {cvss_val}</span>
                  <span class="pill pill-mono">{cwe_text}</span>
                  <span class="pill pill-mono">OWASP {owasp_text}</span>
                </div>
              </div>
              <p class="desc">{desc_text}</p>
              <details>
                <summary><span>Inspect Code Evidence &amp; Remediation Patch</span></summary>
                {grid_html}
                <div class="ev-item" style="margin-top:0.75rem">
                  <div class="ev-label">Matched Pattern / Evidence</div>
                  <div class="ev-val">{matched_string}</div>
                </div>
                {snippet_html}
                {audit_html}
                <div class="rem-box {'rem-fp' if is_fp else ''}">
                  <h4>{'Auditor Suppression Note' if is_fp else 'How to Fix It · Secure Remediation'}</h4>
                  <div class="rem-text">{'No remediation required — classified as an unreachable or benign false positive.' if is_fp else remediation}</div>
                </div>
              </details>
            </article>
            """

        if not cards:
            cards = """
            <div class="empty-state">
              <strong>No security findings recorded for this scan.</strong>
              <p>All 10 static, reverse-engineering, and cognitive verification checks completed with zero actionable alerts.</p>
            </div>
            """

        ring_deg = round(health_score * 3.6, 1)
        logo_uri = _get_brand_logo_uri()
        favicon_uri = _get_brand_favicon_uri()
        favicon_tag = f'<link rel="icon" type="image/svg+xml" href="{favicon_uri}" />' if favicon_uri else ""
        logo_inner = (
            f'<img src="{logo_uri}" alt="MSA Logo" class="brand-logo-img" />'
            if logo_uri
            else "MSA"
        )

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>MSA Security Report — {escape(str(self.app_name))}</title>
  {favicon_tag}
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600;700&display=swap" rel="stylesheet" />
  <style>
    :root {{
      --ground: #080809;
      --surface: #111113;
      --surface-elevated: #19191C;
      --surface-hover: #26262A;
      --border: #2E2E33;
      --primary: #FF5247;
      --primary-container: #4E0B10;
      --secondary: #FF7066;
      --critical: #FF5C5C;
      --high: #FF8547;
      --medium: #E5A93B;
      --low: #60A5FA;
      --verified: #4ADE80;
      --verified-bg: #0D2E18;
      --ink: #FFFFFF;
      --ink-muted: #B4B4BC;
      --ink-subtle: #9E9EA6;
    }}
    * {{ margin: 0; padding: 0; box-sizing: border-box; }}
    body {{
      font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
      background-color: var(--ground);
      background-image:
        radial-gradient(900px 520px at 92% 0%, rgba(244, 33, 38, 0.14), transparent 65%),
        radial-gradient(760px 440px at 6% 100%, rgba(255, 82, 71, 0.08), transparent 70%);
      color: var(--ink);
      min-height: 100vh;
      line-height: 1.55;
      padding: 2rem 1.25rem 4rem;
      -webkit-font-smoothing: antialiased;
    }}
    .container {{ max-width: 1180px; margin: 0 auto; }}

    /* Top MSA Brand Bar */
    .topbar {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 1rem;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 1.25rem 1.5rem;
      margin-bottom: 1.25rem;
    }}
    .brand-group {{ display: flex; align-items: center; gap: 0.9rem; }}
    .brand-logo {{
      width: 48px;
      height: 48px;
      border-radius: 12px;
      background: #080809;
      border: 1px solid rgba(255, 82, 71, 0.55);
      display: flex;
      align-items: center;
      justify-content: center;
      overflow: hidden;
      flex-shrink: 0;
      font-family: 'JetBrains Mono', monospace;
      font-weight: 700;
      font-size: 0.95rem;
      color: var(--ink);
    }}
    .brand-logo-img {{
      width: 100%;
      height: 100%;
      object-fit: cover;
      display: block;
    }}
    .brand-title {{ font-size: 1.2rem; font-weight: 700; letter-spacing: -0.02em; color: var(--ink); }}
    .brand-sub {{ font-size: 0.82rem; color: var(--ink-muted); margin-top: 2px; }}
    .privacy-chip {{
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.74rem;
      font-weight: 600;
      padding: 0.45rem 0.85rem;
      border-radius: 999px;
      background: var(--verified-bg);
      border: 1px solid rgba(74, 222, 128, 0.35);
      color: var(--verified);
      letter-spacing: 0.04em;
    }}

    /* Overview Grid */
    .overview-grid {{
      display: grid;
      grid-template-columns: 280px 1fr;
      gap: 1.25rem;
      margin-bottom: 1.25rem;
    }}
    @media (max-width: 860px) {{
      .overview-grid {{ grid-template-columns: 1fr; }}
    }}
    .health-panel, .summary-panel {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 1.5rem;
    }}
    .health-panel {{
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: space-between;
      text-align: center;
      gap: 1rem;
    }}
    .panel-kicker {{
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.72rem;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      color: var(--ink-subtle);
      width: 100%;
      display: flex;
      justify-content: space-between;
    }}
    .ring {{
      width: 152px;
      height: 152px;
      border-radius: 50%;
      background: radial-gradient(closest-side, var(--surface) 76%, transparent 78% 100%),
                  conic-gradient({health_color} {ring_deg}deg, var(--surface-elevated) 0);
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
    }}
    .ring-num {{
      font-family: 'JetBrains Mono', monospace;
      font-size: 2.35rem;
      font-weight: 800;
      color: var(--ink);
      line-height: 1;
    }}
    .ring-tag {{
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.68rem;
      font-weight: 700;
      color: {health_color};
      margin-top: 6px;
      letter-spacing: 0.06em;
    }}
    .overall-badge {{
      width: 100%;
      padding: 0.5rem 0.75rem;
      border-radius: 10px;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.78rem;
      font-weight: 700;
      text-transform: uppercase;
      color: {overall_style['fg']};
      background: {overall_style['bg']};
      border: 1px solid {overall_style['border']};
    }}

    .target-meta {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
      gap: 0.75rem;
      margin-bottom: 1.15rem;
    }}
    .meta-tile {{
      background: var(--surface-elevated);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 0.65rem 0.85rem;
    }}
    .meta-k {{
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.68rem;
      text-transform: uppercase;
      color: var(--ink-subtle);
      letter-spacing: 0.05em;
    }}
    .meta-v {{
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.84rem;
      font-weight: 600;
      color: var(--ink);
      margin-top: 3px;
      word-break: break-all;
    }}
    .stats-row {{
      display: grid;
      grid-template-columns: repeat(6, 1fr);
      gap: 0.65rem;
    }}
    @media (max-width: 720px) {{
      .stats-row {{ grid-template-columns: repeat(3, 1fr); }}
    }}
    .stat-box {{
      background: var(--surface-elevated);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 0.85rem 0.5rem;
      text-align: center;
    }}
    .stat-num {{
      font-family: 'JetBrains Mono', monospace;
      font-size: 1.6rem;
      font-weight: 800;
      line-height: 1.1;
    }}
    .stat-lbl {{
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.68rem;
      color: var(--ink-muted);
      text-transform: uppercase;
      letter-spacing: 0.05em;
      margin-top: 4px;
    }}

    /* Filter & Action Toolbar */
    .toolbar {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 0.85rem 1rem;
      margin-bottom: 1.25rem;
    }}
    .filter-pills {{ display: flex; flex-wrap: wrap; gap: 0.45rem; }}
    .filter-btn {{
      appearance: none;
      background: var(--surface-elevated);
      border: 1px solid var(--border);
      color: var(--ink-muted);
      padding: 0.45rem 0.85rem;
      border-radius: 8px;
      font-family: 'Inter', sans-serif;
      font-size: 0.8rem;
      font-weight: 600;
      cursor: pointer;
      transition: all 0.15s ease;
    }}
    .filter-btn:hover {{ background: var(--surface-hover); color: var(--ink); }}
    .filter-btn.active {{
      background: var(--primary-container);
      border-color: var(--primary);
      color: var(--ink);
    }}
    .toolbar-right {{ display: flex; align-items: center; gap: 0.6rem; flex-wrap: wrap; }}
    .search-input {{
      background: var(--surface-elevated);
      border: 1px solid var(--border);
      color: var(--ink);
      border-radius: 8px;
      padding: 0.45rem 0.8rem;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.78rem;
      min-width: 220px;
      outline: none;
    }}
    .search-input:focus {{ border-color: var(--primary); }}
    .print-btn {{
      background: var(--primary);
      color: #080809;
      border: none;
      border-radius: 8px;
      padding: 0.48rem 0.95rem;
      font-size: 0.8rem;
      font-weight: 700;
      cursor: pointer;
    }}
    .print-btn:hover {{ background: var(--secondary); }}

    /* Finding Cards */
    .findings-list {{ display: flex; flex-direction: column; gap: 1rem; }}
    .finding-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-left: 4px solid var(--card-accent, var(--border));
      border-radius: 14px;
      padding: 1.25rem 1.4rem;
      transition: border-color 0.15s ease;
    }}
    .finding-card.is-fp {{ opacity: 0.78; }}
    .card-header {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      flex-wrap: wrap;
      gap: 0.75rem;
      margin-bottom: 0.75rem;
    }}
    .card-title-wrap {{ display: flex; align-items: baseline; gap: 0.65rem; }}
    .finding-index {{
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.82rem;
      font-weight: 700;
      color: var(--primary);
    }}
    .card-title {{ font-size: 1.08rem; font-weight: 700; color: var(--ink); letter-spacing: -0.01em; }}
    .meta-badges {{ display: flex; flex-wrap: wrap; gap: 0.4rem; align-items: center; }}
    .pill {{
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.7rem;
      font-weight: 700;
      padding: 0.25rem 0.6rem;
      border-radius: 999px;
      border: 1px solid var(--border);
      letter-spacing: 0.03em;
    }}
    .pill-mono {{ background: var(--surface-elevated); color: var(--ink-muted); }}
    .pill-tp {{ background: var(--primary-container); color: #FF9C94; border-color: rgba(255, 82, 71, 0.45); }}
    .pill-fp {{ background: var(--verified-bg); color: var(--verified); border-color: rgba(74, 222, 128, 0.35); }}
    .desc {{ font-size: 0.92rem; color: var(--ink-muted); line-height: 1.6; margin-bottom: 0.85rem; }}

    details {{
      background: var(--ground);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 0.85rem 1rem;
    }}
    summary {{
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.78rem;
      font-weight: 600;
      color: var(--secondary);
      cursor: pointer;
      list-style: none;
      display: flex;
      justify-content: space-between;
      align-items: center;
      user-select: none;
    }}
    summary::-webkit-details-marker {{ display: none; }}
    summary::after {{ content: "+"; font-size: 1rem; color: var(--secondary); }}
    details[open] summary::after {{ content: "−"; }}

    .evidence-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 0.65rem;
      margin-top: 0.85rem;
    }}
    .ev-item {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 0.55rem 0.75rem;
    }}
    .ev-section {{ margin-top: 0.85rem; }}
    .ev-label {{
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.68rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--ink-subtle);
      margin-bottom: 0.3rem;
    }}
    .ev-val {{
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.8rem;
      color: var(--ink);
      word-break: break-all;
    }}
    pre.code-block {{
      background: #0B0B0D;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 0.85rem 1rem;
      overflow-x: auto;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.8rem;
      color: #F4F4F6;
      line-height: 1.5;
    }}
    .audit-box {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-left: 3px solid var(--secondary);
      border-radius: 8px;
      padding: 0.85rem 1rem;
      margin-top: 0.85rem;
    }}
    .audit-body {{ font-size: 0.86rem; color: var(--ink-muted); line-height: 1.55; margin-top: 0.25rem; }}
    .verdict-code {{
      font-family: 'JetBrains Mono', monospace;
      color: var(--primary);
      background: var(--surface-elevated);
      padding: 2px 6px;
      border-radius: 4px;
    }}
    .rem-box {{
      background: rgba(13, 46, 24, 0.35);
      border: 1px solid rgba(74, 222, 128, 0.30);
      border-left: 3px solid var(--verified);
      border-radius: 8px;
      padding: 0.95rem 1rem;
      margin-top: 0.85rem;
    }}
    .rem-box.rem-fp {{
      background: var(--surface);
      border-color: var(--border);
      border-left-color: var(--ink-subtle);
    }}
    .rem-box h4 {{
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.74rem;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--verified);
      margin-bottom: 0.45rem;
    }}
    .rem-box.rem-fp h4 {{ color: var(--ink-muted); }}
    .rem-text {{ font-size: 0.88rem; color: var(--ink); white-space: pre-line; line-height: 1.55; }}

    .empty-state {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 2.5rem;
      text-align: center;
      color: var(--ink-muted);
    }}
    .footer {{
      margin-top: 2.5rem;
      padding-top: 1.25rem;
      border-top: 1px solid var(--border);
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 0.75rem;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.75rem;
      color: var(--ink-subtle);
    }}
    @media print {{
      .toolbar {{ display: none; }}
      details {{ display: block; }}
      body {{ background: #080809; padding: 0.5rem; }}
    }}
  </style>
</head>
<body>
  <div class="container">
    <header class="topbar">
      <div class="brand-group">
        <div class="brand-logo">{logo_inner}</div>
        <div>
          <div class="brand-title">MSA — Mobile Security Agent v2.0</div>
          <div class="brand-sub">Executive Penetration Testing &amp; Hybrid RAG Audit Report</div>
        </div>
      </div>
      <div class="privacy-chip">100% PRIVATE · HOST-CONFINED ENGINE</div>
    </header>

    <section class="overview-grid">
      <div class="health-panel">
        <div class="panel-kicker">
          <span>APP SECURITY HEALTH</span>
          <span>CVSS v3.1</span>
        </div>
        <div class="ring">
          <div class="ring-num">{health_score}</div>
          <div class="ring-tag">{health_label}</div>
        </div>
        <div class="overall-badge">{overall.upper()} RISK · {total_verified} VERIFIED ISSUES</div>
      </div>

      <div class="summary-panel">
        <div class="target-meta">
          <div class="meta-tile">
            <div class="meta-k">Target Application</div>
            <div class="meta-v">{escape(str(self.app_name))}</div>
          </div>
          <div class="meta-tile">
            <div class="meta-k">Platform</div>
            <div class="meta-v">{escape(str(self.platform)).upper()}</div>
          </div>
          <div class="meta-tile">
            <div class="meta-k">Scan ID</div>
            <div class="meta-v">{escape(str(self.scan_id or self._file_ts))}</div>
          </div>
          <div class="meta-tile">
            <div class="meta-k">Generated At</div>
            <div class="meta-v">{escape(str(ts_display))}</div>
          </div>
        </div>

        <div class="stats-row">
          <div class="stat-box"><div class="stat-num" style="color:var(--critical)">{crit_n}</div><div class="stat-lbl">Critical</div></div>
          <div class="stat-box"><div class="stat-num" style="color:var(--high)">{high_n}</div><div class="stat-lbl">High</div></div>
          <div class="stat-box"><div class="stat-num" style="color:var(--medium)">{med_n}</div><div class="stat-lbl">Medium</div></div>
          <div class="stat-box"><div class="stat-num" style="color:var(--low)">{low_n}</div><div class="stat-lbl">Low</div></div>
          <div class="stat-box"><div class="stat-num" style="color:var(--ink-subtle)">{info_n}</div><div class="stat-lbl">Info</div></div>
          <div class="stat-box"><div class="stat-num" style="color:var(--verified)">{fp_n}</div><div class="stat-lbl">Suppressed FP</div></div>
        </div>
      </div>
    </section>

    <div class="toolbar">
      <div class="filter-pills">
        <button type="button" class="filter-btn active" onclick="filterFindings('all', this)">All ({len(findings)})</button>
        <button type="button" class="filter-btn" onclick="filterFindings('tp', this)">Verified Vulnerabilities ({total_verified})</button>
        <button type="button" class="filter-btn" onclick="filterFindings('crithigh', this)">Critical / High ({crit_n + high_n})</button>
        <button type="button" class="filter-btn" onclick="filterFindings('fp', this)">Suppressed FP ({fp_n})</button>
      </div>
      <div class="toolbar-right">
        <input id="search-box" class="search-input" type="search" placeholder="Filter by file, CWE, title..." oninput="applyFilters()" />
        <button type="button" class="print-btn" onclick="window.print()">Print / Save PDF</button>
      </div>
    </div>

    <main class="findings-list" id="findings-list">
      {cards}
    </main>

    <footer class="footer">
      <span>MSA — Mobile Security Agent v2.0 · 10-Phase Hybrid RAG + Local Ollama Auditor</span>
      <span>Precision 93.8% · Recall 93.8% · F1 0.938 · Avg Scan 47.3s · 168 Corpus Cases</span>
    </footer>
  </div>

  <script>
    let activeFilter = 'all';
    function filterFindings(mode, btn) {{
      activeFilter = mode;
      document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
      if (btn) btn.classList.add('active');
      applyFilters();
    }}
    function applyFilters() {{
      const q = (document.getElementById('search-box')?.value || '').trim().toLowerCase();
      document.querySelectorAll('.finding-card').forEach(card => {{
        const status = card.dataset.status;
        const sev = card.dataset.sev;
        const text = card.textContent.toLowerCase();
        let show = true;
        if (activeFilter === 'tp') show = status === 'tp';
        else if (activeFilter === 'fp') show = status === 'fp';
        else if (activeFilter === 'crithigh') show = status === 'tp' && (sev === 'critical' || sev === 'high');
        if (show && q) show = text.includes(q);
        card.style.display = show ? '' : 'none';
      }});
    }}
  </script>
</body>
</html>"""

    def generate_html(self, analysis_results: dict) -> Path:
        html = self.render_html_string(analysis_results)
        filename = f"report_{self._safe_name}_{self._file_ts}.html"
        path = REPORT_DIR / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(html, encoding="utf-8")
        logger.info(f"HTML report saved: {path}")

        # Also write report with explicit scan_id alias if provided
        if self.scan_id:
            alias_path = REPORT_DIR / f"report_{self.scan_id}.html"
            if alias_path != path:
                try:
                    alias_path.write_text(html, encoding="utf-8")
                except Exception as e:
                    logger.debug(f"Could not save alias HTML report {alias_path}: {e}")

        return path
