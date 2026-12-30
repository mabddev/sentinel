"""Report exporter for SENTINEL.

Exports investigation results as HTML, JSON, and PDF (PDF via optional
wkhtmltopdf or reportlab; falls back to HTML if unavailable).

Per project specification section 20 (Milestone 6):
- Export HTML, JSON, and PDF reports
- Reports preserve evidence provenance and distinguish observed facts
  from interpretations
"""

from __future__ import annotations

import html
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sentinel.core.logging import get_logger

log = get_logger(__name__)

_SEVERITIES = ("critical", "high", "medium", "low", "info")


class ReportExporter:
    """Exports investigation data to multiple formats."""

    def __init__(self, output_dir: Optional[Path] = None):
        self._output_dir = output_dir or Path.cwd() / "reports"
        self._output_dir.mkdir(parents=True, exist_ok=True)

    def export_json(
        self,
        report_data: dict,
        report_name: str,
    ) -> Path:
        """Export a report as JSON."""
        file_path = self._output_dir / f"{report_name}.json"
        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "report_name": report_name,
            "data": report_data,
        }
        file_path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
        log.info("Exported JSON report to %s", file_path)
        return file_path

    def export_html(
        self,
        report_data: dict,
        report_name: str,
    ) -> Path:
        """Export a report as HTML."""
        file_path = self._output_dir / f"{report_name}.html"
        html = self._render_html(report_name, report_data)
        file_path.write_text(html, encoding="utf-8")
        log.info("Exported HTML report to %s", file_path)
        return file_path

    def export_pdf(
        self,
        report_data: dict,
        report_name: str,
    ) -> Optional[Path]:
        """Export a report as PDF.

        Requires wkhtmltopdf or reportlab.  If neither is available,
        exports HTML instead and returns the HTML path with a log
        warning.
        """
        try:
            return self._export_pdf_wkhtmltopdf(report_data, report_name)
        except Exception:
            pass
        try:
            return self._export_pdf_reportlab(report_data, report_name)
        except Exception:
            pass

        log.warning(
            "PDF export unavailable (wkhtmltopdf/reportlab not installed); "
            "exporting HTML instead"
        )
        return self.export_html(report_data, report_name)

    # ------------------------------------------------------------------ #
    # Internal
    # ------------------------------------------------------------------ #
    def _export_pdf_wkhtmltopdf(self, report_data: dict, report_name: str) -> Path:
        import subprocess

        html_path = self._output_dir / f"{report_name}.tmp.html"
        html_path.write_text(self._render_html(report_name, report_data), encoding="utf-8")

        pdf_path = self._output_dir / f"{report_name}.pdf"
        subprocess.run(
            ["wkhtmltopdf", str(html_path), str(pdf_path)],
            check=True,
            capture_output=True,
            timeout=60,
        )
        html_path.unlink(missing_ok=True)
        log.info("Exported PDF report to %s", pdf_path)
        return pdf_path

    def _export_pdf_reportlab(self, report_data: dict, report_name: str) -> Path:
        from reportlab.lib.pagesizes import letter
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
        from reportlab.lib.styles import getSampleStyleSheet

        pdf_path = self._output_dir / f"{report_name}.pdf"
        doc = SimpleDocTemplate(str(pdf_path), pagesize=letter)
        styles = getSampleStyleSheet()
        story = []

        story.append(Paragraph(f"SENTINEL Report: {report_name}", styles["Title"]))
        story.append(Spacer(1, 12))
        story.append(Paragraph(
            f"Generated: {datetime.now(timezone.utc).isoformat()}",
            styles["Normal"],
        ))
        story.append(Spacer(1, 12))

        self._add_data_to_story(story, report_data, styles)

        doc.build(story)
        log.info("Exported PDF report to %s", pdf_path)
        return pdf_path

    def _add_data_to_story(self, story, data, styles, level=0):
        from reportlab.platypus import Paragraph, Spacer

        if isinstance(data, dict):
            for k, v in data.items():
                story.append(Paragraph(f"<b>{k}:</b>", styles["Heading4"] if level < 2 else styles["Normal"]))
                self._add_data_to_story(story, v, styles, level + 1)
                story.append(Spacer(1, 6))
        elif isinstance(data, list):
            for item in data:
                self._add_data_to_story(story, item, styles, level + 1)
        else:
            story.append(Paragraph(str(data), styles["Normal"]))
            story.append(Spacer(1, 6))

    @staticmethod
    def _render_html(report_name: str, data: dict) -> str:
        """Render a self-contained HTML report.  All dynamic content is escaped."""

        def esc(value: object) -> str:
            return html.escape(str(value if value is not None else ""))

        def table(headers: list[str], rows: list[list[str]]) -> str:
            head = "".join(f"<th>{esc(h)}</th>" for h in headers)
            body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
            return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"

        def badge(severity: object) -> str:
            level = str(severity or "info").lower()
            css = level if level in _SEVERITIES else "info"
            return f'<span class="badge {css}">{esc(level)}</span>'

        findings = [f for f in data.get("findings") or [] if isinstance(f, dict)]
        rank = {name: i for i, name in enumerate(_SEVERITIES)}
        findings.sort(key=lambda f: rank.get(str(f.get("severity")).lower(), len(rank)))
        sections = []
        if findings:
            levels = Counter(str(f.get("severity") or "info").lower() for f in findings)
            sections.append("<h2>Summary</h2>" + table(
                ["Severity", "Findings"],
                [[badge(name), str(levels[name])] for name in sorted(levels, key=lambda n: rank.get(n, len(rank)))],
            ))
            techniques: Counter = Counter()
            for f in findings:
                observed = f.get("observed_data") or {}
                if observed.get("mitre_technique"):
                    techniques[(observed["mitre_technique"], observed.get("mitre_name", ""))] += 1
            if techniques:
                sections.append("<h2>MITRE ATT&amp;CK techniques</h2>" + table(
                    ["Technique", "Name", "Findings"],
                    [[esc(t), esc(n), str(count)] for (t, n), count in techniques.most_common()],
                ))
            cards = []
            for f in findings:
                observed = {k: v for k, v in (f.get("observed_data") or {}).items() if v not in (None, "", [], {})}
                place = " · ".join(esc(f[k]) for k in ("timestamp", "source_file", "record_reference") if f.get(k))
                meaning = f"<p><b>What it may mean:</b> {esc(f['interpretation'])}</p>" if f.get("interpretation") else ""
                facts = f"<pre>{esc(json.dumps(observed, indent=2, default=str))}</pre>" if observed else ""
                steps = "".join(
                    f"<li>{esc(a.get('text'))}" + "".join(f"<br><code>{esc(a[k])}</code>" for k in ("windows", "linux") if a.get(k)) + "</li>"
                    for a in f.get("advice") or []
                )
                meaning += f"<p><b>What to do next:</b></p><ol>{steps}</ol>" if steps else ""
                meaning += f"<p><b>Note:</b> {esc(f['note'])}</p>" if f.get("note") else ""
                cards.append(
                    f'<div class="finding"><h3>{badge(f.get("severity"))} {esc(f.get("title"))}</h3>'
                    f'<p class="meta">{place}<br>Confidence: {esc(f.get("confidence"))} · Status: {esc(f.get("status"))}</p>'
                    f'<p>{esc(f.get("explanation"))}</p>{facts}{meaning}</div>'
                )
            sections.append("<h2>Findings</h2>" + "".join(cards))
        stories = [s for s in data.get("stories") or [] if isinstance(s, dict)]
        if stories:
            told = "".join(
                f"<h3>{badge(s.get('severity'))} {esc(s.get('summary'))}</h3>" + table(
                    ["Time (UTC)", "Step", "Severity", "Finding"],
                    [[esc(x.get("time")), esc(x.get("stage")), badge(x.get("severity")), esc(x.get("title"))] for x in s.get("steps") or []],
                )
                for s in stories
            )
            sections.insert(0, f"<h2>What happened</h2>{told}")
        correlations = [c for c in data.get("correlations") or [] if isinstance(c, dict)]
        if correlations:
            sections.append("<h2>Related findings</h2>" + table(
                ["Severity", "Group", "Findings"],
                [[badge(c.get("severity")), esc(c.get("title")), str(len(c.get("finding_ids") or []))] for c in correlations],
            ))
        files = [f for f in data.get("evidence") or [] if isinstance(f, dict)]
        if files:
            sections.append("<h2>Evidence</h2>" + table(
                ["File", "Opened (UTC)", "SHA-256"], [[esc(f.get("file_path")), esc(f.get("opened")), esc(f.get("file_hash"))] for f in files]
            ))
        entries = [a for a in data.get("activity") or [] if isinstance(a, dict)]
        if entries:
            sections.append("<h2>What was done</h2>" + table(
                ["Time (UTC)", "Action", "Details"], [[esc(a.get("at")), esc(a.get("action")), esc(a.get("detail"))] for a in entries]
            ))
        other = {k: v for k, v in data.items() if k not in ("findings", "correlations", "stories", "evidence", "activity")}
        if other:
            sections.append(f"<h2>Other data</h2><pre>{esc(json.dumps(other, indent=2, default=str))}</pre>")

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SENTINEL Report: {esc(report_name)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; max-width: 60rem; margin: 2rem auto; padding: 0 1rem; color: #18202b; }}
  h2 {{ margin-top: 2rem; }}
  h3 {{ margin: 1rem 0 .3rem; font-size: 1rem; }}
  table {{ border-collapse: collapse; width: 100%; }}
  th, td {{ text-align: left; padding: .4rem .6rem; border-bottom: 1px solid #d0d7e2; }}
  pre {{ background: #f3f5f8; padding: .7rem; border-radius: 4px; white-space: pre-wrap; overflow-wrap: anywhere; font-size: .8rem; }}
  .meta {{ color: #5a6577; font-size: .85rem; overflow-wrap: anywhere; }}
  .finding {{ border: 1px solid #d0d7e2; border-radius: 4px; padding: .8rem 1rem; margin: .8rem 0; break-inside: avoid; }}
  .badge {{ color: #fff; background: #5a6577; border-radius: 3px; padding: .1rem .45rem; font-size: .75rem; text-transform: uppercase; }}
  .critical {{ background: #7f1d1d; }} .high {{ background: #b91c1c; }} .medium {{ background: #a16207; }} .low {{ background: #1d4ed8; }}
</style>
</head>
<body>
  <h1>SENTINEL Report</h1>
  <p class="meta"><b>Report:</b> {esc(report_name)}<br><b>Generated:</b> {datetime.now(timezone.utc).isoformat()}</p>
  {"".join(sections)}
  <p class="meta">Generated by SENTINEL. Findings are leads for review, not proof of an attack.</p>
</body>
</html>"""
