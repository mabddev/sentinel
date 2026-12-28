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
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sentinel.core.logging import get_logger

log = get_logger(__name__)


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
        """Render a simple HTML report with escaped dynamic content."""
        safe_name = html.escape(report_name)
        json_str = html.escape(json.dumps(data, indent=2, default=str))
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>SENTINEL Report: {safe_name}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem; }}
  h1 {{ color: #2c3e50; }}
  pre {{ background: #f5f5f5; padding: 1rem; border-radius: 4px; overflow-x: auto; }}
  .meta {{ color: #666; font-size: 0.9rem; }}
  .section {{ margin-top: 2rem; }}
</style>
</head>
<body>
  <h1>SENTINEL Report</h1>
  <p class="meta"><b>Report:</b> {safe_name}</p>
  <p class="meta"><b>Generated:</b> {datetime.now(timezone.utc).isoformat()}</p>
  <div class="section">
    <h2>Report Data</h2>
    <pre>{json_str}</pre>
  </div>
  <p class="meta" style="margin-top: 2rem;">
    Generated by SENTINEL — Offline-first cybersecurity analysis platform.
  </p>
</body>
</html>"""

