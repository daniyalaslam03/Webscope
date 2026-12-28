"""Report generation engine.

Uses Jinja2 to render HTML, Markdown, and JSON reports from normalized
scan summary.
"""

import json
from pathlib import Path
from typing import Any, Dict

from jinja2 import Environment, FileSystemLoader

# Basic templates (can be moved to a templates/ dir later)
HTML_TEMPLATE = """
<!DOCTYPE html>
<html><head><title>WebScope Report: {{ target }}</title></head>
<body>
    <h1>Scan Report: {{ target }}</h1>
    <p>Profile: {{ profile }}</p>
    <h2>Findings</h2>
    <ul>
    {% for f in normalized_findings %}
        <li><strong>{{ f.title }}</strong> ({{ f.severity }})</li>
    {% endfor %}
    </ul>
</body></html>
"""

MD_TEMPLATE = """
# WebScope Report: {{ target }}
Profile: {{ profile }}

## Findings
{% for f in normalized_findings %}
- **{{ f.title }}** ({{ f.severity }})
{% endfor %}
"""


class ReportGenerator:
    def __init__(self, output_dir: Path):
        self.output_dir = output_dir
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate(self, summary: Dict[str, Any]):
        # JSON
        (self.output_dir / "report.json").write_text(
            json.dumps(summary, indent=2, default=str), encoding="utf-8"
        )

        # HTML
        from jinja2 import Template
        html = Template(HTML_TEMPLATE).render(**summary)
        (self.output_dir / "report.html").write_text(html, encoding="utf-8")

        # Markdown
        md = Template(MD_TEMPLATE).render(**summary)
        (self.output_dir / "report.md").write_text(md, encoding="utf-8")
