"""Render docs/index.html from the template, inlining rule files (HTML-escaped)."""
import html
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
tpl = (ROOT / "site-src" / "index.template.html").read_text()
out = re.sub(r"\{\{([\w/.\-]+)\}\}", lambda m: html.escape((ROOT / m.group(1)).read_text().rstrip()), tpl)
(ROOT / "docs" / "index.html").write_text(out)
print("wrote docs/index.html")
