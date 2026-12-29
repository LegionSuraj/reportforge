from html import escape

from .core import sort_findings, summary


def markdown(findings, title):
    clean = lambda s: escape(s, quote=False).replace("\n", " ")
    out = [f"# {clean(title)}", "", "## Summary", "", "| Severity | Count |", "|---|---|"]
    out += [f"| {k} | {v} |" for k, v in summary(findings).items()]
    out += ["", "## Findings", ""]
    for i, f in enumerate(sort_findings(findings), 1):
        out += [
            f"### {i}. {clean(f['title'])}",
            "",
            f"- **Severity:** {f['severity']} ({f['score']})",
            f"- **Vector:** `{f['cvss_vector']}`",
            f"- **CWE:** {f['cwe'] or 'Not assigned'}",
            f"- **Asset:** {clean(f['asset']) or 'Not specified'}",
            "",
            f"**Description:** {clean(f['description'])}",
            "",
            f"**Remediation:** {clean(f['remediation'])}",
            "",
        ]
    return "\n".join(out)


CSS = """body{font-family:system-ui,sans-serif;max-width:820px;margin:2rem auto;padding:0 1rem;color:#1d1d28}
table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:.4rem 1rem;text-align:left}
article{border-left:6px solid;padding:.2rem 1rem;margin:1.5rem 0;background:#f7f7fa}
.Critical{border-color:#8b0000}.High{border-color:#d9480f}.Medium{border-color:#e8a200}
.Low{border-color:#2b8a3e}.Info{border-color:#666}code{word-break:break-all}"""


def html(findings, title):
    e = escape
    rows = "".join(f"<tr><td>{k}</td><td>{v}</td></tr>" for k, v in summary(findings).items())
    cards = "".join(
        f'<article class="{f["severity"]}"><h3>{i}. {e(f["title"])}</h3>'
        f'<p><b>{f["severity"]}</b> ({f["score"]}) · {e(f["cwe"] or "No CWE")} · '
        f'{e(f["asset"] or "Asset not specified")}</p><p><code>{e(f["cvss_vector"])}</code></p>'
        f'<p><b>Description:</b> {e(f["description"])}</p>'
        f'<p><b>Remediation:</b> {e(f["remediation"])}</p></article>'
        for i, f in enumerate(sort_findings(findings), 1)
    )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{e(title)}</title><style>{CSS}</style></head><body><h1>{e(title)}</h1>"
        f"<h2>Summary</h2><table><tr><th>Severity</th><th>Count</th></tr>{rows}</table>"
        f"<h2>Findings</h2>{cards}</body></html>"
    )
