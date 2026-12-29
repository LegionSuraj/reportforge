import argparse
import sys
from pathlib import Path

from .core import load
from .render import html, markdown


def main(argv=None):
    p = argparse.ArgumentParser(prog="reportforge", description="Turn pentest findings into a report.")
    p.add_argument("input", help="findings file (.csv or .json)")
    p.add_argument("-o", "--output", default="report.md", help=".md or .html (default: report.md)")
    p.add_argument("-t", "--title", default="Penetration Test Report")
    args = p.parse_args(argv)

    out = Path(args.output)
    renderers = {".md": markdown, ".html": html}
    if out.suffix.lower() not in renderers:
        p.error("output must end in .md or .html")
    try:
        findings = load(args.input)
        out.write_text(renderers[out.suffix.lower()](findings, args.title), encoding="utf-8")
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    print(f"Wrote {len(findings)} findings to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
