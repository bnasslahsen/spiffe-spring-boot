#!/usr/bin/env python3
"""Fails if any internal link or #anchor in the built site points nowhere; run from site/ after the build."""
import html.parser
import pathlib
import sys
import urllib.parse

root = pathlib.Path(__file__).resolve().parents[2] / "target" / "site"


class Page(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids, self.links = set(), []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            self.ids.add(a["id"])
        if tag == "a" and "name" in a:
            self.ids.add(a["name"])
        for key in ("href", "src"):
            if a.get(key):
                self.links.append(a[key])


pages = {}
for f in root.rglob("*.html"):
    p = Page()
    p.feed(f.read_text())
    pages[f.relative_to(root).as_posix()] = p

errors = []
for name, page in pages.items():
    for link in page.links:
        url = urllib.parse.urlparse(link)
        if url.scheme in ("http", "https", "mailto") or link.startswith("${"):
            continue
        target = name if not url.path else (pathlib.PurePosixPath(name).parent / url.path).as_posix()
        if not (root / target).exists():
            errors.append(f"{name}: missing file {link}")
        elif url.fragment and target in pages and url.fragment not in pages[target].ids:
            errors.append(f"{name}: missing anchor {link}")

print("\n".join(errors) or f"OK: {sum(len(p.links) for p in pages.values())} links in {len(pages)} pages")
sys.exit(1 if errors else 0)
