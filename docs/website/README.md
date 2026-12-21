# SPIFFE Spring Boot website

The documentation pages are the Markdown files in [`docs/`](..), readable on GitHub as they are. MkDocs turns
them into the site at https://bnasslahsen.github.io/spiffe-spring-boot/, which the `Site` workflow deploys on every push
to `main` that touches `docs/`. This folder holds the whole site build; the site leaves it out.

| Path | Contents |
|---|---|
| `mkdocs.yml` | Site settings and the page order of the left menu |
| `theme/` | The custom MkDocs theme: `main.html` (the docs page layout, menu and footer), `landing.html` (the home page), `404.html`, CSS, scripts and images |
| `hooks.py` | Reshapes the rendered Markdown into the HTML structure the theme's CSS and scripts expect (sections, code tabs, alerts, tables) |
| `diagrams/` | `draw.mjs`, the Node script that draws the SVG diagrams in `docs/img` |
| `generate-properties.py` | Regenerates the properties table in `docs/properties.md` from the starter's metadata |
| `check-links.py` | Fails if any internal link or anchor in the built site points nowhere |

`theme/css/site.css`, `theme/js/site.js`, `theme/js/setup.js` and `theme/img/octicons-16.svg` come from
[spring-asciidoctor-backends](https://github.com/spring-io/spring-asciidoctor-backends) 0.0.7 (Apache License 2.0);
`theme/css/docs.css` restyles them.

## Writing pages

Plain GitHub Markdown, plus:

- a code block titled with ```` ```xml title="Maven" ````; consecutive titled blocks become tabs;
- GitHub alerts (`> [!IMPORTANT]`, `> [!TIP]`, `> [!NOTE]`, `> [!WARNING]`, `> [!CAUTION]`);
- `<!-- cols: 2,3 -->` on the line before a table for relative column widths;
- `## Title { #anchor }` to give a section a fixed anchor, and `{ .next-steps }` for the arrow list at the end of a page;
- `<div class="site-callout" markdown>` … `</div>` for a highlighted paragraph.

A new page goes into `nav` in `docs/website/mkdocs.yml`; its sections appear in the left menu on their own.

## Build locally

From the repository root:

```sh
python3 -m venv /tmp/mkdocs && /tmp/mkdocs/bin/pip install -r docs/website/requirements.txt
/tmp/mkdocs/bin/mkdocs serve -f docs/website/mkdocs.yml            # live preview on http://127.0.0.1:8000
/tmp/mkdocs/bin/mkdocs build --strict -f docs/website/mkdocs.yml   # writes target/site
python3 -I docs/website/check-links.py
```

When the starter's properties change, build the starter first (`./mvnw install`), then run
`python3 -I docs/website/generate-properties.py .` from the repository root.
