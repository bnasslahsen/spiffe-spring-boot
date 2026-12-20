# SPIFFE Spring Boot website

Source of the [SPIFFE Spring Boot](https://github.com/bnasslahsen/spiffe-spring-boot) documentation site, published at https://bnasslahsen.github.io/spiffe-spring-boot/ by the `Site` workflow on every push to `main` that touches `site/`.

| Path | Contents |
|---|---|
| `src/landing/` | The hand-written landing page, its CSS, images, `robots.txt`, `sitemap.xml` and `404.html` |
| `src/docs/asciidoc/` | The documentation pages (AsciiDoc, rendered with the `spring-html` backend) and their shared `docinfo` head, nav and footer |
| `src/diagrams/` | `draw.mjs`, the Node script that draws the SVG diagrams (such as "how it works") with the projects' logos |
| `src/tools/` | `generate-properties.py` (property tables from the starter's metadata), `generate-nav.py` (the left menu, from the pages' sections) and `check-links.py` |

## Build locally

From the repository root:

```sh
./mvnw -f site/pom.xml clean generate-resources
python3 -I site/src/tools/check-links.py
```

The site is written to `site/target/site`; open `index.html` there.

After adding, removing or renaming a page's sections, regenerate the left menu from the built site and build again
(the `Site` workflow fails while the menu is stale):

```sh
python3 -I site/src/tools/generate-nav.py
./mvnw -f site/pom.xml generate-resources
```

When the starter's properties change, build the starter first (`./mvnw install`), then run
`python3 -I site/src/tools/generate-properties.py .` from the repository root.

The site URL lives in `site.url` in `site/pom.xml`. It feeds the canonical links, Open Graph tags, `robots.txt` and `sitemap.xml`.
