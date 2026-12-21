"""MkDocs hooks: shape the Markdown output like Asciidoctor's, so the spring-html CSS and JavaScript work unchanged."""
import re
import xml.etree.ElementTree as ET

# GitHub-style fences: ```xml title="Maven"; a titled block right after another one becomes its tab.
FENCE = re.compile(r'^```(\w+) title="([^"]*)"\n(.*?)^```\n', re.M | re.S)
ALERT = re.compile(r'^\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*')
# "<!-- cols: 2,3 -->" before a table sets its relative column widths, as Asciidoctor's cols attribute did.
COMMENT = re.compile(r'^<!-- (.*?) -->\n', re.M)
TABLE = re.compile(r'^\|.*\n\|[-:| ]+\|$', re.M)
# The smarty extension's entities, which ElementTree does not know.
ENTITIES = {'&lsquo;': '\u2018', '&rsquo;': '\u2019', '&ldquo;': '\u201c', '&rdquo;': '\u201d', '&hellip;': '\u2026',
            '&ndash;': '\u2013', '&mdash;': '\u2014', '&laquo;': '\u00ab', '&raquo;': '\u00bb'}


def on_page_markdown(markdown, page, config, files):
    blocks = list(FENCE.finditer(markdown))
    out, last = [], 0
    for i, m in enumerate(blocks):
        prev_adjacent = i > 0 and not markdown[blocks[i - 1].end():m.start()].strip()
        next_adjacent = i + 1 < len(blocks) and not markdown[m.end():blocks[i + 1].start()].strip()
        role = ' .secondary' if prev_adjacent else (' .primary' if next_adjacent else '')
        out.append(markdown[last:m.start()])
        out.append(f'```{{ .{m.group(1)}{role} data-title="{m.group(2)}" }}\n{m.group(3)}```\n')
        last = m.end()
    out.append(markdown[last:])
    markdown = ''.join(out)
    widths, pending = [], None
    for m in re.finditer(COMMENT.pattern + '|' + TABLE.pattern, markdown, re.M):
        if m.group(0).startswith('<!--'):
            pending = m.group(1)[5:].split(',') if m.group(1).startswith('cols:') else pending
        else:
            widths.append([int(w) for w in pending] if pending else None)
            pending = None
    page.meta['_widths'] = widths
    return COMMENT.sub('', markdown)


def on_page_content(html, page, config, files):
    for entity, char in ENTITIES.items():
        html = html.replace(entity, char)
    root = ET.fromstring(f'<div>{html}</div>')
    widths = iter(page.meta.get('_widths', []))
    content = ET.Element('div')
    preamble = ET.SubElement(ET.SubElement(content, 'div', id='preamble'), 'div', {'class': 'sectionbody'})
    body, sect2 = preamble, None
    for el in list(root):
        if el.tag == 'h1':
            page.meta['heading'] = ''.join(el.itertext())
            continue
        if el.tag == 'table':
            el = table(el, next(widths, None))
        if el.tag == 'h2':
            sect = ET.SubElement(content, 'div', {'class': ' '.join(['sect1'] + el.get('class', '').split())})
            el.attrib.pop('class', None)
            sect.append(anchored(el))
            body, sect2 = ET.SubElement(sect, 'div', {'class': 'sectionbody'}), None
            continue
        if el.tag == 'h3':
            sect2 = ET.SubElement(body, 'div', {'class': 'sect2'})
            sect2.append(anchored(el))
            continue
        (sect2 if sect2 is not None else body).append(block(el))
    if not len(preamble):
        content.remove(content[0])
    return ''.join(ET.tostring(c, encoding='unicode', method='html') for c in content)


def anchored(heading):
    anchor = ET.Element('a', {'class': 'anchor', 'href': '#' + heading.get('id', '')})
    anchor.tail, heading.text = heading.text, None
    heading.insert(0, anchor)
    return heading


def wrap(cls, child, inner=None):
    div = ET.Element('div', {'class': cls})
    target = ET.SubElement(div, 'div', {'class': inner}) if inner else div
    target.append(child)
    return div


def block(el):
    el.tail = None
    if el.tag == 'p':
        kids = list(el)
        if len(kids) == 1 and kids[0].tag == 'img' and not (el.text or '').strip():
            return wrap('imageblock', kids[0], 'content')
        return wrap('paragraph', el)
    if el.tag in ('ul', 'ol'):
        for li in el:
            for i, child in enumerate(list(li)):
                if child.tag in ('ul', 'ol', 'pre'):
                    tail = child.tail
                    li.remove(child)
                    li.insert(i, block(child))
                    li[i].tail = tail
        if el.tag == 'ol':
            el.set('class', 'arabic')
            return wrap('olist arabic', el)
        return wrap('ulist', el)
    if el.tag == 'pre':
        return listing(el)
    if el.tag == 'blockquote':
        return alert(el)
    if el.tag == 'div' and 'site-callout' in el.get('class', ''):
        inner = ET.Element('div', {'class': 'content'})
        for child in list(el):
            inner.append(block(child))
        div = ET.Element('div', {'class': 'sidebarblock site-callout'})
        div.append(inner)
        return div
    return el


def listing(pre):
    code = pre.find('code')
    lang = (code.get('class') or '').replace('language-', '') or 'text'
    title = code.attrib.pop('data-title', None)
    div = ET.Element('div', {'class': ' '.join(['listingblock'] + pre.get('class', '').split())})
    if title:
        ET.SubElement(div, 'div', {'class': 'title'}).text = title
    pre.set('class', 'highlight')
    code.set('class', f'language-{lang}')
    code.set('data-lang', lang)
    code.text = (code.text or '').rstrip('\n')
    ET.SubElement(div, 'div', {'class': 'content'}).append(pre)
    return div


def table(tbl, weights=None):
    if tbl.get('class'):
        return tbl
    rows = tbl.findall('.//tr')
    weights = weights or [1] * max(len(r) for r in rows)
    group = ET.Element('colgroup')
    for w in weights:
        ET.SubElement(group, 'col', style=f'width: {round(100 * w / sum(weights), 4):g}%;')
    tbl.insert(0, group)
    tbl.set('class', 'tableblock frame-all grid-all stretch')
    for r in rows:
        for cell in r:
            cell.attrib.pop('style', None)
            cell.set('class', 'tableblock halign-left valign-top')
            if cell.tag == 'td':
                p = ET.Element('p', {'class': 'tableblock'})
                p.text, cell.text = cell.text, None
                for child in list(cell):
                    cell.remove(child)
                    p.append(child)
                cell.append(p)
    return tbl


def alert(quote):
    first = quote.find('p')
    match = ALERT.match(first.text or '') if first is not None else None
    if not match:
        return quote
    kind = match.group(1).lower()
    first.text = first.text[match.end():]
    if not first.text and not len(first):
        quote.remove(first)
    div = ET.Element('div', {'class': f'admonitionblock {kind}'})
    tr = ET.SubElement(ET.SubElement(div, 'table'), 'tr')
    icon = ET.SubElement(tr, 'td', {'class': 'icon'})
    ET.SubElement(icon, 'i', {'class': f'fa icon-{kind}', 'title': kind.capitalize()}).text = ''
    cell = ET.SubElement(tr, 'td', {'class': 'content'})
    for child in list(quote):
        cell.append(block(child))
    return div
