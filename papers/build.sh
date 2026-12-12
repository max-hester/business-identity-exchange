#!/bin/sh
# Builds the PDF of each paper in this folder from its Markdown source.
#
#   sh papers/build.sh
#
# Needs python3 and weasyprint. Uses the Python "markdown" module if it is installed and a
# small converter of its own otherwise. The HTML made on the way is deleted again.

set -eu
cd "$(dirname "$0")"

AUTHOR="Max Hester"
DATE="2026-12-12"   # the date of the specification, BIX 1.1 Draft 1

for md in BIX-*.md; do
  base="${md%.md}"
  python3 - "$md" "$base.html" "$AUTHOR" "$DATE" <<'PY'
import html
import re
import sys

src, out, author, date = sys.argv[1:5]
text = open(src, encoding='utf-8').read()


def inline(s):
    s = html.escape(s, quote=False)
    s = re.sub(r'`([^`]+)`', r'<code>\1</code>', s)
    s = re.sub(r'\*\*([^*]+)\*\*', r'<strong>\1</strong>', s)
    s = re.sub(r'\[([^\]]+)\]\(([^)\s]+)\)', r'<a href="\2">\1</a>', s)
    return s


def cells(line):
    return [c.strip() for c in line.strip().strip('|').split('|')]


def tiny(md):
    """Headings, paragraphs, lists, tables, bold, code and links. Enough for these papers."""
    res, lines, i = [], md.split('\n'), 0
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
        elif re.match(r'#{1,3} ', line):
            n = len(line) - len(line.lstrip('#'))
            res.append('<h%d>%s</h%d>' % (n, inline(line[n:].strip()), n))
            i += 1
        elif line.startswith('|') and i + 1 < len(lines) and re.match(r'\|[\s:|-]+\|\s*$', lines[i + 1]):
            res.append('<table><thead><tr>%s</tr></thead><tbody>' % ''.join('<th>%s</th>' % inline(c) for c in cells(line)))
            i += 2
            while i < len(lines) and lines[i].startswith('|'):
                res.append('<tr>%s</tr>' % ''.join('<td>%s</td>' % inline(c) for c in cells(lines[i])))
                i += 1
            res.append('</tbody></table>')
        elif re.match(r'(- |\d+\. )', line):
            tag = 'ul' if line.startswith('- ') else 'ol'
            mark = r'- ' if tag == 'ul' else r'\d+\. '
            items = []
            while i < len(lines) and lines[i].strip() and not lines[i].startswith(('#', '|')):
                if re.match(mark, lines[i]):
                    items.append(re.sub('^' + mark, '', lines[i]))
                else:
                    items[-1] += ' ' + lines[i].strip()
                i += 1
            res.append('<%s>%s</%s>' % (tag, ''.join('<li>%s</li>' % inline(x) for x in items), tag))
        else:
            para = []
            while i < len(lines) and lines[i].strip() and not re.match(r'(#{1,3} |\||- |\d+\. )', lines[i]):
                para.append(lines[i].strip())
                i += 1
            res.append('<p>%s</p>' % inline(' '.join(para)))
    return '\n'.join(res)


try:
    import markdown
    body = markdown.markdown(text, extensions=['tables'])
except ImportError:
    body = tiny(text)

title = re.search(r'^# (.+)$', text, re.M).group(1).strip()
lang = 'de' if '.de.' in src else 'en'
kind = 'onepager' if 'onepager' in src else 'whitepaper'
page = '''<!DOCTYPE html>
<html lang="%s">
<head>
<meta charset="utf-8">
<title>%s</title>
<meta name="author" content="%s">
<meta name="dcterms.created" content="%s">
<meta name="dcterms.modified" content="%s">
<link rel="stylesheet" href="paper.css">
</head>
<body class="%s">
%s
</body>
</html>
''' % (lang, html.escape(title), html.escape(author), date, date, kind, body)
open(out, 'w', encoding='utf-8').write(page)
PY
  weasyprint "$base.html" "$base.pdf"
  rm -f "$base.html"
  echo "$base.pdf"
done
