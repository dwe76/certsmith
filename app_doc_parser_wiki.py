# app_doc_parser_wiki.py
#
# Enthält die Logik zur Umwandlung von MediaWiki-ähnlichem Markup in HTML
# für die interne Dokumentationsanzeige des CertManagers.

import re
from html import escape


def _slugify_heading(text: str) -> str:
    """Erzeugt eine einfache ID aus einer Überschrift (für interne Anker)."""
    text = text.strip().lower()
    # Umlaute grob ersetzen (optional erweiterbar)
    replacements = {
        "ä": "ae",
        "ö": "oe",
        "ü": "ue",
        "ß": "ss",
    }
    for k, v in replacements.items():
        text = text.replace(k, v)
    # Nur Buchstaben, Zahlen, - und _
    text = re.sub(r"[^a-z0-9\-_\s]", "", text)
    text = re.sub(r"\s+", "-", text)
    if not text:
        text = "section"
    return f"sec-{text}"


def wiki_to_html(text: str) -> str:
    """Sehr einfacher MediaWiki-ähnlicher Renderer für Doku-Zwecke.

    Unterstützt u.a.:
    - Überschriften: = H1 =, == H2 ==, === H3 === (mit IDs für Anker)
    - Fett: '''text'''
    - Kursiv: ''text''
    - Ungeordnete Listen: * Item, ** Unterliste (einfach)
    - Geordnete Listen: # Item, ## Unterliste (einfach)
    - Tabellen (vereinfachtes MediaWiki-Format):
        {| class="wikitable"
        ! Kopf1 !! Kopf2
        |-
        | Zelle1 || Zelle2
        |}
    - Externe Links: [https://example.org Text]
    - Interne Anker-Links: [[#sec-foo|Linktext]] → <a href="#sec-foo">Linktext</a>

    Achtung: kein vollständiger MediaWiki-Ersatz!
    """

    # Zuerst alles escapen
    text = escape(text)

    # ---------------------------------------------------
    # Überschriften mit IDs für interne Anker
    # ---------------------------------------------------
    def repl_h4(m):
        title = m.group(1)
        h_id = _slugify_heading(title)
        return f'<h4 id="{h_id}">{title}</h4>'

    def repl_h3(m):
        title = m.group(1)
        h_id = _slugify_heading(title)
        return f'<h3 id="{h_id}">{title}</h3>'

    def repl_h2(m):
        title = m.group(1)
        h_id = _slugify_heading(title)
        return f'<h2 id="{h_id}">{title}</h2>'

    def repl_h1(m):
        title = m.group(1)
        h_id = _slugify_heading(title)
        return f'<h1 id="{h_id}">{title}</h1>'

    text = re.sub(r'^====\s*(.+?)\s*====\s*$', repl_h4, text, flags=re.MULTILINE)
    text = re.sub(r'^===\s*(.+?)\s*===\s*$', repl_h3, text, flags=re.MULTILINE)
    text = re.sub(r'^==\s*(.+?)\s*==\s*$', repl_h2, text, flags=re.MULTILINE)
    text = re.sub(r'^=\s*(.+?)\s*=\s*$', repl_h1, text, flags=re.MULTILINE)

    # ---------------------------------------------------
    # Fett & Kursiv
    # ---------------------------------------------------
    text = re.sub(r"'''''(.*?)'''''", r'<strong><em>\1</em></strong>', text)
    text = re.sub(r"'''(.*?)'''", r'<strong>\1</strong>', text)
    text = re.sub(r"''(.*?)''", r'<em>\1</em>', text)

    # ---------------------------------------------------
    # Externe Links: [url Text]
    # ---------------------------------------------------
    def repl_link(m):
        url = m.group(1)
        label = m.group(2) or m.group(1)
        return f'<a href="{url}" target="_blank" rel="noopener">{label}</a>'

    text = re.sub(r'\[(https?://[^\s\]]+)(?:\s+([^\]]+))?\]', repl_link, text)

    # ---------------------------------------------------
    # Interne Anker-Links: [[#id|Text]]
    # (id sollte zu unseren Überschriften-IDs passen, z.B. sec-foo)
    # ---------------------------------------------------
    def repl_internal_anchor(m):
        anchor = m.group(1)
        label = m.group(2) or m.group(1)
        return f'<a href="#{anchor}">{label}</a>'

    text = re.sub(r'\[\[#([a-zA-Z0-9\-_]+)\|([^\]]+)\]\]', repl_internal_anchor, text)
    # Optional: [[#id]] ohne expliziten Text
    text = re.sub(r'\[\[#([a-zA-Z0-9\-_]+)\]\]', r'<a href="#\1">#\1</a>', text)

    # ---------------------------------------------------
    # Zeilenweise Verarbeitung für Listen und Tabellen
    # ---------------------------------------------------
    lines = text.splitlines()
    html_lines = []

    in_ul = 0      # 0=kein UL, 1=UL, 2=verschachtelt (vereinfacht)
    in_ol = 0      # analog für OL
    in_table = False

    def close_lists():
        nonlocal in_ul, in_ol, html_lines
        if in_ul == 2:
            html_lines.append('</ul>')
            in_ul = 1
        if in_ul == 1:
            html_lines.append('</ul>')
            in_ul = 0
        if in_ol == 2:
            html_lines.append('</ol>')
            in_ol = 1
        if in_ol == 1:
            html_lines.append('</ol>')
            in_ol = 0

    for line in lines:
        stripped = line.lstrip()

        # ---------------------------
        # Tabellen-Logik
        # ---------------------------
        if in_table:
            if stripped.startswith('|}'):
                # Tabelle schließen
                html_lines.append('</table>')
                in_table = False
                continue

            # Zeilen innerhalb der Tabelle
            if stripped.startswith('!'):
                # Header-Zeile
                cells = stripped.lstrip('!').split('!!')
                cells = [c.strip() for c in cells]
                ths = ''.join(f'<th>{c}</th>' for c in cells)
                html_lines.append(f'<tr>{ths}</tr>')
                continue
            elif stripped.startswith('|-'):
                # Zeilentrenner – in diesem einfachen Modell ignorieren wir ihn,
                # da wir jede Zeile direkt als <tr> schreiben.
                continue
            elif stripped.startswith('|'):
                # Datenzeile
                cells = stripped.lstrip('|').split('||')
                cells = [c.strip() for c in cells]
                tds = ''.join(f'<td>{c}</td>' for c in cells)
                html_lines.append(f'<tr>{tds}</tr>')
                continue
            else:
                # Zeilen ohne Wiki-Syntax innerhalb der Tabelle – einfache Fallback-Zelle
                if stripped:
                    html_lines.append(f'<tr><td>{stripped}</td></tr>')
                continue

        # Tabellen-Beginn
        if stripped.startswith('{|'):
            close_lists()
            # Sehr einfache Tabelle, optional könnten wir Klassen aus stripped ableiten
            html_lines.append('<table class="table table-bordered table-sm">')
            in_table = True
            continue

        # ---------------------------
        # Listen-Logik
        # ---------------------------
        if stripped.startswith('**'):
            # verschachtelte UL (einfach gehalten)
            if in_ul < 2:
                if in_ul == 0:
                    close_lists()  # andere Listentypen schließen
                    html_lines.append('<ul>')
                html_lines.append('<ul>')
                in_ul = 2
            item = stripped.lstrip('*').strip()
            html_lines.append(f'<li>{item}</li>')
            continue
        elif stripped.startswith('*'):
            # einfache UL
            if in_ul == 0:
                close_lists()
                html_lines.append('<ul>')
                in_ul = 1
            elif in_ul == 2:
                html_lines.append('</ul>')
                in_ul = 1
            item = stripped.lstrip('*').strip()
            html_lines.append(f'<li>{item}</li>')
            continue
        elif stripped.startswith('##'):
            # verschachtelte OL (einfach)
            if in_ol < 2:
                if in_ol == 0:
                    close_lists()
                    html_lines.append('<ol>')
                html_lines.append('<ol>')
                in_ol = 2
            item = stripped.lstrip('#').strip()
            html_lines.append(f'<li>{item}</li>')
            continue
        elif stripped.startswith('#'):
            # einfache OL
            if in_ol == 0:
                close_lists()
                html_lines.append('<ol>')
                in_ol = 1
            elif in_ol == 2:
                html_lines.append('</ol>')
                in_ol = 1
            item = stripped.lstrip('#').strip()
            html_lines.append(f'<li>{item}</li>')
            continue
        else:
            # Keine Listenzeile → offene Listen schließen
            close_lists()

        # ---------------------------
        # Normale Zeilen / Leerzeilen
        # ---------------------------
        if stripped == '':
            html_lines.append('')
        else:
            html_lines.append(line)

    # Am Ende evtl. offene Strukturen schließen
    if in_table:
        html_lines.append('</table>')
    close_lists()

    text = '\n'.join(html_lines)

    # ---------------------------------------------------
    # Absätze: leere Zeilen trennen Blöcke
    # ---------------------------------------------------
    paragraphs = []
    buffer = []

    def flush_buffer():
        if buffer:
            block = '\n'.join(buffer).strip()
            if block:
                paragraphs.append(f'<p>{block}</p>')
            buffer.clear()

    for line in text.splitlines():
        # Block-Elemente, die nicht in <p> eingewickelt werden sollen
        if line.strip() == '':
            flush_buffer()
            continue
        if re.match(r'^\s*<(h[1-6]|ul|ol|li|/ul|/ol|table|tr|th|td|/table|/tr|/th|/td)', line.strip()):
            flush_buffer()
            paragraphs.append(line)
        else:
            buffer.append(line)

    flush_buffer()
    return '\n'.join(paragraphs)

