"""Read an SAP BI export into a grid (list of rows, 26 cells each), whatever form it arrives in.

SAP's ".xls" is really an MHTML web page; Excel opens it but nothing else does. This reads the
HTML table straight out of it, so the server never needs Excel. Also reads real .xlsx and .zip.
Which export a grid is (zone or MU) is decided from its content, not its name: a scheduled mail
may name attachments anything.
"""
import email
import html
import io
import re
import zipfile

import openpyxl

WIDTH = 26

_TR = re.compile(r'<tr\b[^>]*>(.*?)</tr>', re.S | re.I)
_TD = re.compile(r'<t[dh]\b([^>]*)>(.*?)</t[dh]>', re.S | re.I)
_NUM = re.compile(r'x:num="([^"]*)"', re.I)
_SPAN = re.compile(r'colspan=["\']?(\d+)', re.I)
_TAG = re.compile(r'<[^>]+>')
_BR = re.compile(r'<br\s*/?>', re.I)


def _pad(row):
    row = list(row[:WIDTH])
    return row + [None] * (WIDTH - len(row))


def _html_grid(text):
    grid = []
    for tr in _TR.finditer(text):
        row = []
        for attrs, body in _TD.findall(tr.group(1)):
            m = _NUM.search(attrs)
            if m:
                try:
                    v = float(m.group(1))
                except ValueError:
                    v = None
            else:
                v = html.unescape(_TAG.sub('', _BR.sub('\n', body))).replace('\xa0', ' ').strip() or None
            row.append(v)
            s = _SPAN.search(attrs)
            if s:
                row += [None] * (int(s.group(1)) - 1)
        grid.append(_pad(row))
    return grid


def _mhtml_grid(raw):
    if raw[:4] == b'\xd0\xcf\x11\xe0':
        raise ValueError('a real old-style Excel 97 file; ask BI to send .xlsx or the web-page (MHTML) .xls')
    if b'MIME-Version' in raw[:200]:
        msg = email.message_from_bytes(raw)
        for part in msg.walk():
            if part.get_content_type() == 'text/html':
                body = part.get_payload(decode=True)
                charset = part.get_content_charset() or 'utf-8'
                return _html_grid(body.decode(charset, 'replace'))
        raise ValueError('no table inside the web-page file')
    return _html_grid(raw.decode('utf-8', 'replace'))      # plain .htm / .xls-as-html


def _xlsx_grid(raw):
    wb = openpyxl.load_workbook(io.BytesIO(raw), read_only=True, data_only=True)
    try:
        return [_pad(r) for r in wb.worksheets[0].iter_rows(values_only=True)]
    finally:
        wb.close()


def _normalise(grid):
    """Scheduled BI mails put extra lines ("Last Data Update") above the column names. Cut the top so the
    column names are always the 3rd row, as in a manual export, which is where lt_data looks for them."""
    for i, r in enumerate(grid[:30]):
        if any(isinstance(v, str) and (v.startswith('Closing') or 'Allocation' in v) for v in r):
            return grid if i == 2 else [grid[0], [None] * WIDTH] + grid[i:]
    return grid


def grids_from_file(name, raw):
    for n, g in _grids(name, raw):
        yield n, _normalise(g)


def _grids(name, raw):
    """Yield (name, grid) for every export inside one attachment or file."""
    low = name.lower()
    if low.endswith('.zip'):
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            for n in z.namelist():
                if not n.endswith('/'):
                    yield from _grids(n.split('/')[-1], z.read(n))
    elif low.endswith('.xlsx') or low.endswith('.xlsm'):
        yield name, _xlsx_grid(raw)
    elif low.endswith(('.xls', '.mht', '.mhtml', '.htm', '.html')):
        yield name, _mhtml_grid(raw)


def kind_of(grid):
    """'zone' (hub to branches), 'mu' (MU to hub) or None."""
    for r in grid[:8]:
        a = (str(r[0]).strip() if r[0] is not None else '')
        if a == 'Zone':
            return 'zone'
        if a == 'Sales Office (AR)':
            return 'mu'
    return None
