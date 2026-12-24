"""Long Tail data: pick the exports, work out the period, check the dates, build the four reports.

Mirrors the Power Query code in "Long tail gaps\\Power Query M source" rule for rule, so the two
tools give the same rows and numbers. Change a rule in both places.
"""
import calendar
import datetime as dt
import os
import re

import openpyxl

FILL_THRESHOLD = 0.7     # pFillThreshold
SKU_THRESHOLD = 0.6      # pThreshold
TOP_N = 20               # pTopN
MIN_INV_DAYS = 4.5       # pMinInvDays
HEADER_ROWS = 12         # rows searched for the column names

MONTHS = {}
for _i in range(1, 13):
    for _w in (calendar.month_name[_i].lower(), calendar.month_abbr[_i].lower()):
        MONTHS[_w] = _i
MONTHS['sept'] = 9


class NotMade(Exception):
    """A report must not be built from these files."""


# ---------------------------------------------------------------- period

def parse_name(name):
    """(month, day or None, year or None) written in a file name, else None."""
    words = [w for w in re.split(r'[ _\-().,]+', os.path.splitext(name)[0].lower()) if w]
    if 'zone' in words:                       # "zone 1 to 10" is not a date
        i = words.index('zone')
        if words[i + 2:i + 3] == ['to']:
            del words[i:i + 4]
    found = None
    for i, w in enumerate(words):
        if w not in MONTHS:
            continue
        day = year = None
        if i > 0:
            prev = words[i - 2] if i > 1 and words[i - 1] in ('st', 'nd', 'rd', 'th') else words[i - 1]
            m = re.fullmatch(r'(\d{1,2})[a-z]{0,2}', prev)       # also a typed slip such as "23h"
            if m:
                day = int(m.group(1))
        if i + 1 < len(words) and re.fullmatch(r'20\d\d', words[i + 1]):
            year = int(words[i + 1])
        found = (MONTHS[w], day, year)
    return found


def _text(v):
    return '' if v is None else str(v).strip()


def period_of(grid, name):
    """The period comes from the file name; the column names must agree on the month."""
    said = parse_name(name)
    if not said:
        raise NotMade(f'"{name}": no month in the file name (e.g. "till 30 Nov 2026" or "Nov 2026").')
    month, day, year = said
    # some exports carry "Last Data Update" rows above the column names, so look further down
    headers = [' '.join(_text(v).split()) for row in grid[:HEADER_ROWS] for v in row]
    labelled = []
    for h in headers:
        w = h.upper().split()
        if len(w) >= 2 and re.fullmatch(r'20\d\d', w[-1]) and w[-2].lower() in MONTHS:
            labelled.append((h, MONTHS[w[-2].lower()], int(w[-1])))
    current = [x for x in labelled if 'CMLY' not in x[0].upper()]
    if not current:
        raise NotMade(f'"{name}": could not read the month from the column names.')
    if year is None:
        year = current[0][2]
    for h, m, y in labelled:
        want = year - 1 if 'CMLY' in h.upper() else year
        if (m, y) != (month, want):
            raise NotMade(f'File is of a different month: "{name}" says {calendar.month_abbr[month].upper()} {year} '
                          f'but its column "{h}" says otherwise.')
    in_month = calendar.monthrange(year, month)[1]
    day = in_month if day is None else day
    if not 1 <= day <= in_month:
        raise NotMade(f'"{name}": the file name has an impossible date.')
    as_of = dt.date(year, month, day)

    warnings = []
    stock = None
    for h in headers:
        parts = [p for p in re.sub(r'[^0-9.]', '', h).split('.') if p]
        if h.upper().startswith('CLOSING') and len(parts) >= 3:
            stock = dt.date(int(parts[2]), int(parts[1]), int(parts[0]))
            break
    if stock is None:
        warnings.append(f'"{name}": no closing-stock date in the column names. Check the stock figures by hand.')
    elif stock != as_of:
        warnings.append(f'"{name}": file name says {as_of:%d.%m.%Y} but closing stock is dated {stock:%d.%m.%Y}. '
                        'Check the inventory / stock figures by hand.')
    return {
        'as_of': as_of, 'day': day, 'in_month': in_month, 'factor': day / in_month,
        'full': day == in_month, 'month_full': calendar.month_name[month], 'year': year,
        'label': f'{calendar.month_abbr[month].upper()} {year}',
        'prev_label': f'{calendar.month_abbr[month].upper()} {year - 1}',
        'warnings': warnings,
    }


# ---------------------------------------------------------------- files

def pick_file(folder, pattern, need_date=False):
    """Newest period named in the file name wins, then the newest file."""
    best = None
    for n in os.listdir(folder):
        low = n.lower()
        if (n.startswith('~') or not low.endswith('.xlsx') or pattern.lower() not in low
                or low.endswith('.converting.xlsx')):
            continue
        said = parse_name(n)
        modified = dt.datetime.fromtimestamp(os.path.getmtime(os.path.join(folder, n)))
        key = (dt.date.min, modified)
        if said:
            month, day, year = said
            if year is None:
                year = modified.year - (1 if month > modified.month else 0)
            last = calendar.monthrange(year, month)[1]
            key = (dt.date(year, month, min(day or last, last)), modified)
        elif need_date:
            continue
        if best is None or key > best[0]:
            best = (key, n)
    return best[1] if best else None


def read_grid(path):
    wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
    try:
        return [list(r) + [None] * (26 - len(r)) for r in wb.worksheets[0].iter_rows(values_only=True)]
    finally:
        wb.close()


def num(v):
    if v is None:
        return 0.0
    if isinstance(v, (int, float)):
        return float(v)
    try:
        return float(v)
    except ValueError:
        d = re.sub(r'[^0-9.\-]', '', str(v))
        return 0.0 if d in ('', '-', '.') else float(d)


def is_hub(branch):
    return branch.strip().upper().endswith('HUB')


def sort_key(branch):
    return branch.replace('-', '').replace('–', '').upper()


def zone_rows(grid):
    out = []
    for r in grid:
        zone, code, branch = (_text(r[0]), _text(r[1]), _text(r[2]))
        if zone in ('', 'Zone') or branch in ('', 'Result') or code == 'Result':
            continue
        out.append({'zone': zone, 'code': code, 'branch': branch, 'product': _text(r[4]), 'sku': _text(r[5]),
                    'desc': _text(r[6]), 'plan': num(r[9]), 'alloc': num(r[10]), 'disp': num(r[14]),
                    'inv': num(r[18]), 'cmcy': num(r[22]), 'cmly': num(r[23])})
    return out


def mu_rows(grid):
    out = []
    for r in grid:
        code, hub, sku = _text(r[0]), _text(r[1]), _text(r[4])
        if code in ('', 'Result', 'Sales Office (AR)') or hub in ('', 'Result') or sku in ('', 'Result'):
            continue
        out.append({'code': code, 'hub': hub, 'product': _text(r[3]), 'sku': sku, 'desc': _text(r[5]),
                    'alloc': num(r[8]), 'disp': num(r[15])})
    return out


# ---------------------------------------------------------------- reports

MEASURES = ('plan', 'alloc', 'disp', 'inv', 'cmcy', 'cmly')


def _total(rows):
    out = {}
    for k in MEASURES:
        vals = [r[k] for r in rows if r[k] is not None]
        out[k] = sum(vals) if vals else None
    return out


def branch_report(rows, per):
    groups = {}
    for r in rows:
        groups.setdefault((r['zone'], r['branch']), []).append(r)
    branches = []
    for (zone, branch), rs in groups.items():
        t = _total(rs)
        if is_hub(branch):
            t['alloc'] = t['disp'] = t['inv'] = None
        branches.append(dict(t, zone=zone, branch=branch))
    out = []
    for zone in sorted({b['zone'] for b in branches}, reverse=True):
        mine = sorted((b for b in branches if b['zone'] == zone), key=lambda b: sort_key(b['branch']))
        for i, b in enumerate(mine):
            out.append(dict(b, label=zone if i == 0 else ''))
        out.append(dict(_total(mine), label=f'{zone} Total', branch=''))
    out.append(dict(_total(branches), label='ALL-INDIA', branch=''))
    f, days = per['factor'], per['in_month']
    for r in out:
        a, p, inv = r['alloc'], r['plan'], r['inv']
        r['exp_disp'] = None if a is None else a * f
        r['fill'] = None if not a else r['disp'] / (a * f)
        r['inv_days'] = None if inv is None or not p else inv / p * days
        r['exp_sales'] = None if p is None else p * f
        r['adherence'] = None if not p else r['cmcy'] / (p * f)
    return out


def hub_plan(rows):
    out = {}
    for r in rows:
        out[(r['zone'], r['sku'])] = out.get((r['zone'], r['sku']), 0.0) + r['plan']
    return out


def slow_selling(rows, per):
    groups = {}
    for r in rows:
        if is_hub(r['branch']) or not (r['inv'] > 0 and r['plan'] > 0):
            continue
        if r['inv'] / r['plan'] * per['in_month'] < MIN_INV_DAYS:
            continue
        exp = r['plan'] * per['factor']
        adh = r['cmcy'] / exp
        if adh < SKU_THRESHOLD:
            groups.setdefault((r['zone'], r['branch']), []).append(dict(r, expected=exp, ratio=adh))
    out = []
    keys = sorted(groups, key=lambda k: sort_key(k[1]))
    keys.sort(key=lambda k: k[0], reverse=True)
    for k in keys:
        out += sorted(groups[k], key=lambda r: (-r['plan'], -r['inv'], r['ratio'], r['sku']))[:TOP_N]
    return out


def hub_to_branch_fill(rows, per):
    rows = [r for r in rows if r['sku']]
    stock, flow = {}, {}
    for r in rows:
        k = (r['zone'], r['sku'])
        if is_hub(r['branch']):
            stock[k] = stock.get(k, 0.0) + r['inv']
        else:
            x = flow.setdefault(k, {'zone': r['zone'], 'sku': r['sku'], 'product': r['product'],
                                    'desc': r['desc'], 'alloc': 0.0, 'disp': 0.0})
            x['alloc'] += r['alloc']
            x['disp'] += r['disp']
    plan = hub_plan(rows)
    groups = {}
    for k, x in flow.items():
        p, s = plan.get(k, 0.0), stock.get(k, 0.0)
        if not (x['alloc'] > 0 and p > 0) or s / p * per['in_month'] < MIN_INV_DAYS:
            continue
        exp = x['alloc'] * per['factor']
        fill = x['disp'] / exp
        if fill < FILL_THRESHOLD:
            groups.setdefault(x['zone'], []).append(dict(x, plan=p, stock=s, expected=exp, ratio=fill))
    out = []
    for z in sorted(groups, reverse=True):
        out += sorted(groups[z], key=lambda r: (-r['plan'], -r['stock'], r['ratio'], r['sku']))[:TOP_N]
    return out


def mu_to_hub_fill(mu, rows, per, mu_name):
    hubs = {}
    for r in rows:
        if is_hub(r['branch']):
            hubs[r['code']] = r['zone']
    if not hubs:
        raise NotMade('No zonal hub rows in the hub-to-branch export.')
    orphans = sorted({r['code'] for r in mu if r['code'] not in hubs})
    if orphans:
        raise NotMade(f'These hubs are in "{mu_name}" but missing from the hub-to-branch export: {", ".join(orphans)}.')
    plan = hub_plan(rows)
    groups = {}
    for r in mu:
        if not r['alloc'] > 0:
            continue
        exp = r['alloc'] * per['factor']
        fill = r['disp'] / exp
        if fill < FILL_THRESHOLD:
            p = plan.get((hubs[r['code']], r['sku']), 0.0)
            groups.setdefault((r['product'], r['hub']), []).append(dict(r, plan=p, expected=exp, ratio=fill))
    out = []
    for k in sorted(groups):
        out += sorted(groups[k], key=lambda r: (-r['plan'], r['ratio'], r['sku']))[:TOP_N]
    return out
