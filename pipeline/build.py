"""Raw SAP exports -> one encrypted snapshot per day, plus an index for the dashboard.

Every snapshot is month-to-date: the file of 5 Dec morning holds 1-4 Dec, so it is saved as 4 Dec.
A snapshot keeps the cleaned rows as well as the four reports, so a file that arrives late (say the
MU file a day after the zone files) is merged into the stored snapshot and the reports rebuilt.

The report rules are lt_data.py, a copy of Tools/longtail_engine/lt_data.py. Change a rule there
and copy the file here too.
"""
import base64
import calendar
import datetime as dt
import gzip
import hashlib
import hmac
import json
import os
import re
import shutil

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import lt_data as D
import readers as R

ITERATIONS = 250_000
KEEP_DAILY_MONTHS = 3          # older months keep only their last snapshot (+ the daily trend in the index)
SPARE = 'spare.key'


# ---------------------------------------------------------------- encryption

class Vault:
    """AES-256-GCM. Key = PBKDF2-SHA256(password, salt). Browser decrypts with WebCrypto.

    Changing the password: every run leaves a spare key beside the data folder (SPARE), which is the data key
    locked with SCRIPT_KEY. When DASH_PASSWORD no longer fits, the spare key opens the data and all of it is
    locked again with the new password. If anything is wrong, the run stops and the stored files stay as they were.
    """

    def __init__(self, folder, password, script_key=None):
        self.folder = folder
        self.relocked = 0
        # the spare key is stored in a public place, so a short, guessable SCRIPT_KEY must not lock it
        script_key = (script_key or '').strip()
        script_key = script_key if len(script_key) >= 32 else ''
        info_path = os.path.join(folder, 'keyinfo.json')
        if os.path.exists(info_path):
            with open(info_path) as f:
                info = json.load(f)
            salt = base64.b64decode(info['salt'])
            for word in dict.fromkeys((password, password.strip())):      # a space or line end pasted by mistake
                self.key = self._derive(word, salt, info['iterations'])
                if self._check(self.key) == info['check']:
                    break
            else:
                self._change_password(password.strip(), info, script_key)
        else:
            os.makedirs(folder, exist_ok=True)
            self.key = self._new_lock(folder, password.strip())
        if script_key:
            self._save_spare(script_key)

    @staticmethod
    def _derive(password, salt, iterations):
        return hashlib.pbkdf2_hmac('sha256', password.encode(), salt, iterations, 32)

    @staticmethod
    def _check(key):
        return hashlib.sha256(key).hexdigest()[:16]

    def _new_lock(self, folder, password):
        """A new salt and key; writes keyinfo.json into the folder."""
        if not password:
            raise SystemExit('DASH_PASSWORD is empty.')
        salt = os.urandom(16)
        key = self._derive(password, salt, ITERATIONS)
        with open(os.path.join(folder, 'keyinfo.json'), 'w') as f:
            json.dump({'salt': base64.b64encode(salt).decode(), 'iterations': ITERATIONS, 'check': self._check(key)}, f)
        return key

    # ---- spare key

    def _spare_path(self):
        return os.path.join(os.path.dirname(os.path.abspath(self.folder)), SPARE)

    @staticmethod
    def _spare_lock(script_key, salt):
        return AESGCM(hmac.new(script_key.encode(), b'LT dashboard spare key' + salt, 'sha256').digest())

    def _save_spare(self, script_key):
        salt, iv = os.urandom(16), os.urandom(12)
        with open(self._spare_path(), 'wb') as f:
            f.write(b'LTS1' + salt + iv + self._spare_lock(script_key, salt).encrypt(iv, self.key, None))

    def _open_spare(self, script_key, check):
        """The key of the stored data, or None."""
        if not script_key or not os.path.exists(self._spare_path()):
            return None
        with open(self._spare_path(), 'rb') as f:
            raw = f.read()
        try:
            key = self._spare_lock(script_key, raw[4:20]).decrypt(raw[20:32], raw[32:], None)
        except (InvalidTag, ValueError):
            return None
        return key if self._check(key) == check else None

    def _change_password(self, password, info, script_key):
        old = self._open_spare(script_key, info['check'])
        if not old:
            raise SystemExit('DASH_PASSWORD does not open the stored data, and there is no spare key that fits '
                             'SCRIPT_KEY. Nothing was changed. Put the previous DASH_PASSWORD back and run once; '
                             'after that run the password can be changed.')
        new, was = self.folder + '.new', self.folder + '.old'
        for d in (new, was):
            if os.path.exists(d):
                shutil.rmtree(d)
        os.makedirs(new)
        key = self._new_lock(new, password)
        names = sorted(n for n in os.listdir(self.folder) if n != 'keyinfo.json')
        for n in names:
            with open(os.path.join(self.folder, n), 'rb') as f:
                raw = f.read()
            if not n.endswith('.bin'):
                with open(os.path.join(new, n), 'wb') as f:
                    f.write(raw)
                continue
            try:
                body = AESGCM(old).decrypt(raw[4:16], raw[16:], None)
            except (InvalidTag, ValueError):
                raise SystemExit(f'Password NOT changed: the stored file {n} could not be opened. Nothing was changed.')
            iv = os.urandom(12)
            with open(os.path.join(new, n), 'wb') as f:
                f.write(raw[:4] + iv + AESGCM(key).encrypt(iv, body, None))
            with open(os.path.join(new, n), 'rb') as f:       # read it back before trusting it
                again = f.read()
            if AESGCM(key).decrypt(again[4:16], again[16:], None) != body:
                raise SystemExit(f'Password NOT changed: {n} did not read back the same. Nothing was changed.')
        if sorted(n for n in os.listdir(new) if n != 'keyinfo.json') != names:
            raise SystemExit('Password NOT changed: some files are missing from the new copy. Nothing was changed.')
        os.rename(self.folder, was)
        os.rename(new, self.folder)
        shutil.rmtree(was)
        self.key = key
        self.relocked = sum(n.endswith('.bin') for n in names)

    def save(self, name, obj):
        iv = os.urandom(12)
        body = gzip.compress(json.dumps(obj, separators=(',', ':')).encode(), 9)
        with open(os.path.join(self.folder, name), 'wb') as f:
            f.write(b'LTD1' + iv + AESGCM(self.key).encrypt(iv, body, None))

    def load(self, name, default=None):
        path = os.path.join(self.folder, name)
        if not os.path.exists(path):
            return default
        raw = open(path, 'rb').read()
        return json.loads(gzip.decompress(AESGCM(self.key).decrypt(raw[4:16], raw[16:], None)))


# ---------------------------------------------------------------- period of one export

def _closing_date(grid):
    for v in grid[2]:
        h = ' '.join(str(v or '').split())
        if h.upper().startswith('CLOSING'):
            m = re.search(r'(\d{2})\.(\d{2})\.(\d{4})', h)
            if m:
                return dt.date(int(m.group(3)), int(m.group(2)), int(m.group(1)))
    return None


def _header_month(grid):
    for v in grid[2]:
        w = ' '.join(str(v or '').split()).upper().split()
        if len(w) >= 2 and 'CMLY' not in w and re.fullmatch(r'20\d\d', w[-1]) and w[-2].lower() in D.MONTHS:
            return D.MONTHS[w[-2].lower()], int(w[-1])
    return None


def rolled_over(grid):
    """The last day of the old month, if the closing stock is dated that day but a heading already
    names the next month (what BI may send on the 1st). Else None."""
    stock = _closing_date(grid)
    if not stock or (stock + dt.timedelta(days=1)).month == stock.month:
        return None
    nxt = stock + dt.timedelta(days=1)
    for v in grid[2]:
        w = ' '.join(str(v or '').split()).upper().split()
        if len(w) >= 2 and 'CMLY' not in w and re.fullmatch(r'20\d\d', w[-1]) and w[-2].lower() in D.MONTHS \
                and (int(w[-1]), D.MONTHS[w[-2].lower()]) == (nxt.year, nxt.month):
            return stock
    return None


def same_month_figures(new, old, keys, fixed, running):
    """Do these rows carry on from an earlier day of the same month? The plan (or allocation) of each row
    stays as it was, and the month-to-date total has not dropped. A real new month fails both."""
    was = {}
    for r in old:
        k = tuple(r[x] for x in keys)
        was[k] = was.get(k, 0.0) + r[fixed]
    now = {}
    for r in new:
        k = tuple(r[x] for x in keys)
        now[k] = now.get(k, 0.0) + r[fixed]
    base = sum(was.values())
    before = sum(r[running] for r in old)
    if base <= 0 or before <= 0:
        return False
    moved = sum(abs(now.get(k, 0.0) - was.get(k, 0.0)) for k in set(was) | set(now))
    return moved <= 0.05 * base and sum(r[running] for r in new) >= 0.97 * before


def relabel(grid, stock):
    """The same grid with every month heading set to the closing-stock month (last year for CMLY)."""
    head = []
    for v in grid[2]:
        w = ' '.join(str(v or '').split()).split()
        if len(w) >= 2 and re.fullmatch(r'20\d\d', w[-1]) and w[-2].lower() in D.MONTHS:
            year = stock.year - (1 if 'CMLY' in ' '.join(w).upper() else 0)
            v = ' '.join(w[:-2] + [calendar.month_abbr[stock.month].upper(), str(year)])
        head.append(v)
    return grid[:2] + [head] + grid[3:]


def period(name, grid, received=None):
    """Work out 'as of' for one export, then let lt_data check it exactly as the desktop tool does.

    The day comes from the file name if it has one ("till 4 Dec 2026"), else from the closing-stock date
    in the column names: SAP dates that column with the last day loaded, which is also the last day of
    sales in the file (a BI mail of 12 Dec holds sales and stock up to 11 Dec). Else the mail date - 1.
    """
    hm = _header_month(grid)
    if not hm:
        raise D.NotMade(f'"{name}": could not read the month from the column names.')
    month, year = hm
    said = D.parse_name(name)
    stock = _closing_date(grid)
    if said and said[1] and said[0] == month:
        day = said[1]
    else:
        ref = stock or ((received or dt.date.today()) - dt.timedelta(days=1))
        first = dt.date(year, month, 1)
        last = dt.date(year, month, calendar.monthrange(year, month)[1])
        if ref < first:
            raise D.NotMade(f'"{name}" is for {calendar.month_abbr[month].upper()} {year} but its data runs only to '
                            f'{ref:%d.%m.%Y}, before that month began. The previous month\'s last day is missing: '
                            'ask BI to use "yesterday" as the key date, or mail that month\'s full file by hand.')
        day = min(ref, last).day
    synth = f'till {day} {calendar.month_abbr[month]} {year}'
    per = D.period_of(grid, synth)
    if stock and stock == per['as_of']:
        per['warnings'] = [w for w in per['warnings'] if 'closing stock is dated' not in w]
    else:
        per['warnings'] = [w.replace(f'"{synth}"', f'"{name}" (read as {synth})') for w in per['warnings']]
    per['as_of'] = per['as_of'].isoformat()
    return per


def mu_extra(grid):
    """MU rows with the hub's own stock and pending figures, which lt_data does not keep."""
    out = []
    for r in grid:
        code, hub, sku = (str(r[0] or '').strip(), str(r[1] or '').strip(), str(r[4] or '').strip())
        if code in ('', 'Result', 'Sales Office (AR)') or hub in ('', 'Result') or sku in ('', 'Result'):
            continue
        out.append({'code': code, 'hub': hub, 'product': str(r[3] or '').strip(), 'sku': sku,
                    'desc': ' '.join(str(r[5] or '').split()), 'hoplan': D.num(r[7]), 'alloc': D.num(r[8]),
                    'disp': D.num(r[15]), 'transit': D.num(r[16]), 'pending': D.num(r[19]),
                    'stock': D.num(r[20])})
    return out


# ---------------------------------------------------------------- snapshot

Z_KEYS = ('zone', 'code', 'branch', 'product', 'sku', 'desc', 'plan', 'alloc', 'disp', 'inv', 'cmcy', 'cmly')
M_KEYS = ('code', 'hub', 'product', 'sku', 'desc', 'hoplan', 'alloc', 'disp', 'transit', 'pending', 'stock')


def _pack(rows, keys):
    """Rows as arrays, strings replaced by numbers into one table: about a fifth of the size."""
    strings, idx, out = [], {}, []
    for r in rows:
        if all(not r[k] for k in keys if not isinstance(r[k], str)):
            continue                       # nothing in any figure: leave out
        a = []
        for k in keys:
            v = r[k]
            if isinstance(v, str):
                if v not in idx:
                    idx[v] = len(strings)
                    strings.append(v)
                a.append(idx[v])
            else:
                a.append(round(v, 2) if v % 1 else int(v))
        out.append(a)
    return {'keys': keys, 'strings': strings, 'rows': out}


def _unpack(p):
    s = p['strings']
    keys = p['keys']
    return [{k: (s[v] if isinstance(v, int) and k in ('zone', 'code', 'branch', 'product', 'sku', 'desc', 'hub')
                 else float(v)) for k, v in zip(keys, a)} for a in p['rows']]


def _clean(o):
    if isinstance(o, float):
        return round(o, 4)
    if isinstance(o, dict):
        return {k: _clean(v) for k, v in o.items()}
    if isinstance(o, list):
        return [_clean(v) for v in o]
    return o


def plan_filtered(rows):
    """True if BI left out the rows without a sales plan. They are normally about a sixth of the rows
    (17% in Nov 2026, against 0.2% in the filtered files of 21 Dec 2026)."""
    return sum(not r['plan'] for r in rows) < 0.02 * len(rows)


def build_reports(snap):
    """Re-run the four reports on the stored rows. Called whenever a part of the snapshot changes."""
    per = dict(snap['per'])
    rows = _unpack(snap['zone']) if snap.get('zone') else []
    warnings = list(snap['per']['warnings'])
    rep = {}
    zones = sorted({r['zone'] for r in rows})
    if rows:
        if len(zones) != 14:
            warnings.append(f'The zone files hold {len(zones)} zones, not 14: '
                            f'{"only one of the two zone files has come" if len(zones) < 14 else "check them"}.')
        rep['branch'] = D.branch_report(rows, per)
        if plan_filtered(rows):
            warnings.append('NOT MADE - Hub to Branch Fill Rate: the zone files hold only SKUs with a sales plan. '
                            'Most zonal hub rows have no plan, so hub stock and part of the allocation and dispatch '
                            'are missing. Remove the "sales plan" filter / zero suppression in the BI schedule. '
                            'Fill rates and "Where the chain breaks" for this day are not reliable.')
        else:
            rep['hub'] = D.hub_to_branch_fill(rows, per)
        no_hub = sorted(set(zones) - {r['zone'] for r in rows if D.is_hub(r['branch'])})
        if no_hub:
            warnings.append(f'No zonal hub rows for: {", ".join(no_hub)}. Their MU to hub figures are left out.')
        rep['sku'] = D.slow_selling(rows, per)
    if snap.get('mu') and rows:
        mper = dict(snap['mu_per'])
        mu = [{k: r[k] for k in ('code', 'hub', 'product', 'sku', 'desc', 'alloc', 'disp')}
              for r in _unpack(snap['mu'])]
        warnings += [w for w in mper['warnings'] if w not in warnings]
        if mper['as_of'] != per['as_of']:
            warnings.append(f'The MU file is as on {mper["as_of"]}, the zone files as on {per["as_of"]}.')
        try:
            rep['mu'] = D.mu_to_hub_fill(mu, rows, mper, snap['sources'].get('mu', 'MU file'))
        except D.NotMade as e:
            warnings.append(f'NOT MADE - MU to Hub Fill Rate: {e}')
    elif rows:
        warnings.append('NOT MADE - MU to Hub Fill Rate: the MU to hub file for this day has not come.')
    if not rows:
        warnings.append('NOT MADE - zone and branch reports: the hub-to-branch (zone) files for this day have not come.')
    snap['reports'] = _clean(rep)
    snap['warnings'] = warnings
    snap['zones'] = zones
    return snap


def summary(snap):
    """Small per-zone totals for the index: the daily trend lines are drawn from these."""
    f = snap['per']['factor']
    out = {}
    if snap.get('zone'):
        for r in _unpack(snap['zone']):
            z = out.setdefault(r['zone'], dict.fromkeys(('plan', 'alloc', 'disp', 'inv', 'cmcy', 'cmly',
                                                          'mu_alloc', 'mu_disp'), 0.0))
            for k in ('plan', 'cmcy', 'cmly'):
                z[k] += r[k]
            if not D.is_hub(r['branch']):
                for k in ('alloc', 'disp', 'inv'):
                    z[k] += r[k]
    if snap.get('mu') and snap.get('zone'):
        hubs = {r['code']: r['zone'] for r in _unpack(snap['zone']) if D.is_hub(r['branch'])}
        for r in _unpack(snap['mu']):
            z = out.get(hubs.get(r['code']))
            if z is not None:
                z['mu_alloc'] += r['alloc']
                z['mu_disp'] += r['disp']
    return {'as_of': snap['per']['as_of'], 'day': snap['per']['day'], 'in_month': snap['per']['in_month'],
            'factor': f, 'full': snap['per']['full'], 'has_mu': bool(snap.get('mu')),
            'warnings': snap['warnings'], 'built': snap['built'],
            'zones': {k: {a: round(b) for a, b in v.items()} for k, v in sorted(out.items())}}


# ---------------------------------------------------------------- store

class Store:
    def __init__(self, folder, password, script_key=None):
        self.vault = Vault(folder, password, script_key)
        self.index = self.vault.load('index.bin', {'dates': {}, 'log': []})
        if self.vault.relocked:
            self.log(f'PASSWORD CHANGED: {self.vault.relocked} stored files locked again with the new password.')

    def log(self, text):
        stamp = dt.datetime.utcnow() + dt.timedelta(hours=5, minutes=30)
        self.index['log'].insert(0, f'{stamp:%d.%m.%Y %H:%M} IST  {text}')
        del self.index['log'][200:]
        print(text)

    def add(self, files, received=None):
        """files: [(name, raw bytes)]. Returns the dates changed."""
        parts = {}                                     # as_of -> {'zone': [...], 'mu': ...}
        for name, raw in files:
            try:
                grids = list(R.grids_from_file(name, raw))
            except Exception as e:                    # one bad file must not stop the rest
                self.log(f'SKIPPED "{name}": could not read it ({e}).')
                continue
            for gname, grid in grids:
                kind = R.kind_of(grid)
                if not kind:
                    self.log(f'SKIPPED "{gname}": not a Long Tail export (no Zone / Sales Office column).')
                    continue
                try:
                    said = D.parse_name(gname)
                    stock = None if said and said[1] else rolled_over(grid)
                    if stock:
                        grid = self._month_end(gname, grid, kind, stock)
                    per = period(gname, grid, received)
                    if stock:
                        per['warnings'].append(f'"{gname}": its headings already name the next month, but its stock date '
                                               f'and figures are those of {stock:%d.%m.%Y}, so it was read as that day.')
                except D.NotMade as e:
                    self.log(f'SKIPPED {e}')
                    continue
                p = parts.setdefault(per['as_of'], {'zone': [], 'mu': None})
                if kind == 'zone':
                    p['zone'].append((gname, grid, per))
                else:
                    p['mu'] = (gname, grid, per)
        changed = []
        for as_of, p in sorted(parts.items()):
            self._merge(as_of, p)
            changed.append(as_of)
        return changed

    def _month_end(self, name, grid, kind, stock):
        """A file dated the last day of a month with next month's headings: use it only if its figures are
        the old month's, judged against the last stored day of that month."""
        month, last = f'{stock:%Y-%m}', stock.isoformat()
        for d in sorted((d for d in self.index['dates'] if d[:7] == month and d < last), reverse=True):
            snap = self.vault.load(f'{d}.bin') or {}
            if not snap.get(kind):
                continue
            old = _unpack(snap[kind])
            if kind == 'zone':
                new = D.zone_rows(grid)
                zones = {r['zone'] for r in new}
                old = [r for r in old if r['zone'] in zones]
                ok = same_month_figures(new, old, ('branch', 'sku'), 'plan', 'cmcy')
            else:
                ok = same_month_figures(mu_extra(grid), old, ('hub', 'sku'), 'alloc', 'disp')
            if ok:
                return relabel(grid, stock)
            why = f'its plan and sales or dispatch do not carry on from {d}, so they are the new month\'s'
            break
        else:
            why = f'no earlier day of {stock:%b %Y} is stored to compare it with'
        self.index.setdefault('missed', {})[last] = (
            f'BI sent files with stock dated {stock:%d.%m.%Y} but with the next month\'s figures. Export the full '
            f'{stock:%B %Y} reports by hand, put "till {stock.day} {stock:%b %Y}" in the file names and mail them '
            'with subject LT DATA.')
        raise D.NotMade(f'"{name}": stock is dated {stock:%d.%m.%Y} but the headings name the next month, and {why}. '
                        f'Mail the full {stock:%B %Y} export by hand.')

    def _merge(self, as_of, p):
        snap = self.vault.load(f'{as_of}.bin') or {'sources': {}, 'per': None, 'zone': None, 'mu': None}
        if p['zone']:
            new = []
            names = []
            per = p['zone'][0][2]
            for gname, grid, gper in p['zone']:
                new += D.zone_rows(grid)
                names.append(gname)
                per['warnings'] = per['warnings'] + [w for w in gper['warnings'] if w not in per['warnings']]
            got = {r['zone'] for r in new}
            old = [r for r in (_unpack(snap['zone']) if snap['zone'] else []) if r['zone'] not in got]
            rows = old + new
            for r in rows:
                r['desc'] = ' '.join(r['desc'].split())
            snap['zone'] = _pack(rows, Z_KEYS)
            snap['per'] = per
            snap['sources']['zone'] = sorted(set(snap['sources'].get('zone', []) + names))
        if p['mu']:
            gname, grid, mper = p['mu']
            snap['mu'] = _pack(mu_extra(grid), M_KEYS)
            snap['mu_per'] = mper
            snap['sources']['mu'] = gname
            if snap['per'] is None:
                snap['per'] = dict(mper)
        snap['built'] = (dt.datetime.utcnow() + dt.timedelta(hours=5, minutes=30)).strftime('%d.%m.%Y %H:%M IST')
        build_reports(snap)
        self.vault.save(f'{as_of}.bin', snap)
        self.index['dates'][as_of] = summary(snap)
        self.index.get('missed', {}).pop(as_of, None)
        bits = (['zone files: ' + ', '.join(snap['zones']) if snap.get('zone') else 'no zone files'] +
                (['MU file'] if snap.get('mu') else ['no MU file']))
        self.log(f'Loaded data as on {as_of}: {len(snap["zones"])} zones, {"; ".join(bits[1:])}.')

    def prune(self, today=None):
        today = today or dt.date.today()
        cutoff = (today.replace(day=1) - dt.timedelta(days=31 * (KEEP_DAILY_MONTHS - 1))).replace(day=1)
        by_month = {}
        for d in self.index['dates']:
            by_month.setdefault(d[:7], []).append(d)
        for m, ds in by_month.items():
            if m >= cutoff.isoformat()[:7]:
                continue
            for d in sorted(ds)[:-1]:
                path = os.path.join(self.vault.folder, f'{d}.bin')
                if os.path.exists(path):
                    os.remove(path)
                    self.index['dates'][d]['detail'] = False

    def save(self):
        for d, s in self.index['dates'].items():
            s.setdefault('detail', os.path.exists(os.path.join(self.vault.folder, f'{d}.bin')))
        self.index['updated'] = (dt.datetime.utcnow() + dt.timedelta(hours=5, minutes=30)).strftime('%d.%m.%Y %H:%M IST')
        self.vault.save('index.bin', self.index)
