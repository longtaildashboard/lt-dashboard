"""Feed the dashboard.

  py run.py mail   <store folder>          read new mails from the dashboard's Gmail inbox (daily, in GitHub)
  py run.py folder <store folder> <folder> load every export in a folder (by hand, or for back-data)

Needs DASH_PASSWORD (the dashboard password). For mail also either SCRIPT_URL and SCRIPT_KEY (the script in
gmail_script/, needs no 2-Step Verification) or MAIL_USER and MAIL_APP_PASSWORD (IMAP app password), and
optionally MAIL_SUBJECT (only mails whose subject contains one of these comma-separated words are read;
default: SUBJECTS below).

To change the password: change DASH_PASSWORD and run. SCRIPT_KEY opens the spare key left by the run before
(see Vault in build.py), so do not change both at the same time.
"""
import base64
import datetime as dt
import email
import email.utils
import imaplib
import json
import os
import sys
import time
import urllib.request
from email.header import decode_header

from build import Store

# Whole phrases, not just "Long tail": other office mails carry those words too.
SUBJECTS = 'Long tail Hub to branch dispatch, Long tail MU to Hub dispatch, LT DATA'
EXTS = ('.xls', '.xlsx', '.xlsm', '.zip', '.mht', '.mhtml', '.htm', '.html')


def _decode(s):
    out = ''
    for part, enc in decode_header(s or ''):
        out += part.decode(enc or 'utf-8', 'replace') if isinstance(part, bytes) else part
    return out


def from_mail(store, state_path):
    user, pw = os.environ['MAIL_USER'], os.environ['MAIL_APP_PASSWORD']
    # several words allowed, comma-separated: a mail whose subject contains any of them is read
    subjects = [w.strip() for w in (os.environ.get('MAIL_SUBJECT') or SUBJECTS).split(',') if w.strip()]
    state = json.load(open(state_path)) if os.path.exists(state_path) else {'done': []}
    since = (dt.date.today() - dt.timedelta(days=int(os.environ.get('MAIL_DAYS', '7')))).strftime('%d-%b-%Y')

    box = imaplib.IMAP4_SSL('imap.gmail.com')
    box.login(user, pw)
    box.select('INBOX', readonly=True)
    ids = set()
    for subject in subjects:
        _, found = box.search(None, f'(SINCE {since} SUBJECT "{subject}")')
        ids.update(found[0].split())
    files, done = [], []
    for i in sorted(ids, key=int):
        _, data = box.fetch(i, '(RFC822)')
        msg = email.message_from_bytes(data[0][1])
        mid = msg.get('Message-ID', '') or f'{msg.get("Date")}|{msg.get("Subject")}'
        if mid in state['done']:
            continue
        # Gmail's own search is loose about word order and endings, so check the phrase here as well
        title = ' '.join(_decode(msg.get('Subject')).lower().split())
        if not any(' '.join(w.lower().split()) in title for w in subjects):
            continue
        got = 0
        for part in msg.walk():
            name = _decode(part.get_filename())
            if name and name.lower().endswith(EXTS):
                files.append((name, part.get_payload(decode=True)))
                got += 1
        print(f'mail "{_decode(msg.get("Subject"))}" of {msg.get("Date")}: {got} file(s)')
        done.append(mid)
    box.logout()
    if files:
        store.add(files)
    else:
        print('No new mails with Long Tail files.')
    state['done'] = (done + state['done'])[:500]
    json.dump(state, open(state_path, 'w'), indent=1)
    return bool(files)


def _ask(**q):
    """One call to the Gmail script. The key goes in the body, never in the address."""
    body = json.dumps(dict(q, key=os.environ['SCRIPT_KEY'].strip())).encode()
    for attempt in range(3):
        try:
            req = urllib.request.Request(os.environ['SCRIPT_URL'].strip(), body, {'Content-Type': 'application/json'})
            with urllib.request.urlopen(req, timeout=180) as r:
                text = r.read().decode('utf-8', 'replace')
            break
        except OSError as e:
            if attempt == 2:
                raise SystemExit(f'The Gmail script did not answer: {e}')
            time.sleep(5 * (attempt + 1))
    try:
        out = json.loads(text)
    except ValueError:
        raise SystemExit('The Gmail script sent a web page, not data. Deploy it as a Web app with '
                         '"Execute as: Me" and "Who has access: Anyone", and use the address ending in /exec.')
    if 'error' in out:
        raise SystemExit(f'The Gmail script refused: {out["error"]}. Check SCRIPT_KEY.')
    return out


def from_script(store, state_path):
    state = json.load(open(state_path)) if os.path.exists(state_path) else {'done': []}
    files, done = [], []
    for m in _ask(action='list', days=int(os.environ.get('MAIL_DAYS', '7')))['mails']:
        if m['id'] in state['done']:
            continue
        for n in range(len(m['files'])):
            f = _ask(action='file', id=m['id'], n=n)
            files.append((f['name'], base64.b64decode(f['data'])))
        print(f'mail "{m["subject"]}" of {m["date"]}: {len(m["files"])} file(s)')
        done.append(m['id'])
    if files:
        store.add(files)
    else:
        print('No new mails with Long Tail files.')
    state['done'] = (done + state['done'])[:500]
    json.dump(state, open(state_path, 'w'), indent=1)


def from_folder(store, folder):
    files = []
    for n in sorted(os.listdir(folder)):
        p = os.path.join(folder, n)
        if os.path.isfile(p) and n.lower().endswith(EXTS) and not n.startswith('~'):
            # a converted .xlsx sits beside its .xls in the desktop folder: read only one of them
            if n.lower().endswith('.xls') and os.path.exists(p + 'x'):
                continue
            files.append((n, open(p, 'rb').read()))
            print('reading', n)
    store.add(files)


def main():
    mode, folder = sys.argv[1], sys.argv[2]
    pw = os.environ.get('DASH_PASSWORD')
    if not pw:
        raise SystemExit('Set DASH_PASSWORD first.')
    store = Store(os.path.join(folder, 'data'), pw, os.environ.get('SCRIPT_KEY'))
    if mode == 'mail':
        read = from_script if os.environ.get('SCRIPT_URL') else from_mail
        read(store, os.path.join(folder, 'mail_state.json'))
    elif mode == 'folder':
        from_folder(store, sys.argv[3])
    else:
        raise SystemExit(__doc__)
    store.prune()
    store.save()
    for line in store.index['log'][:10]:
        print(' ', line)


if __name__ == '__main__':
    main()
