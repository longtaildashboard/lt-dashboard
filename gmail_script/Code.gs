/* Long Tail Dashboard: hands the BI mails' ZIP files to the daily GitHub job.
 * Lives in the dashboard Gmail (script.google.com). Runs on Google's servers: no PC, no app password.
 * It only reads mails whose subject has one of these phrases, and only answers a caller that knows the key. */
var SUBJECTS = ['Long tail Hub to branch dispatch', 'Long tail MU to Hub dispatch', 'LT DATA'];
var EXTS = /\.(zip|xls|xlsx|xlsm|mht|mhtml|htm|html)$/i;

/* Run this once by hand. It asks for permission, shows the BI mails it finds and prints the key for GitHub. */
function setup() {
  var props = PropertiesService.getScriptProperties();
  if (!props.getProperty('KEY')) props.setProperty('KEY', (Utilities.getUuid() + Utilities.getUuid()).replace(/-/g, ''));
  var mails = listMails(40);
  Logger.log('BI mails found in the last 40 days: ' + mails.length);
  mails.slice(-10).forEach(function (m) { Logger.log(m.date + '  ' + m.subject + '  ' + m.files.join(', ')); });
  Logger.log('SCRIPT_KEY for GitHub (keep it secret): ' + props.getProperty('KEY'));
}

function isBi(subject) {
  var s = String(subject).toLowerCase().replace(/\s+/g, ' ');
  return SUBJECTS.some(function (w) { return s.indexOf(w.toLowerCase()) >= 0; });
}

function filesOf(message) {
  return message.getAttachments({ includeInlineImages: false }).filter(function (a) { return EXTS.test(a.getName()); });
}

/* Spam is searched too: the office scanner's "[WARNING ...]" subject can land there. Trash is not. */
function listMails(days) {
  var since = new Date(Date.now() - days * 864e5), out = [];
  var query = 'in:anywhere -in:trash has:attachment newer_than:' + (days + 1) + 'd {' +
    SUBJECTS.map(function (w) { return 'subject:"' + w + '"'; }).join(' ') + '}';
  for (var start = 0; ; start += 100) {
    var threads = GmailApp.search(query, start, 100);
    threads.forEach(function (t) {
      t.getMessages().forEach(function (m) {          // mails with the same subject share one thread
        if (m.getDate() < since || m.isInTrash() || !isBi(m.getSubject())) return;
        var files = filesOf(m).map(function (a) { return a.getName(); });
        if (files.length) out.push({ id: m.getId(), date: m.getDate().toISOString(), subject: m.getSubject(), files: files });
      });
    });
    if (threads.length < 100) break;
  }
  return out.sort(function (a, b) { return a.date < b.date ? -1 : 1; });
}

function answer(o) {
  return ContentService.createTextOutput(JSON.stringify(o)).setMimeType(ContentService.MimeType.JSON);
}

function doPost(e) {
  try {
    var q = JSON.parse(e.postData.contents), key = PropertiesService.getScriptProperties().getProperty('KEY');
    if (!key || q.key !== key) return answer({ error: 'wrong key' });
    if (q.action === 'list') return answer({ mails: listMails(Math.min(Number(q.days) || 7, 60)) });
    if (q.action === 'file') {
      var m = GmailApp.getMessageById(q.id);
      if (!m || !isBi(m.getSubject())) return answer({ error: 'not a BI mail' });
      var a = filesOf(m)[Number(q.n)];
      return answer(a ? { name: a.getName(), data: Utilities.base64Encode(a.getBytes()) } : { error: 'no such file' });
    }
    return answer({ error: 'unknown action' });
  } catch (err) {
    return answer({ error: String(err) });
  }
}
