// Verdict regression test. Run: node --test tests/analyzer.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { parseEmail, hashAttachments } from '../assets/js/parser.js';
import { pivotLinks, shellCommands, shq } from '../assets/js/pivots.js';
import { analyze } from '../assets/js/analyzer.js';
import { redactRecipient } from '../assets/js/render.js';
import { SAMPLES } from '../assets/js/samples.js';

const run = (raw) => analyze(parseEmail(raw));

test('samples keep their verdicts', () => {
  const got = Object.fromEntries(SAMPLES.map((s) => [s.label, run(s.raw).verdict]));
  assert.deepEqual(got, {
    'Sextortion (all auth fail)': 'Critical — Sextortion',
    'Cloud-storage phishing (SPF-only)': 'Critical — Phishing',
    'BEC probe (all auth pass)': 'High — BEC',
    '419 inheritance fraud': 'High — Advance Fee Fraud',
  });
});

test('harmless authenticated mail is Low, dated as written', () => {
  const a = run([
    'From: News <news@shop.example>', 'To: sam@example.com', 'Subject: Your order shipped',
    'Date: Mon, 21 Dec 2026 07:00:00 +0800',
    'Authentication-Results: mx; spf=pass smtp.mailfrom=shop.example; dkim=pass header.d=shop.example; dmarc=pass',
    '', 'Your order has shipped. This message is confidential.',
  ].join('\n'));
  assert.equal(a.verdict, 'Low — No Threat Found');
  assert.equal(a.assessment.status, 'legit');
  assert.equal(a.date, '2026-12-21');
});

test('headers-only paste is not Critical', () => {
  const a = run('From: boss@corp.example\nTo: me@corp.example\nSubject: Lunch?');
  assert.equal(a._meta.scenario, 'unknown');
  assert.notEqual(a.severity, 'Critical');
  assert.equal(a.date, 'unknown');
});

test('redaction is case-insensitive and whole-word', () => {
  assert.equal(redactRecipient('To: Sam.Lee@Example.com', 'sam.lee@example.com'), 'To: [recipient]');
  assert.equal(redactRecipient('See information, info', 'info@corp.example'), 'See information, [recipient]');
});

test('tag stripping stays fast on hostile "<" floods', () => {
  const t = Date.now();
  run('From: a@b.example\nContent-Type: text/html\n\n' + '<'.repeat(200000));
  assert.ok(Date.now() - t < 2000, `took ${Date.now() - t} ms`);
});

test('attachments get a SHA-256 IOC and safe commands', async () => {
  const p = parseEmail([
    'From: a@evil.example', 'Content-Type: multipart/mixed; boundary="B"', '',
    '--B', 'Content-Type: text/plain', '', 'see attached', '--B',
    'Content-Type: application/vnd.ms-excel; name="-x\'; rm -rf ~;\'.xlsm"',
    'Content-Disposition: attachment', 'Content-Transfer-Encoding: base64', '', 'aGVsbG8=', '--B--',
  ].join('\n'));
  await hashAttachments(p);
  const sha = '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824';
  assert.ok(p.attachments[0].sha256.startsWith(sha) && !('bytes' in p.attachments[0]));
  const a = analyze(p);
  assert.ok(a.iocs.some((i) => i.type === 'SHA256' && i.value.startsWith(sha)));
  const cmds = shellCommands(a.iocs, p.attachments);
  assert.ok(cmds.includes(`olevba './-x'\\''; rm -rf ~;'\\''.xlsm'`), cmds.join('\n'));
  assert.ok(cmds.includes(`dig +short TXT '_dmarc.evil.example'`));
});

test('shell quoting and pivot links', () => {
  assert.equal(shq("a'b\nc"), `'a'\\''bc'`);
  assert.equal(pivotLinks('URL', 'https://x.example/?a=1')[0][1],
    'https://www.virustotal.com/gui/search/https%253A%252F%252Fx.example%252F%253Fa%253D1');
  assert.deepEqual(pivotLinks('Domain', 'not a domain; rm'), []);
});

test('report sections: confidence, IOC reasons, ATT&CK, actions', () => {
  const got = Object.fromEntries(SAMPLES.map((s) => {
    const a = run(s.raw);
    assert.ok(a.iocs.every((i) => i.reason), `${s.label}: IOC without reason`);
    assert.ok(a.actions.individual.length && a.actions.organization.length, `${s.label}: no actions`);
    assert.ok(a.attack.every((t) => t.why && t.url.startsWith('https://attack.mitre.org/techniques/')));
    return [s.label, `${a.confidence} | ${a.attack.map((t) => t.id).join(',')}`];
  }));
  assert.deepEqual(got, {
    'Sextortion (all auth fail)': 'High | T1684.002,T1657,T1027',
    'Cloud-storage phishing (SPF-only)': 'High | T1566.002,T1204.001,T1583.006,T1027',
    'BEC probe (all auth pass)': 'High | T1598,T1684.001,T1657,T1586.002',
    '419 inheritance fraud': 'High | T1566.004,T1598,T1657',
  });
  // Every flag must land in an Evidence step, or the report would silently drop it.
  for (const s of SAMPLES) {
    const a = run(s.raw);
    const sources = new Set(a.analysis.map((st) => st.source));
    assert.ok(a.redFlags.every((f) => sources.has(f.source)), s.label);
  }
});

test('plain status: legit, unsure and scam', () => {
  const mail = (auth, extra = [], body = 'Up to 50% off', from = 'news@shop.example') => run([
    `From: Shop <${from}>`, 'To: sam@example.com', 'Subject: Winter sale', ...auth.map((x) => `Authentication-Results: mx; ${x}`), ...extra, '', body].join('\n')).assessment;
  const pass = ['dkim=pass header.d=shop.example; spf=pass smtp.mailfrom=b.sendgrid.net; dmarc=pass'];
  for (const s of SAMPLES) assert.equal(run(s.raw).assessment.status, 'scam', s.label);
  // Ordinary newsletter: sent through a mail service, bulk, hidden preview text.
  const news = mail(pass, ['Precedence: bulk', 'Content-Type: text/html'], '<div style="display:none">Hi</div>Sale');
  assert.equal(news.status, 'legit');
  assert.equal(news.percentText, `${100 - news.scamPercent}% likely legit`);
  // Newsletter replies may go to the author's own domain, but not to a free mailbox or without a list header.
  const list = 'List-Unsubscribe: <https://shop.example/u>';
  const quoted = ['spf=pass smtp.mailfrom="b+sam=example.com@bh.shop.example"; dmarc=pass'];
  assert.equal(mail(quoted, [list, 'Reply-To: hello@author.example']).status, 'legit');
  assert.equal(mail(quoted, [list, 'Reply-To: hello@gmail.com']).status, 'unsure');
  assert.equal(mail(quoted, ['Reply-To: hello@author.example']).status, 'unsure');
  // Never "legit" without a verified sender, and a sender-written lower header does not verify.
  assert.equal(mail([]).status, 'unsure');
  assert.equal(mail(['spf=pass smtp.mailfrom=x.example', pass[0]]).status, 'unsure');
  assert.equal(mail(['dkim=pass header.d=evil.com.sg'], [], 'hi', 'a@bank.com.sg').status, 'unsure');
  // Verified, but carries a file that can run code.
  assert.equal(mail(pass, ['Content-Type: application/octet-stream; name="invoice.exe"', 'Content-Disposition: attachment']).status, 'unsure');
  // A free account passes every check but proves nothing about who is writing.
  const job = mail(['dkim=pass header.i=@gmail.com; dmarc=pass'], [], 'Please send your CV. Salary 5,000 per month.', 'x@gmail.com');
  assert.equal(job.status, 'unsure');
  assert.ok(job.reasons.some((x) => /offers a job/.test(x)));
  // Singular and plural are one clue, not two.
  assert.ok(!mail(['dkim=pass header.i=@gmail.com; dmarc=pass'], [], 'An opportunity among opportunities.', 'x@gmail.com').reasons.some((x) => /offers a job/.test(x)));
  // Same words from a verified company, and everyday account mail, are not scams.
  assert.equal(mail(pass, [], 'Send your CV. Salary 5,000 per month.').status, 'legit');
  assert.notEqual(mail(pass, [], 'Click here to confirm your email, then sign in to your account.').status, 'scam');
  // Unmistakable advance-fee wording is a scam even with a verified sender.
  assert.equal(mail(pass, [], 'SBLC funding, non-recourse agreement: no repayment necessary!').status, 'scam');
});

test('numeric HTML codes are decoded', () => {
  const text = (html) => parseEmail(`From: a@b.com\nContent-Type: text/html\n\n${html}`).combinedText;
  assert.match(text('<p>I&#39;m &#98;it&#x63;oin &quot;x&quot;</p>'), /I'm bitcoin "x"/);
  assert.match(text('<p>&#9999999; ok</p>'), /&#9999999; ok/);
});

test('dates, long numbers and HTML comments are not evidence', () => {
  const a = run(['From: a@b.com', 'Received: from x.example (x.example. [203.0.113.9]) by mx.google.com with SMTPS id d2e1-8f24sor25.4.2026.12.21.18.31.28', 'Content-Type: text/html', '',
    '<p>Ref 95724209154, call 212-555-0123</p><!-- filler@gmail.com 415-555-0100 --><!--> shown@shop.example -->'].join('\n'));
  const values = (type) => a.iocs.filter((i) => i.type === type).map((i) => i.value);
  assert.deepEqual(values('IP'), ['203.0.113.9']);
  assert.deepEqual(values('Phone'), ['212-555-0123']);
  assert.ok(!values('Email').includes('filler@gmail.com'));
  assert.ok(values('Email').includes('shown@shop.example'));
  const start = performance.now();
  parseEmail(`Content-Type: text/html\n\n${'<!--'.repeat(100000)}`);
  assert.ok(performance.now() - start < 1000);
});

test('public mail providers are not listed for blocking', () => {
  const iocs = (from, ar) => run([`From: ${from}`, 'Received: from relay.example (relay.example. [203.0.113.9]) by mx.example.com', `Authentication-Results: mx; ${ar}`, '', 'Hi'].join('\n'))
    .iocs.map((i) => i.value);
  assert.deepEqual(iocs('x@gmail.com', 'dmarc=pass'), ['x@gmail.com']);
  // Forged Gmail sender: the server is not Google's, so it stays.
  assert.deepEqual(iocs('x@gmail.com', 'dmarc=fail'), ['x@gmail.com', '203.0.113.9']);
  assert.deepEqual(iocs('x@scam.example', 'dmarc=pass'), ['x@scam.example', 'scam.example', '203.0.113.9']);
});
