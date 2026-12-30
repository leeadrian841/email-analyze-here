// assess.js — turns the technical findings into a plain answer: legit, not sure or scam, with a percentage.
// shortcut: the percentage is a hand-tuned score, not a measured probability; calibrate it if a
// labelled set of real emails becomes available.

import { FREEMAIL_DOMAINS } from './patterns.js';

const POINTS = { Critical: 3, High: 2, Medium: 1, Low: 0 };
const RISKY_FILE = /\.(exe|scr|bat|cmd|com|pif|msi|jar|jse?|vbs|wsf|hta|lnk|ps1|iso|img|html?|docm|xlsm|pptm)$/i;

// Normal for newsletters and mail sent through a service, once the sender domain is verified.
const ROUTINE = /^(SPF authorises a different domain|DKIM signed by non-aligned|Precedence: bulk|Hidden or invisible HTML)/;

// Did the receiving server confirm the visible From domain? Only the top Authentication-Results
// header counts: lower ones can be written by the sender.
export function senderVerified(p, fromDomain) {
  const ar = p.getAll('authentication-results')[0] || '';
  if (!fromDomain || /dmarc=fail/i.test(ar)) return false;
  if (/dmarc=pass/i.test(ar)) return true;
  return [...ar.matchAll(/dkim=pass[^;]*header\.[di]=([^\s;]+)/gi)].some((m) => {
    const d = m[1].toLowerCase().split('@').pop();
    return d === fromDomain || fromDomain.endsWith(`.${d}`) || d.endsWith(`.${fromDomain}`);
  });
}

// Newsletters often take replies at the author's own domain. A free mailbox there is still a scam sign.
const ownReplyDomain = (flag) => {
  const m = flag.match(/^Reply-channel misdirection: Reply-To \([^)]*@([^)]+)\)/);
  return !!m && !FREEMAIL_DOMAINS.includes(m[1].toLowerCase());
};

export function relaxRoutine(flags, isList) {
  return flags.map((f) => (ROUTINE.test(f.flag) || (isList && ownReplyDomain(f.flag))
    ? { ...f, severity: 'Low', flag: `${f.flag} (common in legitimate bulk mail; the sender domain is verified)` } : f));
}

const CATEGORY_REASON = {
  Phishing: 'The wording is typical of emails that try to steal passwords or payment details.',
  BEC: 'It is a short message fishing for a reply, a common first step in payment fraud.',
  Sextortion: 'It uses threats to scare you into paying. These are sent in bulk and are almost always a bluff.',
  'Advance Fee Fraud': 'It promises money or a deal, which is how scams that charge an upfront fee begin.',
};

// Technical flag -> plain sentence, strongest first.
const PLAIN = [
  [/recipient’s own address/, 'It pretends to come from your own address. That is a trick and does not mean you were hacked.'],
  [/^Cryptocurrency wallet/, 'It asks for payment in cryptocurrency, which is very hard to get back.'],
  [/^Impersonation/, 'It uses the name of a well-known person or organization.'],
  [/^Credential-harvest/, 'It links to a page on a public file-storage service, a common way to host fake login pages.'],
  [/^(Authentication entirely|SPF fail|DMARC fail)/, 'Nothing proves the sender is who they claim to be.'],
  [/^(SPF authorises|DKIM signed)/, 'It was sent through a different or odd-looking domain than the sender shows.'],
  [/^Job offer/, 'It offers a job from a free or unconfirmed address. Real recruiters normally write from their company\'s address.'],
  [/^Reply-channel/, 'If you reply, your answer goes to a different address than the sender\'s.'],
  [/claims authority/, 'The sender claims an official role but uses a free email account.'],
  [/^Solicits personal/, 'It asks for personal information.'],
  [/^Alternate contact/, 'It tries to move the conversation to another email address.'],
  [/^Campaign correlation/, 'It matches details seen in earlier scam emails.'],
  [/^(Cyrillic|Hidden)/, 'It contains disguised or hidden text, often used to get past spam filters.'],
  [/^Read-receipt/, 'It tries to find out whether you opened it.'],
  [/^Victim-tracking/, 'Its links contain codes that can track who clicked.'],
];

// f = { category, fraud, strong, verified, fromDomain, authUnknown, redFlags, attachments }
export function assess(f) {
  const score = f.redFlags.reduce((n, x) => n + POINTS[x.severity], f.strong ? 5 : f.fraud ? 2 : 0);
  let pct = Math.round(100 / (1 + Math.exp((3 - score) / 1.5)));
  const freemail = FREEMAIL_DOMAINS.includes(f.fromDomain);
  const risky = f.attachments.filter((a) => RISKY_FILE.test(a.filename));
  // Finding nothing is not proof of safety: an unverified sender, a free account (anyone can open
  // one) or a file that can run code never counts as legit.
  if (!f.verified || freemail || risky.length) pct = Math.max(pct, 40);
  pct = Math.min(pct, 97);

  const status = pct >= 70 ? 'scam' : pct < 30 ? 'legit' : 'unsure';
  const label = { scam: 'Likely a scam', unsure: 'Not sure, be careful', legit: 'Likely legit' }[status];
  const percentText = { scam: `${pct}% likely a scam`, unsure: `${pct}% chance it is a scam`, legit: `${100 - pct}% likely legit` }[status];
  const certainty = status === 'legit' ? 100 - pct : pct;
  const confidence = status === 'unsure' ? 'Low' : certainty >= 85 ? 'High' : 'Medium';

  const reasons = [];
  if (f.fraud) reasons.push(CATEGORY_REASON[f.category]);
  if (risky.length) reasons.push('It has an attached file of a type that can run harmful code.');
  const flags = f.redFlags.filter((x) => x.severity !== 'Low');
  for (const [re, text] of PLAIN) if (flags.some((x) => re.test(x.flag))) reasons.push(text);
  if (f.authUnknown) reasons.push('The sender could not be checked because technical details are missing. Upload the original .eml file for a better answer.');
  else if (!f.verified && status === 'unsure') reasons.push('The sender\'s address could not be confirmed.');
  if (f.verified && status !== 'scam') {
    reasons.push(freemail ? `It really came from a ${f.fromDomain} account, but anyone can open one. Check that you know the exact address.`
      : `It really came from ${f.fromDomain}. Check that this is the address you expect.`);
  }
  if (status === 'legit') reasons.push('No strong scam signs were found.');
  if (!reasons.length) reasons.push('Several technical details of this email look unusual.');

  return { status, label, scamPercent: pct, percentText, confidence, reasons: reasons.slice(0, 5) };
}
