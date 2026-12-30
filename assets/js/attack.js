// attack.js — maps findings to MITRE ATT&CK (Enterprise) techniques and builds response actions.
// IDs, names and tactics checked against attack.mitre.org on 2026-12-21 (T1656 / T1672 now
// redirect to T1684.001 / T1684.002). The mapping is heuristic: it says what the evidence suggests.

const TECHNIQUES = {
  'T1566.001': ['Phishing: Spearphishing Attachment', 'Initial Access', 'A malicious file is attached to the message so that opening it runs attacker code or leads to a credential page.'],
  'T1566.002': ['Phishing: Spearphishing Link', 'Initial Access', 'The message carries a link to an attacker-controlled page, usually a fake login or a malware download.'],
  'T1566.004': ['Phishing: Spearphishing Voice', 'Initial Access', 'The message pushes the victim to call a phone number, where the attacker continues the scam by voice.'],
  'T1598': ['Phishing for Information', 'Reconnaissance', 'The message tries to get information (a reply, personal data, confirmation that the inbox is live) rather than run code.'],
  'T1684.001': ['Social Engineering: Impersonation', 'Stealth', 'The attacker poses as a trusted person or organization so the victim acts on their request.'],
  'T1684.002': ['Social Engineering: Email Spoofing', 'Stealth', 'Sender headers are forged so the message appears to come from someone else.'],
  'T1657': ['Financial Theft', 'Impact', 'The goal is to get money: a payment, a transfer, a fee or cryptocurrency.'],
  'T1583.006': ['Acquire Infrastructure: Web Services', 'Resource Development', 'A trusted web service (here cloud storage) hosts attacker content, borrowing that service\'s reputation.'],
  'T1586.002': ['Compromise Accounts: Email Accounts', 'Resource Development', 'The message was sent from a real mailbox the attacker took over, so it passes authentication.'],
  'T1027': ['Obfuscated Files or Information', 'Stealth', 'Content is disguised (look-alike characters, hidden text, junk tokens) to slip past spam and content filters.'],
  'T1204.001': ['User Execution: Malicious Link', 'Execution', 'The attack only works if the recipient clicks the link.'],
  'T1204.002': ['User Execution: Malicious File', 'Execution', 'The attack only works if the recipient opens the attachment.'],
};

const url = (id) => `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`;
const FRAUD = ['Phishing', 'BEC', 'Sextortion', 'Advance Fee Fraud'];

// f = { category, auth, content, ctx, impersonated, attachments, redFlags, campaigns }
export function mapAttack(f) {
  if (f.status === 'legit') return []; // an ordinary link or attachment is not an attack
  const hits = [];
  const add = (id, why) => {
    const [name, tactic, description] = TECHNIQUES[id];
    hits.push({ id, name, tactic, description, why, url: url(id) });
  };
  const fraud = FRAUD.includes(f.category);
  const flagText = f.redFlags.map((x) => x.flag).join('\n');
  const tech = f.content.techniques.join('\n');
  const urls = f.content.urls;

  if (urls.length && fraud) {
    add('T1566.002', `${urls.length} link(s) in the body, e.g. ${urls[0]}`);
    add('T1204.001', 'The message asks the recipient to follow its link.');
  }
  if (f.attachments.length) {
    const names = f.attachments.map((a) => a.filename).join(', ');
    add('T1566.001', `Attachment(s): ${names}`);
    add('T1204.002', `The recipient is expected to open ${names}.`);
  }
  if (f.content.phones.length && fraud) add('T1566.004', `Callback number(s): ${f.content.phones.slice(0, 3).join(', ')}`);
  if (f.category === 'BEC' || /PII solicitation/.test(tech) || /Read-receipt/.test(flagText)) {
    add('T1598', [f.category === 'BEC' && 'short probe asking for a reply', /PII solicitation/.test(tech) && 'asks for personal information',
      /Read-receipt/.test(flagText) && 'requests a read receipt to confirm a live inbox'].filter(Boolean).join('; '));
  }
  if (f.impersonated.length || /claims authority/.test(flagText) || f.category === 'BEC') {
    add('T1684.001', f.impersonated.length ? `Names a real person/institution: ${f.impersonated.slice(0, 3).join(', ')}`
      : f.category === 'BEC' ? 'Poses as a colleague or executive to start a conversation.' : 'Corporate-sounding display name on a free webmail account.');
  }
  if (f.ctx.selfSpoof || f.auth.dmarc === 'fail' || f.auth.spf === 'fail') {
    add('T1684.002', f.ctx.selfSpoof ? 'From is forged as the recipient\'s own address.'
      : `Authentication failed for the claimed sender (SPF ${f.auth.spf || 'none'}, DMARC ${f.auth.dmarc || 'none'}).`);
  }
  if (f.content.wallets.length || ['BEC', 'Sextortion', 'Advance Fee Fraud'].includes(f.category)) {
    add('T1657', f.content.wallets.length ? `Payment demanded to ${f.content.wallets.map((w) => w.type).join(', ')} wallet(s).`
      : `${f.category} scams end in a payment request.`);
  }
  if (/Cloud Storage/.test(tech)) add('T1583.006', 'Phishing page hosted on storage.googleapis.com.');
  if (/Zimbra/.test(flagText) || f.campaigns.some((c) => c.id === 'zimbra-vendor')) {
    add('T1586.002', 'Shared Zimbra web-client fingerprint seen in earlier compromised-account cases.');
  }
  const evasion = f.content.techniques.filter((t) => /homoglyph|Hidden|junk token|custom HTML/i.test(t));
  if (evasion.length) add('T1027', evasion.join('; '));
  return hits;
}

// Response steps for someone who received, or acted on, this email. Returns { individual, organization }.
export function buildActions(f) {
  if (f.status === 'legit') {
    return {
      individual: [
        'You can treat this as a normal email if you know the sender and expected it.',
        'If it asks for money, a password or a code, check first: call the sender on a number you already have, or type the website address yourself.',
        'If something still feels wrong, do not click anything and ask someone you trust or your IT team.',
      ],
      organization: ['No blocking or clean-up is suggested by this analysis. If a user reported it, confirm the sender with them before closing the report.'],
    };
  }
  const { category, content, ctx, impersonated, attachments, auth } = f;
  const unsure = f.status === 'unsure';
  const I = [unsure ? 'Do not click, open or reply to anything yet. Contact the sender another way, such as a phone number you already have, and ask if they sent it.'
    : 'If you only received it: do not reply, click links, open attachments or call numbers in it. Report it (use your mail app\'s "Report phishing" button) and delete it.'];
  const O = unsure ? ['Confirm with the sender or recipient first. Take the steps below only if it turns out to be malicious.'] : [];

  if (content.urls.length) {
    I.push('If you clicked a link: close the page without typing anything and run a full antivirus scan.');
    I.push('If you entered a password: change it right away from a different, clean device, change it anywhere else you reused it, turn on multi-factor authentication (MFA), and sign out all other sessions.');
  }
  if (attachments.length) I.push('If you opened an attachment: disconnect the device from the network (Wi-Fi off, cable out) and contact IT, or run a full antivirus scan before using it again.');
  if (content.phones.length) I.push('If you called the number: hang up if asked for remote access or payment. If you installed remote-access software, disconnect the device and have it checked.');
  if (category === 'BEC') I.push('If you replied: stop replying, tell your manager or IT, and confirm any payment or bank-detail request by phone on a number you already know.');
  if (category === 'Sextortion') {
    I.push('No compromise has occurred: this is a mass-sent template. Do not pay. The "sent from your own address" trick is header spoofing.');
    I.push('If the email quoted a real password: change it everywhere you used it and turn on MFA.');
  }
  if (category === 'Advance Fee Fraud' || /PII/.test(content.techniques.join(' '))) {
    I.push('If you sent personal details or ID documents: watch your bank and credit accounts, consider a credit freeze, and report possible identity theft.');
  }
  if (content.wallets.length || ['BEC', 'Advance Fee Fraud', 'Sextortion'].includes(category)) {
    I.push('If you paid or sent money: contact your bank or card issuer immediately to try to stop or recall it (crypto payments usually cannot be reversed), then report it to the police or your national cybercrime reporting service with the original email.');
  }
  I.push('Keep a copy of the original email (with full headers) if you report it.');

  O.push('Block the IOCs: sender address and domain at the email gateway, URLs and domains at the web proxy / DNS filter, and IPs at the firewall. Never block a whole shared service, such as Gmail or Google Cloud Storage.');
  O.push('Search all mailboxes for the same sender, subject and URLs, remove (purge) every copy, and list who received, opened or replied.');
  if (content.urls.length) O.push('Check proxy and DNS logs for anyone who visited the URLs. For users who entered credentials: reset passwords, revoke sessions and tokens, and review their MFA methods.');
  if (content.urls.length || category === 'BEC') O.push('Check affected mailboxes for attacker-made inbox rules, mail forwarding (ATT&CK T1114.003) and unexpected OAuth app consents.');
  if (attachments.length) O.push('Hunt for the attachment SHA-256 hashes in EDR / antivirus and isolate any host where the file was opened.');
  if (content.wallets.length || ['BEC', 'Advance Fee Fraud'].includes(category)) {
    O.push('Alert finance: hold pending payments and bank-detail changes linked to this sender and verify requests out-of-band. If money left, call the bank\'s fraud team at once (recall windows are short) and file a law-enforcement report.');
  }
  if (impersonated.length) O.push(`Notify the impersonated party (${impersonated.slice(0, 3).join(', ')}) and report the sending domain to its registrar / hosting abuse contact.`);
  if (/Cloud Storage/.test(content.techniques.join(' '))) O.push('Report the Google Cloud Storage bucket to Google\'s abuse team so the page is taken down.');
  if (ctx.selfSpoof || auth.dmarc === 'fail') O.push('If your own domain was spoofed: publish SPF and DKIM and enforce DMARC (p=quarantine or p=reject).');
  O.push('Open an incident ticket, keep the original .eml as evidence, and use this example in security-awareness training.');

  return { individual: I, organization: O };
}
