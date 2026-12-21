// pivots.js — lookup links (VirusTotal, urlscan.io, Any.run, CyberChef) and copy-paste shell
// commands for extracted IOCs. Nothing is fetched here: a value only leaves the browser when
// the analyst clicks a link or runs a command themselves.

const enc = encodeURIComponent;
const VT = 'https://www.virustotal.com/gui/';
const ANYRUN = 'https://app.any.run/'; // no reliable public search deep link; submit there by hand
const urlscan = (q) => `https://urlscan.io/search/#${enc(q)}`;
const DOMAIN = /^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/i;
const OFFICE = /\.(docm?|dotm?|xlsm?|xlsb|xltm|xla|pptm?|potm|ppsm|rtf)$|msword|ms-excel|ms-powerpoint|officedocument|ms-office/i;

// POSIX single-quote: the value is never interpreted by the shell. Control chars are dropped
// so a hostile filename cannot inject a newline into a copied command.
export const shq = (s) => `'${String(s).replace(/[\x00-\x1f\x7f]/g, '').replace(/'/g, `'\\''`)}'`;

function hostOf(url) {
  try { return new URL(/^https?:/i.test(url) ? url : `http://${url}`).hostname; } catch (_) { return ''; }
}

// [label, href] pairs for one IOC.
export function pivotLinks(type, value) {
  switch (type) {
    case 'URL': {
      const host = hostOf(value);
      // VirusTotal's search path expects the URL encoded twice.
      return [['VirusTotal', `${VT}search/${enc(enc(value))}`], ...(host ? [['urlscan', urlscan(`domain:${host}`)]] : []), ['Any.run', ANYRUN]];
    }
    case 'Domain':
      return DOMAIN.test(value) ? [['VirusTotal', `${VT}domain/${enc(value)}`], ['urlscan', urlscan(`domain:${value}`)]] : [];
    case 'IP':
      return [['VirusTotal', `${VT}ip-address/${enc(value)}`], ['urlscan', urlscan(`ip:${value}`)]];
    case 'SHA256':
      return [['VirusTotal', `${VT}file/${enc(value)}`], ['Any.run', ANYRUN]];
    default:
      return [];
  }
}

// CyberChef runs client-side and reads its input from the URL fragment, which is never sent to a server.
export function cyberChefLink(text) {
  const bytes = new TextEncoder().encode(text);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return `https://gchq.github.io/CyberChef/#input=${enc(btoa(bin))}`;
}

export function shellCommands(iocs, attachments = []) {
  const out = [];
  for (const { type, value } of iocs) {
    if (type === 'Domain' && DOMAIN.test(value)) {
      out.push(`whois ${shq(value)}`, `dig +short MX ${shq(value)}`, `dig +short TXT ${shq(value)}`, `dig +short TXT ${shq(`_dmarc.${value}`)}`);
    }
    if (type === 'IP') out.push(`whois ${shq(value)}`, `dig +short -x ${shq(value)}`);
  }
  for (const a of attachments) {
    const file = shq(`./${a.filename}`); // "./" so a name starting with "-" is not read as an option
    out.push(`sha256sum ${file}${a.sha256 ? `   # expect ${a.sha256}` : ''}`);
    if (OFFICE.test(a.filename) || OFFICE.test(a.contentType)) out.push(`olevba ${file}`);
  }
  return [...new Set(out)];
}
