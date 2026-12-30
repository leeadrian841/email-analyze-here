# Email Analyze Here

A **fully client-side** web app for email forensic triage. Upload an `.eml` file, or
paste raw email headers / a full email, and get a structured threat report:
phishing, BEC, sextortion, and advance-fee fraud detection — with SPF/DKIM/DMARC
interpreted *in context*.

**Everything runs in the browser.** No backend, no server, no upload, no tracking.
The email you analyze never leaves your machine — which is exactly why it can be
hosted as static files on GitHub Pages.

## Why client-side?

GitHub Pages only serves **static files**,
so none of that can run there. This implementation moves the entire analysis pipeline
— parsing, authentication interpretation, the detection-pattern library, IOC
extraction, severity scoring, and report rendering — into vanilla JavaScript that
executes in the visitor's browser. The trade-off: no live DNS/WHOIS/VirusTotal
enrichment (those need a server or API keys).

## Features

- **Three input modes** — drag-drop `.eml`, paste full raw email, or paste headers only.
- **MIME-aware parser** — unfolds headers (order + duplicates preserved), decodes
  RFC 2047 encoded-words, walks multipart bodies, decodes base64 / quoted-printable.
- **Contextual authentication** — SPF/DKIM/DMARC are never shown as a bare green tick;
  each result is explained for what it actually proves (the three-scenario model).
- **Detection-pattern library** — GCS-bucket abuse, victim-tracking URL params,
  fabricated `X-Google-Sender-Delegation`, junk-subdomain DKIM, rsa-sha1, read-receipt
  probes, Cyrillic homoglyphs, hidden HTML text, Bayesian junk tokens, reply-channel
  misdirection, self-addressed spoofing, real-person impersonation, and more.
- **Campaign correlation** — flags overlap with known reference campaigns.
- **Severity rubric** — Critical / High / Medium / Low, auto-computed, with elevation.
- **Plain answer first** — "Likely legit", "Not sure" or "Likely a scam" with a percentage, short
  reasons and what to do, in everyday language. The technical report is one click below. The
  percentage is a rule-based estimate, not a measured probability. An email is only called legit
  when the receiving server verified the sender's domain, and never for free accounts such as Gmail.
- **Five-part report** — **Verdict** (one line with a High / Medium / Low confidence level),
  **Evidence** (each red flag shown with the reasoning and raw data behind it, plus all headers),
  **IOCs** (each with why it matters and lookup links), **MITRE ATT&CK** (technique, tactic,
  meaning, and why it was mapped), and **Actions** (separate steps for affected individuals and
  for organizations).
- **Pivot & tooling** — one-click lookups per IOC on VirusTotal and urlscan.io, an Any.run
  sandbox link, "open in CyberChef" for the raw email, attachment SHA-256 hashes (computed
  locally), and copy-paste `whois` / `dig` / `sha256sum` / `olevba` commands with shell-safe
  quoting. Nothing is sent until you click a link or run a command.
- **Exports** — Markdown, JSON, and Print → PDF, all with optional recipient redaction.
- **Hostile-input safe** — all email-derived content is HTML-escaped; raw HTML bodies
  are never injected into the page.

## Run locally

It's static — any web server works. ES modules require `http://`, not `file://`:

```bash
# Python (no install needed)
python -m http.server 8137
# then open http://localhost:8137
```

Tests (Node 20+, no install): `node --test tests/analyzer.test.mjs`. The deploy workflow runs them before publishing.

## Project structure

```
index.html              # page shell
package.json            # marks the JS as ES modules for the Node tests (no dependencies)
tests/analyzer.test.mjs # verdict regression tests
.nojekyll               # disable Jekyll on GitHub Pages
.gitignore              # keeps local dev config out of the repo
.github/
  workflows/deploy.yml  # GitHub Actions → deploy to Pages
  dependabot.yml        # weekly action-version update checks
assets/
  css/styles.css        # dark security-console theme + print styles
  js/
    parser.js           # RFC 822 / MIME parser
    patterns.js         # detection constants, lexicons, campaign fingerprints
    analyzer.js         # analysis engine → EmailAnalysis object
    assess.js           # legit / not sure / scam status and percentage
    attack.js           # MITRE ATT&CK mapping + response actions
    pivots.js           # VirusTotal / urlscan / Any.run / CyberChef links + shell commands
    render.js           # safe DOM rendering (escapes all email content)
    export.js           # Markdown / JSON / PDF export
    samples.js          # synthetic demo emails (safe, fictional)
    app.js              # UI wiring
```

## Limitations

- Authentication results are **read from the email's own headers** and interpreted;
  the browser cannot perform live DKIM cryptographic verification or DNS/DMARC lookups.
- No *automatic* reputation enrichment (VirusTotal / AbuseIPDB / URLScan) — API calls need
  a server or API keys, which a static site cannot hold. The Pivot & Tooling links open
  those lookups manually instead.
- Detection is heuristic and educational. It complements, not replaces, professional
  incident response.

---

_Analysis is performed entirely in your browser. Uploaded content is discarded on reload._
