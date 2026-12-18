"""analyzer.py: reads an email and lists the signs that it may be phishing, with a risk score.

Done for you: reading .eml files, the route the email took (Received), its text, links and attachments,
registered_domain(), edit_distance(), skeleton(), header_findings(), attachment_findings() and analyse(),
which puts every step together.
Yours: TODO 1 to TODO 6. Run "python check.py" after each one.

It never opens a link or an attachment: it only reads the email file.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

TRUSTED_SERVER = 'mx.inbox.example'    # your own mail server: only its Authentication-Results count

# Organisations you deal with: their real domains and names. A look-alike of one of these is a strong sign.
KNOWN_DOMAINS = {
    'kestrelbank.example': 'Kestrel Bank',
    'parcelo.example': 'Parcelo',
    'cloudvault.example': 'CloudVault',
    'university.example': 'Greenfield University',
}
FREE_MAIL = {'freemail.test', 'gmail.com', 'outlook.com', 'hotmail.com', 'yahoo.com', 'proton.me', 'rediffmail.com'}
SHORTENERS = {'bit.ly', 'tinyurl.com', 't.co', 'is.gd', 'ow.ly', 'cutt.ly', 'rb.gy', 'tinylink.example'}
# Endings that belong to a registry, not to one organisation: kestrelbank.co.in is registered as a whole.
# The full list is the Public Suffix List (publicsuffix.org).
TWO_PART_SUFFIXES = {'co.in', 'ac.in', 'gov.in', 'org.in', 'net.in', 'edu.in', 'co.uk', 'ac.uk', 'com.au'}
# Characters that look like others: digits and signs, and Cyrillic letters that look like Latin ones.
LOOK_ALIKE = {'0': 'o', '1': 'l', '3': 'e', '5': 's', '@': 'a', '$': 's', '|': 'l',
              chr(0x430): 'a', chr(0x435): 'e', chr(0x43E): 'o', chr(0x440): 'p', chr(0x441): 'c',
              chr(0x445): 'x', chr(0x456): 'i'}
RISKY_EXTENSIONS = {'.exe', '.scr', '.com', '.bat', '.cmd', '.js', '.vbs', '.ps1', '.hta', '.html', '.htm',
                    '.iso', '.img', '.lnk', '.jar', '.msi'}

# How many points each sign adds to the risk score. Each sign counts once, and the score stops at 100.
POINTS = {
    'spf fail': 20, 'spf softfail': 10, 'spf none': 5,
    'dkim fail': 20, 'dkim none': 5,
    'dmarc fail': 25,
    'reply elsewhere': 15, 'bounce elsewhere': 5, 'name mismatch': 20, 'free mail title': 15,
    'look-alike sender': 30,
    'link mismatch': 25, 'ip link': 20, 'shortener': 10, 'punycode': 20, 'look-alike link': 30, 'http link': 5,
    'urgent': 15, 'asks': 20, 'generic greeting': 5,
    'risky attachment': 25,
}
LEVELS = [(80, 'Very high'), (50, 'High'), (20, 'Medium'), (0, 'Low')]

# Wording that rushes the reader, and wording that asks for something an attacker wants (lower case).
URGENT = [r'within (?:\d+ hours?|the hour)', r'immediately', r'urgent(?:ly)?', r'\bact now', r'final notice',
          r'will be (?:suspended|deleted|closed|blocked|returned)', r'unusual (?:sign-in|activity)',
          r'legal action', r'late fee']
ASKS = [r'(?:enter|confirm|type|update) your (?:password|pin|card|bank)',
        r'(?:share|send|enter|tell us) (?:the|your|this) (?:otp|one-time code|code|pin)', r'the otp we send',
        r'verify your account', r'(?:pay|clear) the (?:fee|charge|amount)', r'gift cards?', r'send me the codes',
        r'open the attach(?:ed|ment)', r'keep this (?:confidential|between us)']
GREETING = r'\bdear (?:customer|user|member|client|account holder|sir|madam|valued customer)\b'
TITLES = r'\b(?:principal|director|dean|ceo|cfo|manager|head|professor|hr)\b'


@dataclass
class Sender:
    """Who the email says it is from."""
    name: str                  # the display name, such as Kestrel Bank Security
    address: str               # security@kestre1bank.example
    domain: str                # kestre1bank.example, in lower case
    reply_domain: str          # the Reply-To domain, or '' when there is none
    return_domain: str         # the Return-Path domain (where bounces go), or ''


@dataclass
class Link:
    text: str                  # what the reader sees
    href: str                  # where it really goes


@dataclass
class Finding:
    sign: str                  # a key of POINTS
    message: str               # plain words for the report
    evidence: str = ''         # the part of the email that shows it

    @property
    def points(self) -> int:
        return POINTS[self.sign]


@dataclass
class Analysis:
    file: str
    subject: str
    sender: Sender
    auth: dict
    route: list[str]
    links: list[Link]
    attachments: list[str]
    findings: list[Finding]
    score: int
    level: str


# ------------------------------------------------------------------------------ reading an email (done)
def read_email(path) -> EmailMessage:
    with open(path, 'rb') as f:
        return BytesParser(policy=policy.default).parse(f)


def body_text(msg: EmailMessage) -> str:
    """The plain text of the email, or its HTML with the tags taken out."""
    part = msg.get_body(preferencelist=('plain', 'html'))
    if part is None:
        return ''
    text = part.get_content()
    if part.get_content_type() == 'text/html':
        text = re.sub(r'<[^>]+>', ' ', text)
    return text


class _Anchors(HTMLParser):
    def __init__(self):
        super().__init__()
        self.found, self._href, self._text = [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == 'a':
            self._href, self._text = dict(attrs).get('href') or '', []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == 'a' and self._href is not None:
            self.found.append(Link(' '.join(''.join(self._text).split()), self._href.strip()))
            self._href = None


def links(msg: EmailMessage) -> list[Link]:
    """Every link: <a href> in the HTML (text and target), then web addresses written in the plain text."""
    found: list[Link] = []
    html = msg.get_body(preferencelist=('html',))
    if html is not None:
        parser = _Anchors()
        parser.feed(html.get_content())
        found += parser.found
    plain = msg.get_body(preferencelist=('plain',))
    if plain is not None:
        for url in re.findall(r'https?://[^\s<>"]+', plain.get_content()):
            url = url.rstrip('.,;:!?)')
            if all(url != link.href for link in found):
                found.append(Link(url, url))
    return found


def attachments(msg: EmailMessage) -> list[str]:
    return [part.get_filename() or '(no name)' for part in msg.iter_attachments()]


def route(msg: EmailMessage) -> list[str]:
    """The servers the email passed through, first to last, from its Received headers (newest is on top)."""
    hops = []
    for header in reversed(msg.get_all('Received', [])):
        text = ' '.join(str(header).split())
        sent = re.search(r'from (\S+)', text)
        ip = re.search(r'\[([0-9a-fA-F.:]+)\]', text)
        by = re.search(r'by (\S+)', text)
        hops.append(f'{sent.group(1) if sent else "?"} [{ip.group(1) if ip else "?"}] -> {by.group(1) if by else "?"}')
    return hops


# ------------------------------------------------------------------------------ domains (done)
def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or '').lower()
    except ValueError:
        return ''


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def registered_domain(host: str) -> str:
    """The part of a name its owner registered: mail.kestrelbank.example -> kestrelbank.example,
    portal.kestrelbank.co.in -> kestrelbank.co.in. An IP address stays as it is."""
    host = host.lower().rstrip('.')
    if is_ip(host):
        return host
    labels = host.split('.')
    keep = 3 if '.'.join(labels[-2:]) in TWO_PART_SUFFIXES else 2
    return '.'.join(labels[-keep:])


def shown_host(text: str) -> str:
    """The web address a link's text shows, such as www.kestrelbank.example, or '' (for 'Pay now')."""
    m = re.search(r'(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?=[/:\s.,;!?)]|$)', text.lower())
    return m.group(1) if m else ''


def edit_distance(a: str, b: str) -> int:
    """How many single letters to add, remove or change to turn a into b."""
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def skeleton(text: str) -> str:
    """What text looks like to a reader: look-alike characters swapped back, rn read as m, vv as w."""
    text = ''.join(LOOK_ALIKE.get(ch, ch) for ch in text.lower())
    return text.replace('rn', 'm').replace('vv', 'w')


def decode_punycode(host: str) -> str:
    """xn--kstrelbank-ksi.example -> the name as it really is, letters from other alphabets included."""
    labels = []
    for label in host.split('.'):
        try:
            labels.append(label.encode('ascii').decode('idna') if label.startswith('xn--') else label)
        except (UnicodeError, ValueError):
            labels.append(label)
    return '.'.join(labels)


# ------------------------------------------------------------------------------ TODO 1: the sender
def sender(msg: EmailMessage) -> Sender:
    from_header = msg.get('From')
    address_obj = from_header.addresses[0] if from_header and from_header.addresses else None
    name = (address_obj.display_name or '') if address_obj else ''
    address = (address_obj.addr_spec or '').lower() if address_obj else ''
    domain = (address_obj.domain or '').lower() if address_obj else ''
    reply_header = msg.get('Reply-To')
    reply_obj = reply_header.addresses[0] if reply_header and reply_header.addresses else None
    reply_address = (reply_obj.addr_spec or '').lower() if reply_obj else ''
    reply_domain = reply_address.rsplit('@', 1)[-1] if '@' in reply_address else ''
    _, return_address = parseaddr(str(msg.get('Return-Path', '')))
    return_domain = return_address.rsplit('@', 1)[-1].lower() if '@' in return_address else ''
    return Sender(name, address, domain, reply_domain, return_domain)

# ------------------------------------------------------------------------------ TODO 2: SPF, DKIM and DMARC
def auth_results(msg: EmailMessage, trusted: str = TRUSTED_SERVER) -> dict[str, str]:
    results = {'spf': 'none', 'dkim': 'none', 'dmarc': 'none'}
    for header in msg.get_all('Authentication-Results', []):
        server, sep, rest = str(header).partition(';')
        if sep and server.strip().lower() == trusted.lower():
            for method, result in re.findall(r'\b(spf|dkim|dmarc)\s*=\s*([\w-]+)', rest, re.IGNORECASE):
                results[method.lower()] = result.lower()
    return results

# ------------------------------------------------------------------------------ TODO 3: look-alike domains
def lookalike(domain: str) -> str:
    domain = decode_punycode((domain or '').lower().rstrip('.'))
    registered = registered_domain(domain)
    if registered in KNOWN_DOMAINS:
        return ''
    normalized = skeleton(domain)
    normalized_registered = skeleton(registered)
    for known in KNOWN_DOMAINS:
        known_registered = registered_domain(known)
        known_skeleton = skeleton(known_registered)
        if normalized_registered == known_skeleton or edit_distance(normalized_registered, known_skeleton) == 1:
            return known
        # A trusted brand embedded in a longer registered domain is still suspicious.
        brand = known_registered.split('.')[0]
        if brand in normalized:
            return known
    return ''

# ------------------------------------------------------------------------------ the headers (done)
AUTH_MESSAGES = {
    'spf fail': 'SPF failed: this server may not send for the domain',
    'spf softfail': 'SPF soft-failed: this server probably may not send for the domain',
    'spf none': 'No SPF result: the domain lists no servers that may send for it',
    'dkim fail': 'DKIM failed: the signature does not match, so it may have been changed',
    'dkim none': 'No DKIM signature: nothing proves which domain sent it',
    'dmarc fail': 'DMARC failed: neither SPF nor DKIM passed for the From domain',
}


def header_findings(s: Sender, auth: dict[str, str]) -> list[Finding]:
    found = []
    for method in ('spf', 'dkim', 'dmarc'):
        sign = f'{method} {auth.get(method, "none")}'
        if sign in AUTH_MESSAGES:
            found.append(Finding(sign, AUTH_MESSAGES[sign], f'{method}={auth.get(method, "none")}'))
    mine = registered_domain(s.domain)
    if s.reply_domain and registered_domain(s.reply_domain) != mine:
        found.append(Finding('reply elsewhere', f'Replies go to another domain: {s.reply_domain}', s.reply_domain))
    if s.return_domain and registered_domain(s.return_domain) != mine:
        found.append(Finding('bounce elsewhere', f'Bounces go to another domain: {s.return_domain}', s.return_domain))
    known = lookalike(s.domain)
    if known:
        found.append(Finding('look-alike sender', f"The sender's domain imitates {known}", s.address))
    for domain, brand in KNOWN_DOMAINS.items():
        if brand.lower() in s.name.lower() and mine not in KNOWN_DOMAINS:
            found.append(Finding('name mismatch', f'Uses the name {brand}, but comes from another domain', s.name))
            break
    else:
        shown = re.search(r'[\w.+-]+@[\w-]+(?:\.[\w-]+)+', s.name)
        if shown and shown.group(0).lower() != s.address:
            found.append(Finding('name mismatch', f'The name shows another address: {shown.group(0)}', s.name))
    if re.search(TITLES, s.name, re.IGNORECASE) and mine in FREE_MAIL:
        found.append(Finding('free mail title', f'"{s.name}" uses a free email service', s.address))
    return found


# ------------------------------------------------------------------------------ TODO 4: the links
def link_findings(found_links: list[Link]) -> list[Finding]:
    found = []
    seen = set()
    def add(sign, message, evidence):
        key = (sign, message)
        if key not in seen:
            seen.add(key)
            found.append(Finding(sign, message, evidence))
    for link in found_links:
        href = (link.href or '').strip()
        if not href or href.lower().startswith('mailto:'):
            continue
        host = host_of(href)
        if not host:
            continue
        shown = shown_host(link.text)
        if shown and registered_domain(shown) != registered_domain(host):
            add('link mismatch', f'Link displays {shown} but goes to {host}', href)
        if is_ip(host):
            add('ip link', f'Link uses an IP address: {host}', href)
        if host in SHORTENERS:
            add('shortener', f'Link uses a URL shortener: {host}', href)
        if any(part.startswith('xn--') for part in host.split('.')):
            add('punycode', f'Link uses an encoded domain: {host}', href)
        known = lookalike(host)
        if known:
            add('look-alike link', f'Link domain imitates {known}: {host}', href)
        if href.lower().startswith('http://'):
            add('http link', f'Link is not encrypted (HTTP): {host}', href)
    return found

# ------------------------------------------------------------------------------ TODO 5: the wording
def lure_findings(subject: str, text: str) -> list[Finding]:
    words = ' '.join(f'{subject} {text}'.split()).lower()
    found = []
    for sign, patterns in (('urgent', URGENT), ('asks', ASKS)):
        matches = []
        for pattern in patterns:
            for match in re.finditer(pattern, words, re.IGNORECASE):
                before = words[max(0, match.start() - 20):match.start()]
                if re.search(r'\b(?:not|never)\b|n.t\s*$', before):
                    continue
                phrase = match.group(0)
                if phrase not in matches:
                    matches.append(phrase)
        if matches:
            message = 'It pushes you to act fast' if sign == 'urgent' else 'It asks for a password, a code, a payment or a secret'
            found.append(Finding(sign, message, '; '.join(matches)))
    if re.search(GREETING, words, re.IGNORECASE):
        found.append(Finding('generic greeting', 'It does not greet you by name', re.search(GREETING, words, re.IGNORECASE).group(0)))
    return found

# ------------------------------------------------------------------------------ attachments (done)
def attachment_findings(names: list[str]) -> list[Finding]:
    found = []
    for name in names:
        lower = name.lower()
        ext = Path(lower).suffix
        if ext in RISKY_EXTENSIONS and len(Path(lower).suffixes) > 1:
            found.append(Finding('risky attachment', f'A double extension hides the real file type: {name}', name))
        elif ext in RISKY_EXTENSIONS:
            found.append(Finding('risky attachment', f'An attachment can run as a program or a web page: {name}',
                                 name))
    return found


# ------------------------------------------------------------------------------ TODO 6: the score
def risk(findings: list[Finding]) -> tuple[int, str]:
    score = min(100, sum(POINTS[sign] for sign in {f.sign for f in findings}))
    level = next(name for minimum, name in LEVELS if score >= minimum)
    return score, level

# ------------------------------------------------------------------------------ everything together (done)
def analyse(path) -> Analysis:
    msg = read_email(path)
    subject = str(msg['Subject'] or '')
    s = sender(msg)
    auth = auth_results(msg)
    found_links, names = links(msg), attachments(msg)
    findings = (header_findings(s, auth) + link_findings(found_links) + lure_findings(subject, body_text(msg))
                + attachment_findings(names))
    findings.sort(key=lambda f: -f.points)
    score, level = risk(findings)
    return Analysis(Path(path).name, subject, s, auth, route(msg), found_links, names, findings, score, level)


from datetime import datetime
from html import escape

STYLE = """
@page { size: A4; margin: 14mm 13mm; }
* { box-sizing: border-box; }
body { font-family: "Segoe UI", system-ui, -apple-system, Roboto, Arial, sans-serif; color: #1f1d33;
       font-size: 10pt; line-height: 1.45; margin: 0 auto; max-width: 860px; padding: 28px 24px; }
h1 { font-size: 21pt; margin: 0 0 2px; letter-spacing: -0.01em; }
h2 { font-size: 13pt; margin: 22px 0 6px; border-bottom: 2px solid #4b3fd6; padding-bottom: 3px; }
h3 { font-size: 11pt; margin: 0 0 8px; display: flex; justify-content: space-between; gap: 12px; }
p { margin: 0 0 8px; }
.meta { color: #5d5a75; margin-bottom: 14px; }
table { border-collapse: collapse; width: 100%; margin: 4px 0 10px; }
th, td { text-align: left; padding: 4px 7px; border-bottom: 1px solid #e4e2ef; vertical-align: top; }
th { background: #f2f1fa; font-weight: 600; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
.file { white-space: nowrap; }
h2.new-page { break-before: page; page-break-before: always; }
.level { display: inline-block; padding: 0 8px; border-radius: 9px; font-weight: 600; white-space: nowrap; }
.low { background: #e3f4e8; color: #17603a; }
.medium { background: #fff2cc; color: #6e5200; }
.high { background: #ffe3d1; color: #8f3400; }
.very-high { background: #fbdde2; color: #911126; }
section.email { border: 1px solid #e4e2ef; border-radius: 8px; padding: 10px 14px 4px; margin: 12px 0;
                break-inside: avoid; page-break-inside: avoid; }
table.facts th { width: 22%; background: none; font-weight: 600; color: #4a4766; }
code { font-family: Consolas, "DejaVu Sans Mono", monospace; font-size: 9pt; word-break: break-all; }
.notes { background: #f7f6fc; border-left: 4px solid #4b3fd6; padding: 8px 12px; }
footer { color: #6d6a85; font-size: 8.5pt; margin-top: 18px; border-top: 1px solid #e4e2ef; padding-top: 6px; }
"""


def _level(level: str, score: int | None = None) -> str:
    css = level.lower().replace(' ', '-')
    shown = f'{level} &middot; {score}' if score is not None else level
    return f'<span class="level {css}">{shown}</span>'


def _row(*cells: str, nums: tuple[int, ...] = ()) -> str:
    return '<tr>' + ''.join(f'<td class="num">{c}</td>' if i in nums else f'<td>{c}</td>'
                            for i, c in enumerate(cells)) + '</tr>'


def _email(a) -> str:
    s = a.sender
    sent_from = escape(f'{s.name} <{s.address}>' if s.name else s.address)
    checks = ', '.join(f'{m.upper()} {escape(a.auth.get(m, "none"))}' for m in ('spf', 'dkim', 'dmarc'))
    links = '<br>'.join(f'{escape(l.text[:60])} &rarr; <code>{escape(l.href)}</code>' for l in a.links) or 'none'
    facts = [('Subject', escape(a.subject) or '(none)'), ('From', sent_from),
             ('Reply-To', escape(s.reply_domain) or '-'), ('Bounces to', escape(s.return_domain) or '-'),
             ('SPF, DKIM, DMARC', checks), ('Route', '<br>'.join(escape(h) for h in a.route) or '-'),
             ('Links', links), ('Attachments', escape(', '.join(a.attachments)) or 'none')]
    rows = ''.join(f'<tr><th>{k}</th><td>{v}</td></tr>' for k, v in facts)
    if a.findings:
        signs = ''.join(_row(f'+{f.points}', escape(f.message), escape(f.evidence)) for f in a.findings)
        signs = f'<table><tr><th>Points</th><th>Sign</th><th>Evidence</th></tr>{signs}</table>'
    else:
        signs = '<p>No signs of phishing found.</p>'
    total = sum(f.points for f in {f.sign: f for f in a.findings}.values())
    note = f' The signs add up to {total}; the score stops at 100.' if total > 100 else ''
    return (f'<section class="email"><h3><span>{escape(a.file)}</span>{_level(a.level, a.score)}</h3>'
            f'<table class="facts">{rows}</table>{signs}<p class="meta">{note}</p></section>')


def write_report(path: Path, analyses: list, source: str, notes: str = '') -> None:
    """Write the audit of every analysed email to path (UTF-8 HTML)."""
    when = datetime.now().astimezone()
    order = sorted(analyses, key=lambda a: (-a.score, a.file))
    counts = {name: sum(a.level == name for a in analyses) for name in ('Low', 'Medium', 'High', 'Very high')}
    summary = ', '.join(f'{n} {name}' for name, n in counts.items())
    rows = ''.join(_row(_level(a.level), str(a.score), f'<span class="file">{escape(Path(a.file).stem)}</span>',
                        escape(a.sender.address), escape(a.subject), nums=(1,)) for a in order)
    paragraphs = [p.strip() for p in notes.split('\n\n') if p.strip()]
    notes_html = ''.join(f'<p>{escape(" ".join(p.split()))}</p>' for p in paragraphs)
    notes_html = (f'<h2>Analyst\'s notes</h2><div class="notes">{notes_html}</div>' if notes_html else '')
    html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Email security audit</title><style>{STYLE}</style></head>
<body>
<h1>Email security audit</h1>
<p class="meta">{len(analyses)} emails from {escape(source)}, checked by Mail Check on
{when.strftime('%d %B %Y at %H:%M')} (UTC{when.strftime('%z')[:3]}:{when.strftime('%z')[3:]}).</p>
<h2>Summary</h2>
<p>{summary}. Low is 0 to 19 points, Medium 20 to 49, High 50 to 79, Very high 80 or more.</p>
<table><tr><th>Risk</th><th class="num">Score</th><th>Email</th><th>From</th><th>Subject</th></tr>{rows}</table>
{notes_html}
<h2 class="new-page">Each email</h2>
{''.join(_email(a) for a in order)}
<footer>Mail Check reads email files only: it never opens a link or an attachment. A score is a guide for a
person to check, not a verdict.</footer>
</body></html>
"""
    Path(path).write_text(html, encoding='utf-8')



# ---------------------------------------------------------------------------
# Command-line interface and embedded practice inbox
import argparse
import sys
import base64
import zlib
import zipfile
import io
from datetime import datetime
from html import escape

PRACTICE_DATA_ZIP = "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"

def ensure_practice_inbox(folder: Path) -> None:
    """Create the included fictional practice emails when the default folder is absent."""
    if folder.exists() and any(folder.glob("*.eml")):
        return
    folder.mkdir(parents=True, exist_ok=True)
    raw = zlib.decompress(base64.b64decode(PRACTICE_DATA_ZIP))
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        archive.extractall(folder)

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Analyse .eml files for signs of phishing. Files only; links and attachments are never opened.")
    parser.add_argument("path", nargs="?", type=Path, default=Path("data/inbox"), help="an .eml file or a folder (default: embedded practice inbox)")
    parser.add_argument("--report", type=Path, help="write an HTML audit report")
    parser.add_argument("--notes", type=Path, help="text file containing analyst notes for the report")
    args = parser.parse_args(argv)
    if args.path == Path("data/inbox") and not args.path.exists():
        ensure_practice_inbox(args.path)
    paths = sorted(args.path.glob("*.eml")) if args.path.is_dir() else [args.path]
    if not paths or not paths[0].exists():
        print(f"No .eml files found at {args.path}")
        return 2
    analyses = [analyse(p) for p in paths]
    if args.path.is_dir():
        show_table(analyses, args.path.as_posix())
    else:
        show_one(analyses[0])
    if args.report:
        notes = args.notes.read_text(encoding="utf-8") if args.notes and args.notes.exists() else ""
        write_report(args.report, analyses, args.path.as_posix(), notes)
        print(f"\nReport saved to {args.report}: open it in a browser and print it to PDF.")
    return 0

def safe(text: str, size: int = 0) -> str:
    text = ''.join(ch if ch.isprintable() else '?' for ch in str(text))
    return text[:size - 3] + '...' if size and len(text) > size else text

def show_table(analyses: list, source: str):
    print(f"Mail Check: {len(analyses)} emails in {source}\n")
    print(f"{'RISK':<10}{'SCORE':>5}  {'EMAIL':<27}FROM")
    for a in sorted(analyses, key=lambda a: (-a.score, a.file)):
        print(f"{a.level:<10}{a.score:>5}  {safe(Path(a.file).stem, 26):<27}{safe(a.sender.domain, 40)}")
    counts = [f"{sum(a.level == name for a in analyses)} {name}" for _, name in reversed(LEVELS)]
    print("\n" + ", ".join(counts))

def show_one(a):
    s = a.sender
    total = sum(f.points for f in {f.sign: f for f in a.findings}.values())
    extra = f" (the signs add up to {total})" if total > a.score else ""
    print(a.file)
    print(f"Risk:      {a.level}, {a.score} of 100{extra}")
    print(f"Subject:   {safe(a.subject)}")
    print(f"From:      {safe(f'{s.name} <{s.address}>' if s.name else s.address)}")
    print(f"Reply-To:  {safe(s.reply_domain) or '-'}")
    print(f"Bounces:   {safe(s.return_domain) or '-'}")
    print("Checks:    " + ", ".join(f"{m.upper()} {safe(a.auth.get(m, 'none'))}" for m in ('spf','dkim','dmarc')))
    for i, hop in enumerate(a.route):
        print(f"{'Route:' if i == 0 else '':<11}{safe(hop)}")
    for i, link in enumerate(a.links[:5]):
        print(f"{'Links:' if i == 0 else '':<11}{safe(link.text,26)} -> {safe(link.href,50)}")
    if len(a.links) > 5: print(f"{'':<11}and {len(a.links)-5} more")
    if a.attachments: print(f"Attached:  {safe(', '.join(a.attachments))}")
    print("Signs:" if a.findings else "Signs:     none found")
    for f in a.findings: print(f"  +{f.points:<3} {safe(f.message)}")

if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
