import argparse
import ipaddress
import json
import re
from urllib.parse import urlsplit
from common import serve

SHORTENERS = {'bit.ly','tinyurl.com','t.co','goo.gl','ow.ly','is.gd','buff.ly'}
SUSPICIOUS_TLDS = {'.zip','.mov','.click','.top','.xyz','.work','.gq','.tk'}

def analyze(values):
    raw = values.get('url', '').strip()
    parsed = urlsplit(raw)
    signals = []
    if parsed.scheme not in ('http','https') or not parsed.hostname: return {'error': 'Enter one absolute http:// or https:// URL.'}
    host = parsed.hostname.lower()
    if parsed.scheme == 'http': signals.append('The URL is not protected by HTTPS.')
    try: ipaddress.ip_address(host); signals.append('The hostname is a literal IP address.')
    except ValueError: pass
    if 'xn--' in host: signals.append('The hostname contains punycode; inspect for look-alike characters.')
    if parsed.username or parsed.password: signals.append('The URL includes user-info before the host, which can hide the true destination.')
    if len(raw) > 90: signals.append('The URL is unusually long.')
    if host in SHORTENERS: signals.append('The host is a URL-shortening service; the final destination is hidden.')
    if host.count('.') > 3: signals.append('The hostname has many subdomain labels.')
    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS): signals.append('The top-level domain is frequently seen in disposable or abuse reports; verify context.')
    if raw.count('%') >= 3: signals.append('The URL uses several percent-encoded characters.')
    score = min(100, len(signals) * 18)
    verdict = 'low signal' if score < 25 else 'review' if score < 55 else 'high signal'
    return {'url': raw, 'hostname': host, 'score': score, 'verdict': verdict, 'signals': signals, 'note': 'Heuristics are not proof of phishing. Never enter credentials after following an untrusted link.'}

def main():
    parser = argparse.ArgumentParser(description='Analyze URL risk signals without making a network request.')
    parser.add_argument('url', nargs='?'); parser.add_argument('--web', action='store_true'); parser.add_argument('--port', type=int, default=8085)
    args = parser.parse_args()
    if args.web: serve('Phishing URL Analyzer', [('url','URL','url','https://example.com/login')], analyze, args.port)
    elif args.url: print(json.dumps(analyze({'url':args.url}), indent=2))
    else: parser.print_help()

if __name__ == '__main__': main()
