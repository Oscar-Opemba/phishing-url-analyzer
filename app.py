__version__ = "0.3.0"
import argparse
import ipaddress
import json
import re
from urllib.parse import urlsplit
from common import serve
from security_utils import validate_url

SHORTENERS={'bit.ly','tinyurl.com','t.co','goo.gl','ow.ly','is.gd','buff.ly'}; SUSPICIOUS_TLDS={'.zip','.mov','.click','.top','.xyz','.work','.gq','.tk'}
def analyze(values):
    raw=values.get('url','').strip()
    try: parsed=validate_url(raw,allow_private=True)
    except ValueError as exc: return {'error':str(exc)}
    host=(parsed.hostname or '').lower(); signals=[]
    if parsed.scheme=='http': signals.append('The URL is not protected by HTTPS.')
    try:
        address=ipaddress.ip_address(host)
        if address.is_private or address.is_loopback or address.is_reserved: signals.append('The hostname is a private, loopback, or reserved IP address.')
        else: signals.append('The hostname is a literal IP address.')
    except ValueError: pass
    if 'xn--' in host: signals.append('The hostname contains punycode; inspect for look-alike characters.')
    if parsed.username or parsed.password: signals.append('The URL includes user-info before the host.')
    if len(raw)>120: signals.append('The URL is unusually long.')
    if host in SHORTENERS: signals.append('The host is a URL-shortening service; the final destination is hidden.')
    if host.count('.')>3: signals.append('The hostname has many subdomain labels.')
    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS): signals.append('The top-level domain deserves additional context review.')
    if raw.count('%')>=3: signals.append('The URL uses several percent-encoded characters.')
    if re.search(r'(?i)(login|verify|urgent|account|secure).{0,8}(=|%3d|/)',parsed.path+'?'+parsed.query): signals.append('The path or query uses language commonly seen in credential-lure links.')
    score=min(100,len(signals)*18); verdict='low signal' if score<25 else 'review' if score<55 else 'high signal'
    return {'url':raw,'hostname':host,'score':score,'verdict':verdict,'signals':signals,'network_request_made':False,'note':'Heuristics are not proof of phishing. Never enter credentials after following an untrusted link.'}

def main():
    parser=argparse.ArgumentParser(description='Analyze URL risk signals without making a network request.')
    parser.add_argument('url',nargs='?'); parser.add_argument('--web',action='store_true'); parser.add_argument('--port',type=int,default=8085)
    parser.add_argument('--version',action='version',version=__version__)
    args=parser.parse_args()
    if args.web: serve('Phishing URL Analyzer',[('url','URL','url','https://example.com/login')],analyze,args.port)
    elif args.url: print(json.dumps(analyze({'url':args.url}),indent=2))
    else: parser.print_help()
if __name__=='__main__': main()
