"""
LAN-only access checks for the AppManager admin section.

IMPORTANT: Read `instructions/architecture` before making changes.
"""
import ipaddress
import time
import urllib.request

from flask import request

# Home LAN plus loopback. Admin stays reachable from other machines in the house.
ADMIN_NETWORKS = (
    ipaddress.ip_network('127.0.0.0/8'),
    ipaddress.ip_network('::1/128'),
    ipaddress.ip_network('192.168.2.0/24'),
)

PUBLIC_ADMIN_PREFIXES = (
    '/blackgrid/admin/uploads/',
)
_PUBLIC_IP_CACHE = {'value': None, 'checked_at': 0.0}
_PUBLIC_IP_TTL_SECONDS = 300


class CapturePeerAddr:
    """Remember the TCP peer before ProxyFix rewrites REMOTE_ADDR."""

    def __init__(self, wsgi_app):
        self.wsgi_app = wsgi_app

    def __call__(self, environ, start_response):
        environ['appmanager.peer_addr'] = environ.get('REMOTE_ADDR')
        return self.wsgi_app(environ, start_response)


def parse_ip(value):
    """Return an IP address object, or None when the value is missing or invalid."""
    text = str(value or '').split('%')[0].strip()
    if not text:
        return None
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def current_public_ip():
    """Return this server's current public IPv4 address, cached for a few minutes."""
    now = time.time()
    cached = _PUBLIC_IP_CACHE.get('value')
    if cached and now - float(_PUBLIC_IP_CACHE.get('checked_at') or 0) < _PUBLIC_IP_TTL_SECONDS:
        return cached
    for url in ('https://api.ipify.org', 'https://ifconfig.me/ip'):
        try:
            with urllib.request.urlopen(url, timeout=3) as response:
                text = response.read().decode('utf-8', 'replace').strip()
            address = parse_ip(text)
            if address and address.version == 4 and not address.is_private and not address.is_loopback:
                _PUBLIC_IP_CACHE['value'] = str(address)
                _PUBLIC_IP_CACHE['checked_at'] = now
                return str(address)
        except Exception:
            continue
    return cached


def ip_allowed(value):
    """Return True for loopback, the home LAN, or this house's public IP after NAT hairpin."""
    address = parse_ip(value)
    if address is None:
        return False
    if any(address in network for network in ADMIN_NETWORKS):
        return True
    public_ip = parse_ip(current_public_ip())
    return bool(public_ip and address == public_ip)


def admin_client_ip(req=None):
    """
    Return the visitor address used for the admin allowlist.

    Forwarded headers are trusted only when the TCP peer is loopback, which is
    how nginx reaches AppManager. Direct connections use the peer address so a
    client cannot spoof a LAN IP with X-Forwarded-For.
    """
    req = req or request
    peer = parse_ip(req.environ.get('appmanager.peer_addr') or req.remote_addr)
    if peer and peer.is_loopback:
        real_ip = (req.headers.get('X-Real-IP') or '').split(',')[0].strip()
        if real_ip:
            return real_ip
        forwarded = (req.headers.get('X-Forwarded-For') or '').split(',')[0].strip()
        if forwarded:
            return forwarded
        return str(peer)
    if peer:
        return str(peer)
    return req.remote_addr or ''


def admin_request_allowed(req=None):
    """Return True when this request may reach the admin section."""
    return ip_allowed(admin_client_ip(req))


def is_public_admin_path(path):
    """Logo uploads stay public so the welcome page can show app icons."""
    path = path or ''
    return any(path.startswith(prefix) for prefix in PUBLIC_ADMIN_PREFIXES)
