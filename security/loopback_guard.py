"""Loopback guard: Host/Origin/nonce validation, CSP headers, SSRF and path-confinement checks.

All helpers are dependency-free (Python standard library only) and fail closed.
"""
import hmac
import ipaddress
import os
import socket
import urllib.parse


class GuardError(Exception):
    """Raised when a request or URL fails a security check."""


# ---------------------------------------------------------------------------
# Request validation (local API surface)
# ---------------------------------------------------------------------------

def host_header_ok(host_header, port):
    """Accept only 127.0.0.1:PORT or localhost:PORT (DNS-rebinding defence)."""
    if not host_header:
        return False
    host = host_header.strip().lower()
    allowed = {
        "127.0.0.1:%d" % port,
        "localhost:%d" % port,
    }
    if port == 80:
        allowed.add("127.0.0.1")
        allowed.add("localhost")
    return host in allowed


def origin_ok(origin, port):
    """Origin is optional (non-browser clients); when present it must be our own origin."""
    if not origin:
        return True
    value = origin.strip().lower().rstrip("/")
    allowed = {
        "http://127.0.0.1:%d" % port,
        "http://localhost:%d" % port,
    }
    if port == 80:
        allowed.add("http://127.0.0.1")
        allowed.add("http://localhost")
    return value in allowed


def nonce_ok(provided, expected):
    if not provided or not expected:
        return False
    try:
        return hmac.compare_digest(str(provided), str(expected))
    except TypeError:
        return False


def csp_headers(report=False):
    """Strict Content Security Policy headers for app shell responses."""
    if report:
        # Generated report documents: inline styles only, no scripts, no network.
        csp = ("default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
               "font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'")
    else:
        csp = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
               "img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-src 'self'; "
               "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
    return {
        "Content-Security-Policy": csp,
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "X-Frame-Options": "SAMEORIGIN" if report else "DENY",
    }


# ---------------------------------------------------------------------------
# SSRF guard for supplied URLs
# ---------------------------------------------------------------------------

def validate_url(url):
    """Allow only http/https URLs whose every resolved address is globally routable.

    Blocks loopback, RFC1918, link-local, CGNAT, multicast, reserved and IPv6
    unique-local/link-local ranges. Returns the normalised URL or raises GuardError.
    """
    if not isinstance(url, str) or not url.strip():
        raise GuardError("URL is empty")
    url = url.strip()
    if len(url) > 4096:
        raise GuardError("URL is too long")
    parsed = urllib.parse.urlsplit(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise GuardError("Only http and https URLs are allowed")
    host = parsed.hostname
    if not host:
        raise GuardError("URL has no host")
    if parsed.username or parsed.password:
        raise GuardError("Credentials in URLs are not allowed")

    port = parsed.port or (443 if scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise GuardError("Host could not be resolved: %s" % host)
    if not infos:
        raise GuardError("Host could not be resolved: %s" % host)
    for info in infos:
        addr = info[4][0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            raise GuardError("Unparseable address for host: %s" % host)
        if not _ip_is_public(ip):
            raise GuardError("URL resolves to a non-public address (%s); blocked" % addr)
    return url


def _ip_is_public(ip):
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast:
        return False
    if ip.is_reserved or ip.is_unspecified:
        return False
    if not ip.is_global:
        return False
    if ip.version == 6 and ip.ipv4_mapped is not None:
        return _ip_is_public(ip.ipv4_mapped)
    return True


# ---------------------------------------------------------------------------
# Path confinement for declared roots
# ---------------------------------------------------------------------------

def canonical(path):
    return os.path.realpath(os.path.abspath(path))


def is_within(root, path):
    """True when canonical(path) is inside canonical(root)."""
    root_c = canonical(root)
    path_c = canonical(path)
    try:
        return os.path.commonpath([root_c, path_c]) == root_c
    except ValueError:
        return False


def confine_path(roots, path, must_exist=True, allow_symlink=False):
    """Resolve path and require it to live inside one of the declared roots.

    Refuses absolute escapes, '..' traversal, symlinked files and symlink
    components that resolve outside the root. Returns the canonical path.
    """
    if not isinstance(path, str) or not path.strip():
        raise GuardError("Path is empty")
    if "\x00" in path:
        raise GuardError("Path contains a null byte")
    if not roots:
        raise GuardError("No read root has been declared")
    candidate = os.path.abspath(path)
    real = os.path.realpath(candidate)
    if must_exist and not os.path.exists(real):
        raise GuardError("Path does not exist")
    if not allow_symlink and os.path.islink(candidate):
        raise GuardError("Symbolic links are refused")
    if not allow_symlink and os.path.islink(real):
        raise GuardError("Symbolic links are refused")
    contained = False
    for root in roots:
        if is_within(root, real):
            contained = True
            break
    if not contained:
        raise GuardError("Path escapes the declared read roots")
    return real


def confined_walk(roots, root, path):
    """Confine a path to a specific declared root (used by walk_dir)."""
    root_real = canonical(root)
    if not any(is_within(r, root_real) for r in roots):
        raise GuardError("Directory is not a declared read root")
    real = os.path.realpath(os.path.abspath(path))
    if not is_within(root_real, real):
        raise GuardError("Path escapes the declared directory root")
    return real
