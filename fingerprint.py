"""
fingerprint.py
Best-effort router/admin-panel identification: probes common web-admin
ports over HTTP(S), reads the Server header and <title>, and matches
against known vendor signatures.

Hardening notes:
  * requests.get is called with redirects disabled by default; if a
    device issues a redirect we follow it manually, one hop at a time,
    and re-validate that the resolved host is STILL a private IP before
    following it. This stops a malicious/compromised LAN device from
    using this tool as an SSRF pivot into other networks.
  * Response bodies are capped (MAX_BODY_BYTES) so a device that streams
    an endless/huge response can't be used to exhaust memory.
"""
import ipaddress
import re
import socket

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

TIMEOUT = 2.5
MAX_REDIRECTS = 2
MAX_BODY_BYTES = 200_000  # plenty for a login page's <title>/headers

SIGNATURES = [
    (r"tp-?link", "TP-Link"),
    (r"d-?link", "D-Link"),
    (r"netgear", "Netgear"),
    (r"mikrotik|routeros", "MikroTik"),
    (r"huawei", "Huawei"),
    (r"tenda", "Tenda"),
    (r"asus", "ASUS"),
    (r"xiaomi|mi\s*wifi|miwifi", "Xiaomi"),
    (r"zte", "ZTE"),
    (r"fiberhome", "Fiberhome"),
    (r"indihome", "Indihome (ZTE/Fiberhome)"),
    (r"cisco", "Cisco"),
    (r"ubiquiti|unifi|edgeos", "Ubiquiti"),
    (r"mercusys", "Mercusys"),
    (r"draytek|vigor", "DrayTek"),
]


def _host_is_private(host: str) -> bool:
    """Resolve host (may already be an IP) and require every resolved
    address to be private. Used to vet redirect targets."""
    try:
        ipaddress.ip_address(host)
        return ipaddress.ip_address(host).is_private
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    for info in infos:
        addr = info[4][0]
        try:
            if not ipaddress.ip_address(addr).is_private:
                return False
        except ValueError:
            return False
    return True


def _bounded_get(url: str):
    """GET with redirects disabled, manually re-validated hop by hop,
    and a hard cap on how many response bytes we'll read."""
    hops = 0
    while True:
        try:
            r = requests.get(url, timeout=TIMEOUT, verify=False,
                              allow_redirects=False, stream=True)
        except requests.RequestException:
            return None

        if r.is_redirect and hops < MAX_REDIRECTS:
            location = r.headers.get("Location", "")
            next_url = requests.compat.urljoin(url, location)
            host = requests.utils.urlparse(next_url).hostname or ""
            if not _host_is_private(host):
                return None  # refuse to follow redirect off the LAN
            url = next_url
            hops += 1
            continue

        # Read at most MAX_BODY_BYTES of the body.
        body = b""
        try:
            for chunk in r.iter_content(chunk_size=8192):
                body += chunk
                if len(body) >= MAX_BODY_BYTES:
                    break
        except requests.RequestException:
            pass
        r._content = body  # let r.text work normally below
        return r


def _grab(url):
    r = _bounded_get(url)
    if r is None:
        return None
    try:
        text = r.text
    except Exception:
        text = ""
    title_match = re.search(r"<title[^>]*>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
    title = title_match.group(1).strip() if title_match else ""
    server = r.headers.get("Server", "")
    www_auth = r.headers.get("WWW-Authenticate", "")
    return {
        "status": r.status_code,
        "title": title[:200],
        "server": server[:200],
        "www_authenticate": www_auth,
        "requires_basic_auth": r.status_code == 401 and "basic" in www_auth.lower(),
    }


def identify_router(ip: str) -> dict:
    """Try HTTP(S) on common admin ports; return the richest match found.
    Caller is responsible for ensuring `ip` is a private address."""
    best = {
        "ip": ip,
        "reachable": False,
        "brand_guess": "Unknown",
        "port": None,
        "scheme": None,
        "title": "",
        "server": "",
        "requires_basic_auth": False,
    }
    for scheme, port in [("http", 80), ("http", 8080), ("https", 443), ("https", 8443)]:
        url = f"{scheme}://{ip}:{port}/"
        info = _grab(url)
        if info is None:
            continue
        best["reachable"] = True
        best["port"] = port
        best["scheme"] = scheme
        best["title"] = info["title"]
        best["server"] = info["server"]
        best["requires_basic_auth"] = info["requires_basic_auth"]

        haystack = f"{info['title']} {info['server']} {info['www_authenticate']}".lower()
        for pattern, brand in SIGNATURES:
            if re.search(pattern, haystack):
                best["brand_guess"] = brand
                return best  # strong match, stop here
    return best
