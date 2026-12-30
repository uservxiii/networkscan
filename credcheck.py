"""
credcheck.py
Tests a short list of well-known DEFAULT (never changed) username/password
pairs against a router's web admin login, so the owner can tell whether
their own gateway is still on factory credentials.

IMPORTANT correctness note: most consumer routers (including the common
ZTE/Huawei/Fiberhome ISP modems like the F660) do NOT gate their admin
page with HTTP Basic-Auth. Their "/" page is a custom HTML/JS login form
that returns 200 OK to EVERYONE, whether or not you're logged in — the
real check happens later, client-side or against a separate endpoint.
If we blindly reused "200 = success" for every credential pair against
such a page, every single attempt would look like a successful login,
which is exactly the false-positive bug this version fixes.

So before trying any credentials, we first probe the page unauthenticated:
  * If it replies 401 with a `WWW-Authenticate: Basic` header, this is a
    real Basic-Auth gate, and testing credentials against it is meaningful.
  * Otherwise (200, a custom login page, etc.) we do NOT run the credential
    list at all — doing so would be theater, not a real test — and we
    report that explicitly so the person can check manually instead.

Hard safety rules (not configurable from the UI, re-checked here even if
a caller skips the API-layer checks — defense in depth):
  * Target must be a private/LAN IP address (RFC1918 / link-local).
  * scheme/port are strictly validated.
  * Redirects are not followed blindly — this stops a malicious device
    from using this tool as an SSRF pivot off the LAN.
  * A short delay is inserted between attempts and the attempt count
    is capped, so this cannot function as a real brute-force tool.
"""
import ipaddress
import json
import os
import time

import requests
import urllib3

from scanner import is_private_ip
from fingerprint import _host_is_private  # reuse the same redirect-target guard

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

TIMEOUT = 3
DELAY_BETWEEN_ATTEMPTS = 0.4
MAX_ATTEMPTS = 12
MAX_BODY_BYTES = 50_000

_CREDS_PATH = os.path.join(os.path.dirname(__file__), "default_creds.json")
with open(_CREDS_PATH, "r", encoding="utf-8") as f:
    DEFAULT_CREDS = json.load(f)


def _candidate_list(brand: str):
    seen = set()
    out = []
    for pair in DEFAULT_CREDS.get(brand, []) + DEFAULT_CREDS["generic"]:
        key = tuple(pair)
        if key not in seen:
            seen.add(key)
            out.append(pair)
    return out[:MAX_ATTEMPTS]


def _request(url: str, auth=None):
    """GET with redirects disabled and re-validated manually, body size
    capped. Returns (status_code_or_None, www_authenticate, error_str)."""
    try:
        r = requests.get(url, auth=auth, timeout=TIMEOUT, verify=False,
                          allow_redirects=False, stream=True)
    except requests.RequestException as e:
        return None, "", type(e).__name__

    hops = 0
    while r.is_redirect and hops < 2:
        location = r.headers.get("Location", "")
        next_url = requests.compat.urljoin(url, location)
        host = requests.utils.urlparse(next_url).hostname or ""
        if not _host_is_private(host):
            return None, "", "redirect_off_lan_blocked"
        try:
            r = requests.get(next_url, auth=auth, timeout=TIMEOUT, verify=False,
                              allow_redirects=False, stream=True)
        except requests.RequestException as e:
            return None, "", type(e).__name__
        hops += 1

    try:
        total = 0
        for chunk in r.iter_content(chunk_size=8192):
            total += len(chunk)
            if total >= MAX_BODY_BYTES:
                break
    except requests.RequestException:
        pass

    return r.status_code, r.headers.get("WWW-Authenticate", ""), None


def audit_credentials(ip: str, scheme: str, port: int, brand: str, consent: bool):
    """Try default creds via HTTP Basic Auth — but only when the target
    actually gates its page with Basic-Auth in the first place."""
    if not consent:
        return {"error": "consent_required",
                "message": "Konfirmasi dulu bahwa ini jaringan/perangkat milik Anda sendiri."}

    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return {"error": "ip_not_private", "message": "Alamat IP tidak valid."}
    if not is_private_ip(ip):
        return {"error": "ip_not_private",
                "message": "Hanya alamat IP jaringan lokal (LAN) yang boleh diuji."}

    if scheme not in ("http", "https"):
        return {"error": "bad_scheme", "message": "Skema harus http atau https."}
    if not isinstance(port, int) or not (1 <= port <= 65535):
        return {"error": "bad_port", "message": "Port tidak valid."}

    base_url = f"{scheme}://{ip}:{port}/"

    # --- Step 1: is this page even protected by HTTP Basic-Auth? ---
    baseline_status, www_auth, baseline_err = _request(base_url, auth=None)
    uses_basic_auth = (baseline_status == 401 and "basic" in www_auth.lower())

    if not uses_basic_auth:
        return {
            "ip": ip,
            "tested_mode": "not_basic_auth",
            "basic_auth_detected": False,
            "baseline_status": baseline_status,
            "attempts_made": 0,
            "attempts": [],
            "vulnerable": None,
            "found_credentials": None,
            "manual_candidates": _candidate_list(brand),
            "note": ("Halaman admin router ini memakai form login kustom (HTML/JS), "
                     "bukan HTTP Basic-Auth, jadi tidak bisa diuji otomatis secara aman — "
                     "menguji dengan asumsi yang salah hanya akan memberi hasil yang "
                     "menyesatkan. Silakan cek manual lewat browser menggunakan daftar "
                     "kombinasi umum di bawah.")
        }

    # --- Step 2: it's really Basic-Auth, so testing creds is meaningful ---
    candidates = _candidate_list(brand)
    attempts = []
    found = None

    for user, pwd in candidates:
        time.sleep(DELAY_BETWEEN_ATTEMPTS)
        status, _, err = _request(base_url, auth=(user, pwd))
        ok = status is not None and status != 401
        attempt = {"username": user, "password": pwd, "status": status, "success": ok}
        if err:
            attempt["error"] = err
        attempts.append(attempt)
        if ok and found is None:
            found = {"username": user, "password": pwd}
            break  # no need to keep trying once we've confirmed access

    return {
        "ip": ip,
        "tested_mode": "http_basic_auth",
        "basic_auth_detected": True,
        "baseline_status": baseline_status,
        "attempts_made": len(attempts),
        "attempts": attempts,
        "vulnerable": found is not None,
        "found_credentials": found,
        "note": "Diuji lewat HTTP Basic-Auth sungguhan (halaman membalas 401 tanpa kredensial yang benar)."
    }
