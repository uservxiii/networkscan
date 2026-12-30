"""
NetworkScan — Local Network & Router Security Auditor
Run with:  python app.py
Then open: http://127.0.0.1:5000

IMPORTANT: use only on networks/devices you own or are authorized to test.

Features:
  * Asynchronous background scan jobs (/api/jobs/scan + /api/jobs/<job_id>)
    with live progress polling (while keeping legacy GET /api/scan working).
  * Snapshot persistence in runs/<timestamp>-<id>.json.
  * Report exports (/api/runs/<run_id>/export?format=csv|md|json).
"""
import csv
import io
import ipaddress
import json
import logging
import os
import re
import secrets
import threading
import time
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler

from flask import Flask, Response, abort, jsonify, render_template, request

import scanner
import fingerprint
import credcheck

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RUNS_DIR = os.path.join(BASE_DIR, "runs")
os.makedirs(RUNS_DIR, exist_ok=True)

# ---------------------------------------------------------------------------
# Startup-local CSRF token & same-origin enforcement
# ---------------------------------------------------------------------------
CSRF_TOKEN = secrets.token_hex(32)
ALLOWED_ORIGINS = {"http://127.0.0.1:5000", "http://localhost:5000"}

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
LOG_PATH = os.path.join(BASE_DIR, "networkscan.log")
logger = logging.getLogger("networkscan")
logger.setLevel(logging.INFO)
if not logger.handlers:
    _handler = RotatingFileHandler(LOG_PATH, maxBytes=1_000_000, backupCount=2)
    _handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logger.addHandler(_handler)

# Locks & cooldown
_scan_lock = threading.Lock()
_last_scan_at = 0.0
_SCAN_COOLDOWN_S = 3.0
_audit_lock = threading.Lock()

# In-memory background job registry
_jobs_lock = threading.Lock()
_jobs = {}
_MAX_JOBS_KEPT = 50
_RUN_ID_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}$")


# ---------------------------------------------------------------------------
# Security headers + same-origin / CSRF enforcement
# ---------------------------------------------------------------------------
@app.after_request
def set_security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; "
        "script-src 'self'; connect-src 'self'; frame-ancestors 'none'"
    )
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _check_same_origin():
    origin = request.headers.get("Origin")
    referer = request.headers.get("Referer")
    if origin is not None:
        return origin in ALLOWED_ORIGINS
    if referer is not None:
        return any(referer.startswith(o) for o in ALLOWED_ORIGINS)
    return True


def _check_csrf():
    token = request.headers.get("X-NetworkScan-Token", "")
    return secrets.compare_digest(token, CSRF_TOKEN)


@app.before_request
def guard_api():
    if not request.path.startswith("/api/"):
        return None
    if not _check_same_origin():
        logger.warning(
            "blocked cross-origin request to %s from origin=%s referer=%s",
            request.path,
            request.headers.get("Origin"),
            request.headers.get("Referer"),
        )
        abort(403, "cross-origin request blocked")
    if not _check_csrf():
        logger.warning("blocked request to %s: missing/invalid CSRF token", request.path)
        abort(403, "missing or invalid token")
    return None


# ---------------------------------------------------------------------------
# Snapshot persistence helpers
# ---------------------------------------------------------------------------
def _save_run_snapshot(result: dict) -> str:
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_id = f"{ts}-{secrets.token_hex(4)}"
    payload = {
        "run_id": run_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        **result,
    }
    path = os.path.join(RUNS_DIR, f"{run_id}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
    return run_id


def _load_run_snapshot(run_id: str):
    if not _RUN_ID_RE.match(run_id or ""):
        return None
    path = os.path.join(RUNS_DIR, f"{run_id}.json")
    if not os.path.isfile(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _list_run_snapshots():
    items = []
    for name in sorted(os.listdir(RUNS_DIR), reverse=True):
        if not name.endswith(".json"):
            continue
        run_id = name[:-5]
        if not _RUN_ID_RE.match(run_id):
            continue
        try:
            data = _load_run_snapshot(run_id)
            if not data:
                continue
            items.append({
                "run_id": run_id,
                "created_at": data.get("created_at"),
                "local_ip": data.get("local_ip"),
                "subnet": data.get("subnet"),
                "gateway": data.get("gateway"),
                "device_count": len(data.get("devices", [])),
            })
        except Exception:
            continue
    return items


def _prune_jobs():
    with _jobs_lock:
        if len(_jobs) <= _MAX_JOBS_KEPT:
            return
        oldest = sorted(_jobs.items(), key=lambda kv: kv[1].get("created_ts", 0))
        for k, _ in oldest[: len(_jobs) - _MAX_JOBS_KEPT]:
            _jobs.pop(k, None)


def _run_scan_job(job_id: str):
    def _progress(done: int, total: int):
        with _jobs_lock:
            job = _jobs.get(job_id)
            if job:
                job["progress"] = done
                job["total"] = total

    with _jobs_lock:
        if job_id in _jobs:
            _jobs[job_id]["status"] = "running"

    try:
        result = scanner.scan_network(progress_cb=_progress)
        run_id = _save_run_snapshot(result)
        result["run_id"] = run_id
        with _jobs_lock:
            job = _jobs.get(job_id)
            if job:
                job["status"] = "done"
                job["run_id"] = run_id
                job["result"] = result
                job["finished_at"] = datetime.now(timezone.utc).isoformat()
        logger.info(
            "job scan done: job_id=%s run_id=%s subnet=%s devices=%d",
            job_id,
            run_id,
            result.get("subnet"),
            len(result.get("devices", [])),
        )
    except Exception as e:
        logger.exception("job scan failed: job_id=%s", job_id)
        with _jobs_lock:
            job = _jobs.get(job_id)
            if job:
                job["status"] = "failed"
                job["error"] = type(e).__name__
                job["finished_at"] = datetime.now(timezone.utc).isoformat()
    finally:
        if _scan_lock.locked():
            try:
                _scan_lock.release()
            except RuntimeError:
                pass


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.get("/")
def index():
    return render_template("index.html", csrf_token=CSRF_TOKEN)


@app.post("/api/jobs/scan")
def api_start_scan_job():
    global _last_scan_at
    if not _scan_lock.acquire(blocking=False):
        return jsonify({"error": "scan_in_progress", "message": "Pemindaian lain sedang berjalan."}), 429
    now = time.monotonic()
    if now - _last_scan_at < _SCAN_COOLDOWN_S:
        _scan_lock.release()
        return jsonify({"error": "rate_limited", "message": "Tunggu beberapa detik sebelum memindai lagi."}), 429
    _last_scan_at = now

    job_id = secrets.token_hex(8)
    with _jobs_lock:
        _jobs[job_id] = {
            "job_id": job_id,
            "type": "scan",
            "status": "queued",
            "progress": 0,
            "total": 254,
            "created_ts": time.time(),
            "created_at": datetime.now(timezone.utc).isoformat(),
            "finished_at": None,
            "run_id": None,
            "result": None,
            "error": None,
        }
    _prune_jobs()
    threading.Thread(target=_run_scan_job, args=(job_id,), daemon=True).start()
    return jsonify({"job_id": job_id, "status": "queued"}), 202


@app.get("/api/jobs/<job_id>")
def api_get_job(job_id: str):
    with _jobs_lock:
        job = _jobs.get(job_id)
        if not job:
            return jsonify({"error": "not_found", "message": "Job tidak ditemukan."}), 404
        return jsonify(dict(job))


@app.get("/api/scan")
def api_scan():
    """Legacy synchronous scan endpoint (kept for backward compatibility)."""
    global _last_scan_at
    if not _scan_lock.acquire(blocking=False):
        return jsonify({"error": "scan_in_progress", "message": "Pemindaian lain sedang berjalan."}), 429
    try:
        now = time.monotonic()
        if now - _last_scan_at < _SCAN_COOLDOWN_S:
            return jsonify({"error": "rate_limited", "message": "Tunggu beberapa detik sebelum memindai lagi."}), 429
        _last_scan_at = now
        result = scanner.scan_network()
        run_id = _save_run_snapshot(result)
        result["run_id"] = run_id
        logger.info(
            "scan: run_id=%s local_ip=%s subnet=%s devices=%d",
            run_id,
            result.get("local_ip"),
            result.get("subnet"),
            len(result.get("devices", [])),
        )
        return jsonify(result)
    finally:
        _scan_lock.release()


@app.get("/api/runs")
def api_list_runs():
    return jsonify({"runs": _list_run_snapshots()})

@app.get("/api/runs/<run_id>")
def api_get_run(run_id: str):
    data = _load_run_snapshot(run_id)
    if not data:
        return jsonify({"error": "not_found", "message": "Snapshot tidak ditemukan."}), 404
    return jsonify(data)


@app.get("/api/runs/<run_id>/export")
def api_export_run(run_id: str):
    data = _load_run_snapshot(run_id)
    if not data:
        return jsonify({"error": "not_found", "message": "Snapshot tidak ditemukan."}), 404
    fmt = request.args.get("format", "json").lower()

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["ip", "mac", "vendor", "is_gateway"])
        for d in data.get("devices", []):
            writer.writerow([d.get("ip", ""), d.get("mac", ""), d.get("vendor", ""), d.get("is_gateway", False)])
        return Response(
            buf.getvalue(),
            mimetype="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="networkscan-{run_id}.csv"'},
        )

    if fmt == "md":
        lines = [
            f"# NetworkScan Snapshot `{run_id}`",
            "",
            f"- **Waktu:** {data.get('created_at', '-')}",
            f"- **Local IP:** `{data.get('local_ip', '-')}`",
            f"- **Subnet:** `{data.get('subnet', '-')}`",
            f"- **Gateway:** `{data.get('gateway', '-')}`",
            f"- **Jumlah Perangkat:** {len(data.get('devices', []))}",
            "",
            "| IP | MAC | Vendor | Gateway |",
            "|---|---|---|---|",
        ]
        for d in data.get("devices", []):
            gw = "Ya" if d.get("is_gateway") else "Tidak"
            lines.append(f"| `{d.get('ip', '')}` | `{d.get('mac', '')}` | {d.get('vendor', '')} | {gw} |")
        return Response(
            "\n".join(lines) + "\n",
            mimetype="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="networkscan-{run_id}.md"'},
        )

    return Response(
        json.dumps(data, indent=2, ensure_ascii=False),
        mimetype="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="networkscan-{run_id}.json"'},
    )


@app.get("/api/fingerprint")
def api_fingerprint():
    ip = request.args.get("ip", "")
    if not _valid_private_ip(ip):
        return jsonify({"error": "ip_not_private", "message": "IP tidak valid atau bukan IP jaringan lokal."}), 400
    info = fingerprint.identify_router(ip)
    logger.info(
        "fingerprint: ip=%s brand_guess=%s reachable=%s",
        ip,
        info.get("brand_guess"),
        info.get("reachable"),
    )
    return jsonify(info)


@app.post("/api/audit")
def api_audit():
    if not _audit_lock.acquire(blocking=False):
        return jsonify({"error": "audit_in_progress", "message": "Audit lain sedang berjalan."}), 429
    try:
        data = request.get_json(silent=True) or {}

        ip = str(data.get("ip", ""))
        brand = str(data.get("brand", "generic"))[:64]
        consent = data.get("consent") is True

        scheme = data.get("scheme")
        port = data.get("port")

        if not _valid_private_ip(ip):
            return jsonify({"error": "ip_not_private", "message": "IP tidak valid atau bukan IP jaringan lokal."}), 400
        if scheme not in ("http", "https"):
            return jsonify({"error": "bad_scheme", "message": "Skema harus http atau https."}), 400
        if not isinstance(port, int) or not (1 <= port <= 65535):
            return jsonify({"error": "bad_port", "message": "Port tidak valid."}), 400

        result = credcheck.audit_credentials(ip, scheme, port, brand, consent)
        status = 400 if result.get("error") else 200
        logger.info(
            "audit: ip=%s brand=%s consent=%s vulnerable=%s attempts=%s",
            ip,
            brand,
            consent,
            result.get("vulnerable"),
            result.get("attempts_made"),
        )
        return jsonify(result), status
    finally:
        _audit_lock.release()


def _valid_private_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return False
    return scanner.is_private_ip(ip)


@app.errorhandler(403)
def forbidden(e):
    return jsonify({"error": "forbidden", "message": str(e.description)}), 403


@app.errorhandler(429)
def too_many(e):
    return jsonify({"error": "rate_limited", "message": "Terlalu banyak permintaan, coba lagi sebentar."}), 429


@app.errorhandler(500)
def server_error(e):
    logger.exception("internal error")
    return jsonify({"error": "internal_error", "message": "Terjadi kesalahan internal."}), 500


if __name__ == "__main__":
    print("\n=== NetworkScan running: open http://127.0.0.1:5000 in your browser ===\n")
    logger.info("NetworkScan starting, pid=%s", os.getpid())
    app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False, threaded=True)
