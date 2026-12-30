"""
cli.py — Command-line interface for NetAudit
Usage:
  python cli.py scan [--out result.json]
  python cli.py fingerprint 192.168.1.1
  python cli.py audit 192.168.1.1 --scheme http --port 80 --brand generic --consent
"""
import argparse
import json
import sys

import scanner
import fingerprint
import credcheck


def main():
    parser = argparse.ArgumentParser(description="NetAudit CLI — Local Network & Router Security Auditor")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan subnet lokal untuk menemukan perangkat aktif.")
    p_scan.add_argument("--out", help="Simpan hasil JSON ke berkas.")

    p_fp = sub.add_parser("fingerprint", help="Identifikasi halaman admin web router.")
    p_fp.add_argument("ip", help="Alamat IP privat target.")

    p_audit = sub.add_parser("audit", help="Uji kredensial bawaan (HTTP Basic-Auth saja).")
    p_audit.add_argument("ip", help="Alamat IP privat target.")
    p_audit.add_argument("--scheme", choices=["http", "https"], default="http")
    p_audit.add_argument("--port", type=int, default=80)
    p_audit.add_argument("--brand", default="generic")
    p_audit.add_argument("--consent", action="store_true", help="Konfirmasi bahwa ini jaringan/perangkat milik Anda.")

    args = parser.parse_args()

    if args.command == "scan":
        result = scanner.scan_network()
        text = json.dumps(result, indent=2, ensure_ascii=False)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as f:
                f.write(text + "\n")
            print(f"Hasil scan disimpan ke {args.out}")
        else:
            print(text)
    elif args.command == "fingerprint":
        if not scanner.is_private_ip(args.ip):
            print("Error: hanya alamat IP privat (LAN) yang diizinkan.", file=sys.stderr)
            sys.exit(2)
        print(json.dumps(fingerprint.identify_router(args.ip), indent=2, ensure_ascii=False))
    elif args.command == "audit":
        result = credcheck.audit_credentials(args.ip, args.scheme, args.port, args.brand, args.consent)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        if result.get("error"):
            sys.exit(1)


if __name__ == "__main__":
    main()
