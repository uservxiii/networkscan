"""
scanner.py
Local network discovery: ping-sweeps the subnet the machine running this
app is connected to, then reads the OS ARP table to map IP -> MAC, and
guesses the device vendor from the MAC's OUI (first 3 bytes).

Deliberately uses only ping + the system ARP table (no raw sockets / no
scapy) so it runs without admin/root privileges on Windows, macOS and
Linux alike.
"""
import ipaddress
import platform
import re
import socket
import subprocess
import concurrent.futures

PING_TIMEOUT_MS = 500
MAX_WORKERS = 64

# Small, best-effort OUI (MAC prefix) -> vendor table focused on common
# consumer/SOHO router & networking-gear manufacturers.
OUI_VENDORS = {
    "00:14:78": "TP-Link", "50:C7:BF": "TP-Link", "A4:2B:B0": "TP-Link",
    "D8:5D:4C": "TP-Link", "EC:08:6B": "TP-Link", "F4:F2:6D": "TP-Link",
    "00:1F:33": "Netgear", "20:E5:2A": "Netgear", "44:94:FC": "Netgear",
    "A0:21:B7": "Netgear", "C0:3F:0E": "Netgear",
    "00:18:E7": "D-Link", "1C:7E:E5": "D-Link", "90:94:E4": "D-Link",
    "B8:A3:86": "D-Link", "CC:B2:55": "D-Link",
    "00:0C:42": "MikroTik", "4C:5E:0C": "MikroTik", "64:D1:54": "MikroTik",
    "48:A2:E6": "Huawei", "70:72:3C": "Huawei", "E0:19:1D": "Huawei",
    "F4:9F:F3": "Huawei", "00:E0:FC": "Huawei",
    "1C:B0:94": "Tenda", "C8:3A:35": "Tenda", "D4:EE:07": "Tenda",
    "08:57:00": "ASUS", "1C:B7:2C": "ASUS", "2C:FD:A1": "ASUS",
    "AC:22:0B": "ASUS", "F8:32:E4": "ASUS",
    "DC:9F:DB": "Mercusys", "50:91:4A": "Mercusys",
    "64:66:B3": "Xiaomi", "28:6C:07": "Xiaomi", "34:CE:00": "Xiaomi",
    "00:1A:2B": "Cisco", "00:1B:D4": "Cisco", "58:AC:78": "Cisco",
    "F0:9F:C2": "Ubiquiti", "24:A4:3C": "Ubiquiti", "DC:9F:DB": "Ubiquiti",
    "00:26:5A": "ZTE", "C8:94:BB": "ZTE",
    "20:F1:9E": "Indihome/ZTE", "00:22:A1": "Fiberhome",
}


def get_local_ip_and_subnet():
    """Return (local_ip, network) for the primary interface, e.g.
    ('192.168.1.23', IPv4Network('192.168.1.0/24'))."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
    except Exception:
        local_ip = socket.gethostbyname(socket.gethostname())
    finally:
        s.close()
    network = ipaddress.ip_network(f"{local_ip}/24", strict=False)
    return local_ip, network


def is_private_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _ping(ip: str) -> bool:
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(PING_TIMEOUT_MS), ip]
    else:
        timeout_s = max(1, PING_TIMEOUT_MS // 1000)
        cmd = ["ping", "-c", "1", "-W", str(timeout_s), ip]
    try:
        result = subprocess.run(
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2
        )
        return result.returncode == 0
    except Exception:
        return False


def ping_sweep(network: ipaddress.IPv4Network, progress_cb=None):
    """Ping every host in the /24 concurrently. Returns list of live IPs."""
    hosts = [str(ip) for ip in network.hosts()]
    live = []
    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        futures = {ex.submit(_ping, ip): ip for ip in hosts}
        for fut in concurrent.futures.as_completed(futures):
            ip = futures[fut]
            done += 1
            if progress_cb:
                progress_cb(done, len(hosts))
            try:
                if fut.result():
                    live.append(ip)
            except Exception:
                pass
    return sorted(live, key=lambda ip: tuple(int(p) for p in ip.split(".")))


def read_arp_table():
    """Parse the OS ARP cache into {ip: mac}."""
    system = platform.system().lower()
    mapping = {}
    try:
        if system == "windows":
            out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=5).stdout
            for line in out.splitlines():
                m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9A-Fa-f-]{17})", line)
                if m:
                    ip, mac = m.group(1), m.group(2).replace("-", ":")
                    mapping[ip] = mac.upper()
        else:
            out = subprocess.run(["arp", "-n"], capture_output=True, text=True, timeout=5).stdout
            for line in out.splitlines():
                m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+.*\s([0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5})", line)
                if m:
                    mapping[m.group(1)] = m.group(2).upper()
    except Exception:
        pass
    return mapping


def vendor_for_mac(mac: str) -> str:
    if not mac:
        return "Unknown"
    prefix = mac.upper()[0:8]
    return OUI_VENDORS.get(prefix, "Unknown")


def get_default_gateway():
    """Best-effort default gateway detection, cross-platform."""
    system = platform.system().lower()
    try:
        if system == "windows":
            out = subprocess.run(["ipconfig"], capture_output=True, text=True, timeout=5).stdout
            m = re.search(r"Default Gateway[^\d]*(\d+\.\d+\.\d+\.\d+)", out)
            if m:
                return m.group(1)
        elif system == "darwin":
            out = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=5).stdout
            m = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", out)
            if m:
                return m.group(1)
        else:
            out = subprocess.run(["ip", "route"], capture_output=True, text=True, timeout=5).stdout
            m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
            if m:
                return m.group(1)
    except Exception:
        pass
    return None


def scan_network(progress_cb=None):
    """Full discovery pass: returns dict with local_ip, gateway, and devices[]."""
    local_ip, network = get_local_ip_and_subnet()
    gateway = get_default_gateway()
    live_ips = ping_sweep(network, progress_cb=progress_cb)
    # Make sure the gateway itself is included even if ping was blocked
    if gateway and gateway not in live_ips and is_private_ip(gateway):
        live_ips.append(gateway)
    arp = read_arp_table()

    devices = []
    for ip in live_ips:
        mac = arp.get(ip, "")
        vendor = vendor_for_mac(mac)
        devices.append({
            "ip": ip,
            "mac": mac or "Unknown",
            "vendor": vendor,
            "is_gateway": ip == gateway,
        })

    devices.sort(key=lambda d: (not d["is_gateway"], tuple(int(p) for p in d["ip"].split("."))))
    return {
        "local_ip": local_ip,
        "subnet": str(network),
        "gateway": gateway,
        "devices": devices,
    }
