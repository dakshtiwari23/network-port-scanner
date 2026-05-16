import socket
import threading
import argparse
import ipaddress
from datetime import datetime

# Common ports and their service names
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 135: "RPC",
    139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5900: "VNC", 8080: "HTTP-Alt"
}

open_ports = []
lock = threading.Lock()


def scan_port(host, port, timeout=1):
    """Attempt to connect to a port and record if open."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        if result == 0:
            service = COMMON_PORTS.get(port, "Unknown")
            with lock:
                open_ports.append((port, service))
    except (socket.error, OSError):
        pass


def resolve_host(target):
    """Resolve hostname to IP address."""
    try:
        ip = socket.gethostbyname(target)
        return ip
    except socket.gaierror:
        print(f"[ERROR] Could not resolve host: {target}")
        return None


def grab_banner(host, port, timeout=2):
    """Try to grab a service banner from an open port."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))
        sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
        banner = sock.recv(1024).decode(errors="ignore").strip()
        sock.close()
        return banner.split("\n")[0] if banner else "N/A"
    except Exception:
        return "N/A"


def run_scan(target, start_port, end_port, threads=100, banners=False):
    """Run a threaded port scan on the target."""
    ip = resolve_host(target)
    if not ip:
        return

    print("\n" + "=" * 55)
    print(f"  Network Port Scanner — github.com/daksh-tiwari")
    print("=" * 55)
    print(f"  Target   : {target} ({ip})")
    print(f"  Port Range: {start_port} – {end_port}")
    print(f"  Started  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 55 + "\n")

    thread_list = []
    for port in range(start_port, end_port + 1):
        t = threading.Thread(target=scan_port, args=(ip, port))
        thread_list.append(t)
        t.start()
        # Throttle: max `threads` running at once
        if len(thread_list) >= threads:
            for t in thread_list:
                t.join()
            thread_list = []

    for t in thread_list:
        t.join()

    open_ports.sort()

    if not open_ports:
        print("  [*] No open ports found in the given range.\n")
    else:
        print(f"  {'PORT':<8} {'SERVICE':<15} {'BANNER'}")
        print(f"  {'-'*8} {'-'*15} {'-'*25}")
        for port, service in open_ports:
            banner = grab_banner(ip, port) if banners else ""
            flag = flag_risky_port(port)
            print(f"  {port:<8} {service:<15} {banner[:40]}  {flag}")

    print(f"\n  Scan complete. {len(open_ports)} open port(s) found.")
    print(f"  Finished : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")


def flag_risky_port(port):
    """Flag commonly exploited or insecure ports."""
    risky = {21: "⚠ FTP (unencrypted)", 23: "⚠ Telnet (unencrypted)",
             445: "⚠ SMB (ransomware target)", 3389: "⚠ RDP (brute-force risk)",
             5900: "⚠ VNC (remote access risk)"}
    return risky.get(port, "")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Simple Network Port Scanner — for educational use only."
    )
    parser.add_argument("target", help="Target hostname or IP (e.g. scanme.nmap.org)")
    parser.add_argument("-s", "--start", type=int, default=1, help="Start port (default: 1)")
    parser.add_argument("-e", "--end", type=int, default=1024, help="End port (default: 1024)")
    parser.add_argument("-t", "--threads", type=int, default=100, help="Threads (default: 100)")
    parser.add_argument("-b", "--banners", action="store_true", help="Grab service banners")

    args = parser.parse_args()

    # Validate port range
    if not (1 <= args.start <= 65535 and 1 <= args.end <= 65535):
        print("[ERROR] Ports must be between 1 and 65535.")
        exit(1)
    if args.start > args.end:
        print("[ERROR] Start port must be less than or equal to end port.")
        exit(1)

    run_scan(args.target, args.start, args.end, args.threads, args.banners)
