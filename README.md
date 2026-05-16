# 🔍 Network Port Scanner

A lightweight, multithreaded network port scanner built in Python — designed to identify open ports, detect running services, grab banners, and flag commonly exploited ports on a target host.

> ⚠️ **For educational and ethical use only.** Only scan systems you own or have explicit permission to scan.

---

## 📌 Features

- **Multithreaded scanning** — scans hundreds of ports concurrently using Python threads
- **Service detection** — identifies 16 common services (HTTP, SSH, FTP, SMB, RDP, etc.)
- **Banner grabbing** — optionally pulls service banners to fingerprint running software
- **Risk flagging** — highlights insecure or commonly exploited ports (Telnet, SMB, RDP, VNC)
- **Custom port ranges** — scan any range from 1 to 65535
- **Hostname resolution** — accepts both domain names and raw IP addresses

---

## 🛠️ Tech Stack

| Tool | Purpose |
|------|---------|
| Python 3 | Core language |
| `socket` | TCP connection attempts & banner grabbing |
| `threading` | Concurrent port scanning |
| `argparse` | CLI argument parsing |

No external libraries required — runs on standard Python 3.

---

## 🚀 Usage

```bash
# Basic scan (ports 1–1024)
python scanner.py scanme.nmap.org

# Custom port range
python scanner.py scanme.nmap.org -s 1 -e 500

# With banner grabbing
python scanner.py 192.168.1.1 -s 1 -e 1024 -b

# Adjust thread count
python scanner.py scanme.nmap.org -t 200
```

### Arguments

| Flag | Description | Default |
|------|-------------|---------|
| `target` | Hostname or IP to scan | Required |
| `-s` | Start port | 1 |
| `-e` | End port | 1024 |
| `-t` | Thread count | 100 |
| `-b` | Enable banner grabbing | Off |

---

## 📸 Sample Output

```
=======================================================
  Network Port Scanner — github.com/daksh-tiwari
=======================================================
  Target    : scanme.nmap.org (45.33.32.156)
  Port Range: 1 – 1024
  Started   : 2026-05-14 10:30:00
=======================================================

  PORT     SERVICE         BANNER
  -------- --------------- -------------------------
  22       SSH             SSH-2.0-OpenSSH_6.6.1p1
  80       HTTP            HTTP/1.1 200 OK
  445      SMB                                        ⚠ SMB (ransomware target)

  Scan complete. 3 open port(s) found.
  Finished : 2026-05-14 10:30:08
```

---

## 🔐 Ethical Use

This tool is built purely for learning purposes:
- Understand how TCP handshakes work
- Practice reading network service responses
- Learn how SOC analysts identify exposed services

**Do not use this tool on systems without authorization.** Unauthorized port scanning may be illegal in your jurisdiction.

---

## 📚 Concepts Demonstrated

- TCP/IP networking and socket programming
- Multithreading and thread synchronization (`threading.Lock`)
- Offensive security methodology (reconnaissance phase)
- Service enumeration — a core step in VAPT workflows
- Risk-based flagging of vulnerable services

---

## 👤 Author

**Daksh Tiwari**  
B.Tech ECE — Maharaja Surajmal Institute of Technology, Delhi  
[LinkedIn](#) | [GitHub](#)
