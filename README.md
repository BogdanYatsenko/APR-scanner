# ARP Network Scanner

Async-friendly ARP network scanner with optional PCAP export, CSV/JSON reporting, and interface selection. Built on Scapy.

## Features
- Discovers live IPv4 hosts on a subnet (ARP sweep).
- Outputs results to **console**, **CSV**, or **JSON**.
- Saves raw ARP **requests/replies to PCAP** for later analysis (e.g., Wireshark).
- Supports **custom interface**, **timeout**, and **retry**.
- Clear logging and graceful error handling.
- Single-file CLI script: `arp_scan.py`.

## Requirements
- Python **3.8+**
- [`scapy`](https://scapy.net/)

Install:
```bash
pip install scapy
```

> **Note (permissions):** ARP scanning operates on Layer 2 and typically **requires administrator/root privileges**.  
> - Linux/macOS: run with `sudo`.  
> - Windows: run from an **Administrator** shell.

## Usage
```bash
python arp_scan.py -t 192.168.1.0/24
```

### Common options
- `-t, --target` — target IPv4 or CIDR (e.g., `192.168.0.0/24`, `192.168.0.10`) **[required]**
- `-i, --iface` — network interface name (optional; uses Scapy default if omitted)
- `--timeout` — wait time for responses in seconds (default: `3`)
- `--retry` — number of resend attempts for unanswered packets (default: `1`)
- `--pcap` — path to write captured ARP request/reply frames (PCAP)
- `--csv` — path to write discovered devices as CSV (`ip,mac`)
- `--json` — path to write discovered devices as JSON
- `-v, --verbose` — show Scapy debug output

### Examples
Scan a /24 and print results:
```bash
sudo python arp_scan.py -t 192.168.1.0/24
```

Scan a single host and save PCAP:
```bash
sudo python arp_scan.py -t 192.168.1.10 --pcap out/arp_packets.pcap
```

Scan using a specific interface with CSV/JSON export:
```bash
sudo python arp_scan.py -t 10.0.0.0/24 -i eth0 --csv out/hosts.csv --json out/hosts.json
```

Increase timeout and retries for noisy networks:
```bash
sudo python arp_scan.py -t 192.168.1.0/24 --timeout 5 --retry 2
```

## Output
Console table:
```
IP Address        MAC Address
-----------------------------
192.168.1.1       aa:bb:cc:dd:ee:ff
192.168.1.23      11:22:33:44:55:66
```
CSV (`--csv`):
```csv
ip,mac
192.168.1.1,aa:bb:cc:dd:ee:ff
192.168.1.23,11:22:33:44:55:66
```
JSON (`--json`):
```json
[
  {"ip": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:ff"},
  {"ip": "192.168.1.23", "mac": "11:22:33:44:55:66"}
]
```

## Troubleshooting
- **PermissionError / Operation not permitted**: run as admin/root (`sudo`).  
- **No devices discovered**:
  - Verify the correct interface with `-i`.
  - Increase `--timeout` and `--retry`.
  - Ensure you are on the same Layer 2 segment (ARP does not cross routers).
- **Windows issues**: run from an Administrator PowerShell/CMD, and consider disabling overly restrictive firewall rules during testing.

## Security & Ethics
Use this tool **only on networks you own or have explicit permission to test**. Unauthorized scanning may be illegal and unethical.

## Project Structure
```
.
├─ arp_scan.py
└─ README.md
```

## License
MIT. See `LICENSE`.


### 📦 About the migration
This repository was migrated as part of my Portfolio Refresh.
Originally developed locally; during migration I added README, .env.example, Docker/CI, and minor improvements.

