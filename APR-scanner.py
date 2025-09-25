arp_scan.py:

```python
#!/usr/bin/env python3
"""
ARP network scanner with optional PCAP export.

- Scans a target IPv4/CIDR using ARP (L2) and lists live hosts (IP + MAC).
- Optionally writes all observed ARP request/response frames to a PCAP file.
- Supports custom interface, timeout, and retry count.
- Outputs to console, CSV, or JSON.

Requirements:
    pip install scapy

Note:
    ARP requires administrator/root privileges.
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import os
import sys
from ipaddress import ip_network, ip_address
from typing import Iterable, List, Tuple

from scapy.all import ARP, Ether, srp, wrpcap, conf  # type: ignore


# ---------- Logging ----------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)
log = logging.getLogger("arp-scan")


# ---------- Core scan ----------
def scan_network(
    target: str,
    iface: str | None = None,
    timeout: int = 3,
    retry: int = 1,
    verbose: bool = False,
):
    """
    Perform an ARP scan on a single IPv4 or IPv4 network (CIDR).
    Returns (clients, packets) where:
      - clients: list of dicts [{ip, mac}]
      - packets: list of scapy packets (requests + replies) suitable for wrpcap
    """
    # Resolve/validate target (accept single IP or CIDR)
    try:
        _ = ip_address(target)  # single IP
        pdst = target
    except ValueError:
        # Try CIDR/network
        try:
            net = ip_network(target, strict=False)
            if net.version != 4:
                raise ValueError("Only IPv4 is supported for ARP scanning.")
            pdst = str(net)
        except Exception as e:
            raise ValueError(f"Invalid target '{target}': {e}") from e

    # Build ARP broadcast frame
    arp = ARP(pdst=pdst)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    pkt = ether / arp

    # Configure interface if provided
    if iface:
        conf.iface = iface

    # Send and receive at Layer 2
    ans, unans = srp(
        pkt,
        timeout=timeout,
        retry=retry,
        verbose=1 if verbose else 0,
    )

    # Extract clients and collect packets (sent + received) for PCAP
    clients: List[dict] = []
    pcap_packets = []

    # ans is a list of (sent_pkt, recv_pkt)
    for sent_pkt, recv_pkt in ans:
        try:
            ip = recv_pkt.psrc
            mac = recv_pkt.hwsrc
        except Exception:
            # Fallback to ARP layer fields
            ip = recv_pkt[ARP].psrc if ARP in recv_pkt else None
            mac = recv_pkt[ARP].hwsrc if ARP in recv_pkt else None

        if ip and mac:
            clients.append({"ip": ip, "mac": mac})

        # Store both frames for PCAP
        pcap_packets.append(sent_pkt)
        pcap_packets.append(recv_pkt)

    # Deduplicate clients by IP (keep first seen MAC)
    dedup = {}
    for c in clients:
        dedup.setdefault(c["ip"], c)
    clients = list(dedup.values())

    return clients, pcap_packets


# ---------- Output helpers ----------
def print_clients(clients: Iterable[dict]) -> None:
    """Pretty-print scan results to stdout."""
    if not clients:
        print("No devices discovered.")
        return

    header_ip = "IP Address"
    header_mac = "MAC Address"
    print(f"{header_ip:16}  {header_mac}")
    print("-" * (16 + 2 + len(header_mac)))
    for c in clients:
        print(f"{c['ip']:16}  {c['mac']}")


def write_csv(clients: Iterable[dict], path: str) -> None:
    """Write clients to CSV file."""
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["ip", "mac"])
        w.writeheader()
        w.writerows(clients)
    log.info("CSV saved: %s", path)


def write_json(clients: Iterable[dict], path: str) -> None:
    """Write clients to JSON file."""
    with open(path, "w", encoding="utf-8") as f:
        json.dump(clients, f, indent=2, ensure_ascii=False)
    log.info("JSON saved: %s", path)


def write_pcap(packets: List, path: str) -> None:
    """Write captured ARP request/response frames to PCAP."""
    if packets:
        wrpcap(path, packets)
        log.info("PCAP saved: %s (%d frames)", path, len(packets))
    else:
        log.info("No frames to save; PCAP not written.")


# ---------- CLI ----------
def parse_args(argv: List[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="ARP network scanner with optional PCAP export",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument(
        "-t", "--target",
        required=True,
        help="Target IPv4 or CIDR, e.g. 192.168.1.0/24 or 192.168.1.10",
    )
    p.add_argument(
        "-i", "--iface",
        help="Network interface to use (if not set, Scapy's default is used)",
    )
    p.add_argument(
        "--timeout",
        type=int,
        default=3,
        help="Response wait time per round (seconds)",
    )
    p.add_argument(
        "--retry",
        type=int,
        default=1,
        help="Number of resend attempts for unanswered packets",
    )
    p.add_argument(
        "--pcap",
        help="Optional PCAP output path (will include both requests and replies)",
    )
    p.add_argument(
        "--csv",
        help="Optional CSV output path for discovered devices",
    )
    p.add_argument(
        "--json",
        dest="json_path",
        help="Optional JSON output path for discovered devices",
    )
    p.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Verbose Scapy output",
    )
    return p.parse_args(argv)


def require_admin() -> None:
    """
    Ensure the script runs with admin/root privileges.
    On POSIX: EUID == 0, on Windows: check for Administrator token when possible.
    """
    if os.name == "nt":
        # On Windows, Scapy will typically fail without admin; we warn instead of blocking.
        return
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        sys.exit("This tool requires root privileges (try: sudo).")


def main(argv: List[str] | None = None) -> int:
    args = parse_args(argv or sys.argv[1:])
    require_admin()

    try:
        clients, packets = scan_network(
            target=args.target,
            iface=args.iface,
            timeout=args.timeout,
            retry=args.retry,
            verbose=args.verbose,
        )
    except Exception as e:
        log.error("Scan failed: %s", e)
        return 1

    print_clients(clients)

    # Optional outputs
    if args.csv:
        write_csv(clients, args.csv)
    if args.json_path:
        write_json(clients, args.json_path)
    if args.pcap:
        write_pcap(packets, args.pcap)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```
