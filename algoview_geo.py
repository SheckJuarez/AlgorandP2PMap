#!/usr/bin/env python3

from scapy.all import sniff, IP, TCP, UDP
import socket
import threading
import time
import requests
from collections import OrderedDict
import json

# Configuration
API_URL = "http://ip-api.com/json/{}"
MAX_CACHE_SIZE = 50
GEO_CACHE = {}  # {ip: geo_data}
RESOLVED_HOSTS = OrderedDict()  # {display_str: timestamp}
CACHE_LOCK = threading.Lock()
DISPLAY_LOCK = threading.Lock()

# Rate limiting
last_request_time = 0
MIN_INTERVAL = 1.4  # ~43 req/min to stay under 45/min limit

def rate_limited_request(url):
    """Make HTTP request with rate limiting"""
    global last_request_time
    with CACHE_LOCK:
        elapsed = time.time() - last_request_time
        if elapsed < MIN_INTERVAL:
            time.sleep(MIN_INTERVAL - elapsed)
        try:
            response = requests.get(url, timeout=5)
            last_request_time = time.time()
            return response
        except:
            return None

def get_geo(ip):
    """Get geolocation for IP, with caching"""
    if ip in GEO_CACHE:
        return GEO_CACHE[ip]

    # Skip private IPs
    if ip.startswith(("192.168.", "10.", "172.")) or ip == "127.0.0.1":
        geo = {"status": "success", "city": "Private", "country": "Network", "org": "LAN"}
    else:
        response = rate_limited_request(API_URL.format(ip))
        if response and response.status_code == 200:
            data = response.json()
            if data.get("status") == "success":
                geo = {
                    "city": data.get("city", "Unknown"),
                    "country": data.get("country", "Unknown"),
                    "org": data.get("org", "Unknown")
                }
            else:
                geo = {"city": "Failed", "country": "Lookup", "org": ""}
        else:
            geo = {"city": "Offline", "country": "No", "org": "Internet"}
    GEO_CACHE[ip] = geo
    return geo

def resolve_dns(ip):
    """Resolve IP to hostname"""
    try:
        return socket.gethostbyaddr(ip)[0]
    except:
        return None

def format_entry(ip):
    """Format full display string with DNS + Geo"""
    hostname = resolve_dns(ip)
    geo = get_geo(ip)

    host_part = f"{hostname} ({ip})" if hostname else ip
    location = f"{geo['city']}, {geo['country']}"
    org = geo['org']  # Truncate long org names

    return f"{host_part} | {location} | {org}"

def packet_callback(packet):
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_port = None

        if packet.haslayer(TCP) and packet[TCP].dport == 4060:
            dst_port = 4060
        elif packet.haslayer(UDP) and packet[UDP].dport == 4060:
            dst_port = 4060

        if dst_port == 4060:
            display_str = format_entry(src_ip)

            with DISPLAY_LOCK:
                RESOLVED_HOSTS[display_str] = time.strftime("%H:%M:%S")
                if len(RESOLVED_HOSTS) > MAX_CACHE_SIZE:
                    RESOLVED_HOSTS.popitem(last=False)

def display_thread():
    """Live updating display"""
    while True:
        with DISPLAY_LOCK:
            print("\033[H\033[J", end="")  # Clear screen
            print("=== Packets to Port 4060 - Sources with DNS & Geolocation ===")
            print(f"{'Time':<8} {'Source (DNS)':<40} {'Location':<25} {'Org'}")
            print("-" * 100)

            if RESOLVED_HOSTS:
                for entry, timestamp in RESOLVED_HOSTS.items():
                    parts = entry.split(" | ", 2)
                    source = parts[0][:39]
                    location = parts[1][:24] if len(parts) > 1 else ""
                    org = parts[2] if len(parts) > 2 else ""
                    print(f"[{timestamp}] {source:<39} {location:<25} {org}")
            else:
                print(" " * 30 + "No packets captured yet...")

            print("-" * 100)
            print("Press Ctrl+C to stop. | Geolocation by ip-api.com (free tier)")

        time.sleep(1)

def main():
    print("Starting packet capture + geolocation lookup...")
    print("Requires: sudo (Linux/macOS) | Admin (Windows)")
    print("Geolocation: ip-api.com (45 req/min limit)\n")

    # Start display
    t = threading.Thread(target=display_thread, daemon=True)
    t.start()

    try:
        sniff(
            filter="tcp port 4060 or udp port 4060",
            prn=packet_callback,
            store=False
        )
    except KeyboardInterrupt:
        print("\n\nStopped by user.")
    except PermissionError:
        print("\nPermission denied. Run with sudo/admin.")
    except Exception as e:
        print(f"\nError: {e}")

if __name__ == "__main__":
    main()
