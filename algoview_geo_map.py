#!/usr/bin/env python3
"""
packet_monitor.py — Captures packets to/from port 4060, resolves DNS,
adds IP geolocation, and serves a live map dashboard in your browser.

Requirements:
    pip install scapy requests flask flask-socketio

Run as root (packet capture requires elevated privileges):
    sudo python3 packet_monitor.py

Then open: http://localhost:5000
"""

import os
import sys
import time
import json
import socket
import threading
import ipaddress
from datetime import datetime, timedelta
from collections import defaultdict

# ── Third-party ──────────────────────────────────────────────────────────────
try:
    from scapy.all import sniff, IP, TCP, UDP
except ImportError:
    sys.exit("❌  scapy not found.  Run: pip install scapy")

try:
    import requests
except ImportError:
    sys.exit("❌  requests not found.  Run: pip install requests")

try:
    from flask import Flask, render_template_string, jsonify
    from flask_socketio import SocketIO, emit
except ImportError:
    sys.exit("❌  flask / flask-socketio not found.  Run: pip install flask flask-socketio")


# ── Configuration ─────────────────────────────────────────────────────────────
TARGET_PORT      = 4060          # Port to monitor
WINDOW_MINUTES   = 30            # How far back to show on the map
GEO_API          = "http://ip-api.com/json/{ip}?fields=status,lat,lon,city,country,isp,org,regionName"
GEO_BATCH_SIZE   = 45            # ip-api free tier: 45 req/min
DNS_TIMEOUT      = 2             # seconds
FLASK_HOST       = "0.0.0.0"
FLASK_PORT       = 5000


# ── In-memory store ───────────────────────────────────────────────────────────
# { ip: { "hostname": str, "geo": {...}, "hits": int, "first_seen": ts, "last_seen": ts,
#          "direction": "in"/"out"/"both", "ports_used": set } }
ip_store   : dict = {}
store_lock = threading.Lock()
geo_queue  : list = []   # IPs waiting for geo lookup


# ── Helpers ───────────────────────────────────────────────────────────────────

def is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def resolve_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ip


def fetch_geo(ip: str) -> dict:
    """Return geolocation dict or empty dict on failure."""
    try:
        r = requests.get(GEO_API.format(ip=ip), timeout=5)
        data = r.json()
        if data.get("status") == "success":
            return {
                "lat":     data.get("lat"),
                "lon":     data.get("lon"),
                "city":    data.get("city", ""),
                "region":  data.get("regionName", ""),
                "country": data.get("country", ""),
                "isp":     data.get("isp", ""),
                "org":     data.get("org", ""),
            }
    except Exception:
        pass
    return {}


def google_search_url(ip: str, hostname: str) -> str:
    query = hostname if hostname != ip else ip
    return f"https://www.google.com/search?q={requests.utils.quote(query)}"


# ── Packet callback ───────────────────────────────────────────────────────────

def packet_handler(pkt):
    if not pkt.haslayer(IP):
        return

    ip_layer = pkt[IP]
    src, dst = ip_layer.src, ip_layer.dst

    # Determine which IP is the remote peer and direction
    sport = dport = None
    if pkt.haslayer(TCP):
        sport, dport = pkt[TCP].sport, pkt[TCP].dport
    elif pkt.haslayer(UDP):
        sport, dport = pkt[UDP].sport, pkt[UDP].dport

    if sport is None:
        return

    if dport == TARGET_PORT:
        remote_ip = src
        direction = "inbound"
    elif sport == TARGET_PORT:
        remote_ip = dst
        direction = "outbound"
    else:
        return

    if is_private(remote_ip):
        return  # skip RFC-1918 / loopback

    now = time.time()

    with store_lock:
        if remote_ip not in ip_store:
            ip_store[remote_ip] = {
                "hostname":   resolve_dns(remote_ip),
                "geo":        {},
                "hits":       0,
                "first_seen": now,
                "last_seen":  now,
                "directions": set(),
                "ports":      set(),
            }
            geo_queue.append(remote_ip)

        entry = ip_store[remote_ip]
        entry["hits"]       += 1
        entry["last_seen"]   = now
        entry["directions"].add(direction)
        if dport:
            entry["ports"].add(dport)
        if sport:
            entry["ports"].add(sport)


# ── Background geo-lookup thread ──────────────────────────────────────────────

def geo_worker():
    while True:
        batch = []
        with store_lock:
            while geo_queue and len(batch) < GEO_BATCH_SIZE:
                ip = geo_queue.pop(0)
                if ip_store.get(ip) is not None and not ip_store[ip]["geo"]:
                    batch.append(ip)

        for ip in batch:
            geo = fetch_geo(ip)
            with store_lock:
                if ip in ip_store:
                    ip_store[ip]["geo"] = geo

        time.sleep(60 / max(GEO_BATCH_SIZE, 1) * len(batch) + 1)


# ── Flask API + Dashboard ─────────────────────────────────────────────────────

app = Flask(__name__)
app.config["SECRET_KEY"] = "pkt-mon-secret"
socketio = SocketIO(app, cors_allowed_origins="*")

HTML = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>PacketScope · Port {{ port }}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Rajdhani:wght@400;600;700&display=swap" rel="stylesheet">
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css"/>
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/socket.io/4.7.2/socket.io.min.js"></script>
<style>
  :root {
    --bg:       #030b0f;
    --panel:    #071219;
    --border:   #0d2d3d;
    --accent:   #00d4ff;
    --accent2:  #ff6b35;
    --green:    #00ff9d;
    --text:     #c8e8f0;
    --muted:    #4a7a8a;
    --glow:     0 0 12px #00d4ff55;
  }
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: var(--bg);
    color: var(--text);
    font-family: 'Rajdhani', sans-serif;
    height: 100vh;
    display: grid;
    grid-template-rows: 52px 1fr;
    grid-template-columns: 1fr 380px;
    overflow: hidden;
  }

  /* ── Header ── */
  header {
    grid-column: 1 / -1;
    display: flex;
    align-items: center;
    gap: 16px;
    padding: 0 20px;
    border-bottom: 1px solid var(--border);
    background: linear-gradient(90deg, #071a26 0%, #030b0f 60%);
  }
  .logo {
    font-size: 20px;
    font-weight: 700;
    letter-spacing: 3px;
    color: var(--accent);
    text-shadow: var(--glow);
  }
  .logo span { color: var(--accent2); }
  .badge {
    font-family: 'Share Tech Mono', monospace;
    font-size: 11px;
    background: #0d2d3d;
    color: var(--accent);
    border: 1px solid var(--border);
    padding: 2px 10px;
    border-radius: 2px;
    letter-spacing: 1px;
  }
  #status-dot {
    width: 8px; height: 8px; border-radius: 50%;
    background: var(--green);
    box-shadow: 0 0 8px var(--green);
    animation: pulse 2s ease-in-out infinite;
    margin-left: auto;
  }
  #status-dot.offline { background: #ff4444; box-shadow: 0 0 8px #ff4444; animation: none; }
  @keyframes pulse { 0%,100%{opacity:1} 50%{opacity:.35} }
  #stat-bar {
    display: flex;
    gap: 24px;
    font-family: 'Share Tech Mono', monospace;
    font-size: 11px;
    color: var(--muted);
  }
  #stat-bar b { color: var(--accent); }

  /* ── Map ── */
  #map {
    grid-row: 2;
    grid-column: 1;
    background: #020c12;
  }

  /* ── Sidebar ── */
  #sidebar {
    grid-row: 2;
    grid-column: 2;
    display: flex;
    flex-direction: column;
    border-left: 1px solid var(--border);
    overflow: hidden;
  }
  .sidebar-header {
    padding: 12px 16px;
    font-size: 11px;
    letter-spacing: 2px;
    font-weight: 700;
    color: var(--muted);
    border-bottom: 1px solid var(--border);
    background: var(--panel);
    text-transform: uppercase;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }
  #ip-list {
    flex: 1;
    overflow-y: auto;
    padding: 8px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  #ip-list::-webkit-scrollbar { width: 4px; }
  #ip-list::-webkit-scrollbar-track { background: transparent; }
  #ip-list::-webkit-scrollbar-thumb { background: var(--border); border-radius: 2px; }

  .ip-card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 10px 12px;
    cursor: pointer;
    transition: border-color .2s, box-shadow .2s;
    position: relative;
  }
  .ip-card:hover, .ip-card.active {
    border-color: var(--accent);
    box-shadow: var(--glow);
  }
  .ip-card .ip-addr {
    font-family: 'Share Tech Mono', monospace;
    font-size: 13px;
    color: var(--accent);
    letter-spacing: .5px;
  }
  .ip-card .hostname {
    font-size: 12px;
    color: var(--muted);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    margin-top: 2px;
  }
  .ip-card .location {
    font-size: 12px;
    color: var(--text);
    margin-top: 4px;
  }
  .ip-card .meta {
    display: flex;
    gap: 10px;
    margin-top: 6px;
    font-size: 11px;
    font-family: 'Share Tech Mono', monospace;
    color: var(--muted);
    flex-wrap: wrap;
  }
  .tag {
    padding: 1px 7px;
    border-radius: 2px;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 1px;
    text-transform: uppercase;
  }
  .tag.in  { background: #0a3020; color: var(--green); border: 1px solid #1a6040; }
  .tag.out { background: #2a1200; color: var(--accent2); border: 1px solid #6a3000; }
  .tag.both{ background: #1a1040; color: var(--accent); border: 1px solid #3a2880; }
  .google-link {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    margin-top: 6px;
    font-size: 11px;
    color: var(--muted);
    text-decoration: none;
    transition: color .2s;
  }
  .google-link:hover { color: var(--accent); }
  .hits-badge {
    position: absolute;
    top: 8px; right: 10px;
    font-family: 'Share Tech Mono', monospace;
    font-size: 11px;
    color: var(--accent2);
  }

  /* Leaflet dark tiles override */
  .leaflet-tile { filter: invert(1) hue-rotate(180deg) saturate(0.6) brightness(0.75); }
  .leaflet-container { background: #020c12; }
  .leaflet-popup-content-wrapper {
    background: #071219;
    border: 1px solid #0d2d3d;
    border-radius: 4px;
    color: #c8e8f0;
    font-family: 'Rajdhani', sans-serif;
    font-size: 13px;
  }
  .leaflet-popup-tip { background: #0d2d3d; }
  .popup-ip { font-family: 'Share Tech Mono', monospace; color: #00d4ff; font-size: 14px; }
  .popup-link { color: #00d4ff; text-decoration: none; }
  .popup-link:hover { text-decoration: underline; }
</style>
</head>
<body>

<header>
  <div class="logo">PACKET<span>SCOPE</span></div>
  <div class="badge">PORT {{ port }}</div>
  <div class="badge">LAST 30 MIN</div>
  <div id="stat-bar">
    <span>IPs: <b id="s-ips">0</b></span>
    <span>HITS: <b id="s-hits">0</b></span>
    <span>LAST: <b id="s-last">—</b></span>
  </div>
  <div id="status-dot"></div>
</header>

<div id="map"></div>

<div id="sidebar">
  <div class="sidebar-header">
    <span>Active Connections</span>
    <span id="count-badge" style="color:var(--accent);font-family:'Share Tech Mono',monospace">0</span>
  </div>
  <div id="ip-list"></div>
</div>

<script>
const PORT = {{ port }};
let markers = {};
let activeCard = null;

// ── Map setup ──
const map = L.map('map', { zoomControl: true, attributionControl: false });
L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png').addTo(map);
map.setView([20, 0], 2);

// Custom marker icon
function makeIcon(dir) {
  const colors = { inbound: '#00ff9d', outbound: '#ff6b35', both: '#00d4ff' };
  const c = colors[dir] || '#00d4ff';
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 18 18">
    <circle cx="9" cy="9" r="7" fill="${c}" fill-opacity="0.25" stroke="${c}" stroke-width="1.5"/>
    <circle cx="9" cy="9" r="3" fill="${c}"/>
  </svg>`;
  return L.divIcon({ html: svg, className: '', iconSize: [18,18], iconAnchor: [9,9] });
}

function formatTime(ts) {
  const d = new Date(ts * 1000);
  return d.toLocaleTimeString();
}

function dirTag(d) {
  if (d.includes('inbound') && d.includes('outbound')) return '<span class="tag both">BOTH</span>';
  if (d.includes('inbound'))  return '<span class="tag in">IN</span>';
  return '<span class="tag out">OUT</span>';
}

function buildPopup(ip, e) {
  const loc = [e.geo.city, e.geo.region, e.geo.country].filter(Boolean).join(', ') || 'Unknown';
  return `
    <div class="popup-ip">${ip}</div>
    <div style="margin:4px 0;color:#4a7a8a">${e.hostname !== ip ? e.hostname : ''}</div>
    <div>📍 ${loc}</div>
    <div style="color:#4a7a8a;font-size:11px;margin-top:4px">${e.geo.isp || ''}</div>
    <div style="margin-top:8px">Hits: <b>${e.hits}</b> &nbsp; First: ${formatTime(e.first_seen)}</div>
    <div style="margin-top:6px">
      <a class="popup-link" href="${e.google_url}" target="_blank" rel="noopener">🔍 Google this IP</a>
    </div>`;
}

function updateUI(data) {
  const list = document.getElementById('ip-list');
  let totalHits = 0;
  let latestTs = 0;

  // Remove stale markers
  Object.keys(markers).forEach(ip => {
    if (!data[ip]) { map.removeLayer(markers[ip]); delete markers[ip]; }
  });

  // Clear list
  list.innerHTML = '';
  const sorted = Object.entries(data).sort((a,b) => b[1].last_seen - a[1].last_seen);

  sorted.forEach(([ip, e]) => {
    totalHits += e.hits;
    if (e.last_seen > latestTs) latestTs = e.last_seen;
    const dirs = e.directions;
    const dirKey = dirs.includes('inbound') && dirs.includes('outbound') ? 'both'
                 : dirs.includes('inbound') ? 'inbound' : 'outbound';

    // Map marker
    if (e.geo && e.geo.lat) {
      if (!markers[ip]) {
        markers[ip] = L.marker([e.geo.lat, e.geo.lon], { icon: makeIcon(dirKey) })
          .addTo(map)
          .bindPopup(buildPopup(ip, e), { maxWidth: 280 });
      } else {
        markers[ip].setPopupContent(buildPopup(ip, e));
      }
    }

    // Sidebar card
    const loc = [e.geo.city, e.geo.country].filter(Boolean).join(', ') || 'Locating…';
    const card = document.createElement('div');
    card.className = 'ip-card';
    card.dataset.ip = ip;
    card.innerHTML = `
      <div class="hits-badge">${e.hits} pkts</div>
      <div class="ip-addr">${ip}</div>
      <div class="hostname">${e.hostname !== ip ? e.hostname : '<span style="color:#2a4a5a">no rDNS</span>'}</div>
      <div class="location">📍 ${loc}</div>
      <div class="meta">
        ${dirTag(dirs)}
        <span>${new Date(e.last_seen*1000).toLocaleTimeString()}</span>
        ${e.geo.isp ? `<span style="overflow:hidden;text-overflow:ellipsis;max-width:200px">${e.geo.isp}</span>` : ''}
      </div>
      <a class="google-link" href="${e.google_url}" target="_blank" rel="noopener">
        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
        Google
      </a>`;

    card.addEventListener('click', () => {
      document.querySelectorAll('.ip-card').forEach(c => c.classList.remove('active'));
      card.classList.add('active');
      if (markers[ip]) {
        map.setView(markers[ip].getLatLng(), 8, { animate: true });
        markers[ip].openPopup();
      }
    });
    list.appendChild(card);
  });

  document.getElementById('s-ips').textContent = sorted.length;
  document.getElementById('s-hits').textContent = totalHits;
  document.getElementById('s-last').textContent = latestTs ? new Date(latestTs*1000).toLocaleTimeString() : '—';
  document.getElementById('count-badge').textContent = sorted.length;
}

// ── Fetch loop ──
async function fetchData() {
  try {
    const r = await fetch('/api/connections');
    const data = await r.json();
    updateUI(data);
    document.getElementById('status-dot').className = '';
  } catch(e) {
    document.getElementById('status-dot').className = 'offline';
  }
}

fetchData();
setInterval(fetchData, 5000);
</script>
</body>
</html>
""".replace("{{ port }}", str(TARGET_PORT))


@app.route("/")
def index():
    return render_template_string(HTML)


@app.route("/api/connections")
def api_connections():
    cutoff = time.time() - WINDOW_MINUTES * 60
    result = {}

    with store_lock:
        for ip, entry in ip_store.items():
            if entry["last_seen"] < cutoff:
                continue
            hostname = entry["hostname"]
            result[ip] = {
                "hostname":   hostname,
                "geo":        entry["geo"],
                "hits":       entry["hits"],
                "first_seen": entry["first_seen"],
                "last_seen":  entry["last_seen"],
                "directions": list(entry["directions"]),
                "google_url": google_search_url(ip, hostname),
            }

    return jsonify(result)


# ── Main ──────────────────────────────────────────────────────────────────────

def start_capture():
    print(f"[*] Starting packet capture on port {TARGET_PORT} …")
    sniff(
        filter=f"tcp port {TARGET_PORT} or udp port {TARGET_PORT}",
        prn=packet_handler,
        store=False,
    )


if __name__ == "__main__":
    if os.geteuid() != 0:
        print("⚠️  Warning: packet capture usually requires root. Try: sudo python3 packet_monitor.py")

    # Start geo worker
    geo_thread = threading.Thread(target=geo_worker, daemon=True)
    geo_thread.start()

    # Start packet capture in background
    cap_thread = threading.Thread(target=start_capture, daemon=True)
    cap_thread.start()

    print(f"[*] Dashboard → http://localhost:{FLASK_PORT}")
    print(f"[*] Monitoring port {TARGET_PORT} | Showing last {WINDOW_MINUTES} minutes")
    print(f"[*] Press Ctrl+C to stop\n")

    socketio.run(app, host=FLASK_HOST, port=FLASK_PORT, debug=False, use_reloader=False)
