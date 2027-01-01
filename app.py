#!/usr/bin/env python3
"""Lightweight Multi-WireGuard Selective Route Manager (CIDR + Domains -> any wg* iface).

Uses Linux route protocol tag `proto 199` so pre-existing system/wg-quick routes
are NEVER touched or deleted. Auto-detects all WireGuard interfaces on the host.
"""

import base64
import hmac
import ipaddress
import json
import os
import re
import socket
import subprocess
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BIND_HOST = os.environ.get("BIND_HOST", "127.0.0.1")
BIND_PORT = int(os.environ.get("BIND_PORT", "8085"))
DATA_FILE = os.environ.get("DATA_FILE", "/data/routes.json")
DNS_REFRESH_SEC = int(os.environ.get("DNS_REFRESH_SEC", "300"))
AUTH_USER = os.environ.get("AUTH_USER", "")
AUTH_PASS = os.environ.get("AUTH_PASS", "")
HOST_LABEL = os.environ.get("HOST_LABEL", socket.gethostname())
ROUTE_PROTO = "199"

STATIC_FORBIDDEN = [
    ipaddress.ip_network("0.0.0.0/0"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("10.0.0.0/8"),
]

LOCK = threading.Lock()
DOMAIN_RE = re.compile(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")
IFACE_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,15}$")


def run_cmd(args, timeout=5):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def list_wg_interfaces() -> list[str]:
    r = run_cmd(["wg", "show", "interfaces"])
    if r.returncode != 0:
        return []
    return sorted(x for x in r.stdout.split() if IFACE_RE.match(x))


def get_dynamic_forbidden() -> list[ipaddress.IPv4Network]:
    nets = list(STATIC_FORBIDDEN)
    for iface in list_wg_interfaces():
        r = run_cmd(["wg", "show", iface, "endpoints"])
        for line in r.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1] != "(none)":
                host = parts[1].rsplit(":", 1)[0].strip("[]")
                try:
                    ip = ipaddress.ip_address(host)
                    if isinstance(ip, ipaddress.IPv4Address):
                        nets.append(ipaddress.ip_network(f"{ip}/32"))
                except ValueError:
                    pass
    return nets


def is_forbidden(net: ipaddress.IPv4Network, forbidden: list[ipaddress.IPv4Network]) -> bool:
    if net.prefixlen == 0:
        return True
    for bad in forbidden:
        if bad.prefixlen == 0:
            continue
        if net.overlaps(bad):
            return True
    return False


def load_rules() -> list[dict]:
    if not os.path.exists(DATA_FILE):
        return []
    try:
        with open(DATA_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            if not isinstance(data, list):
                return []
            # Backwards compatibility with v1/v2 rules
            for r in data:
                if not r.get("iface"):
                    r["iface"] = "wg0"
                if "killswitch" not in r:
                    r["killswitch"] = False
            return data
    except Exception:
        return []


def save_rules(rules: list[dict]):
    os.makedirs(os.path.dirname(DATA_FILE), exist_ok=True)
    tmp = DATA_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(rules, f, indent=2, ensure_ascii=False)
    os.replace(tmp, DATA_FILE)


def resolve_domain(domain: str, forbidden: list[ipaddress.IPv4Network]) -> list[str]:
    ips = set()
    try:
        infos = socket.getaddrinfo(domain, None, socket.AF_INET)
        for info in infos:
            ip = info[4][0]
            net = ipaddress.ip_network(f"{ip}/32")
            if not is_forbidden(net, forbidden):
                ips.add(f"{ip}/32")
    except Exception:
        pass
    return sorted(ips)


def get_managed_routes(iface: str) -> set[str]:
    r = run_cmd(["ip", "-4", "route", "show", "dev", iface, "proto", ROUTE_PROTO])
    routes = set()
    for line in r.stdout.splitlines():
        parts = line.split()
        if not parts:
            continue
        dest = parts[0]
        if dest == "default":
            continue
        if "/" not in dest:
            dest = f"{dest}/32"
        routes.add(dest)
    return routes


def get_all_routes(iface: str) -> list[str]:
    r = run_cmd(["ip", "-4", "route", "show", "dev", iface])
    out = []
    for line in r.stdout.splitlines():
        parts = line.split()
        if not parts or "proto kernel" in line:
            continue
        dest = parts[0]
        if dest != "default":
            out.append(dest if "/" in dest else f"{dest}/32")
    return sorted(set(out))


def get_managed_blackholes() -> set[str]:
    r = run_cmd(["ip", "-4", "route", "show", "type", "blackhole", "proto", ROUTE_PROTO])
    routes = set()
    for line in r.stdout.splitlines():
        parts = line.split()
        # format: "blackhole <cidr> proto 199 metric 1000" or "<cidr> proto 199 metric 1000"
        if not parts:
            continue
        dest = parts[1] if parts[0] == "blackhole" and len(parts) > 1 else parts[0]
        if dest == "default":
            continue
        if "/" not in dest:
            dest = f"{dest}/32"
        routes.add(dest)
    return routes


def reconcile_routes(rules: list[dict]) -> dict:
    ifaces = list_wg_interfaces()
    forbidden = get_dynamic_forbidden()
    desired_by_iface: dict[str, set[str]] = {i: set() for i in ifaces}
    desired_bh: set[str] = set()

    for rule in rules:
        iface = rule.get("iface", "wg0")
        if not rule.get("enabled", True) or iface not in desired_by_iface:
            rule["resolved"] = []
            continue
        rtype = rule.get("type")
        target = rule.get("target", "").strip()
        ks = bool(rule.get("killswitch", False))
        if rtype == "cidr":
            try:
                net = ipaddress.ip_network(target, strict=False)
                if isinstance(net, ipaddress.IPv4Network) and not is_forbidden(net, forbidden):
                    cidr = str(net)
                    desired_by_iface[iface].add(cidr)
                    if ks:
                        desired_bh.add(cidr)
                    rule["resolved"] = [cidr]
            except Exception:
                rule["resolved"] = []
        elif rtype == "domain":
            ips = resolve_domain(target, forbidden)
            rule["resolved"] = ips
            desired_by_iface[iface].update(ips)
            if ks:
                desired_bh.update(ips)

    added, removed, errors = [], [], []
    total_active = 0

    for iface in ifaces:
        desired = desired_by_iface[iface]
        total_active += len(desired)
        current = get_managed_routes(iface)

        for cidr in sorted(desired - current):
            r = run_cmd(["ip", "-4", "route", "replace", cidr, "dev", iface, "proto", ROUTE_PROTO])
            if r.returncode == 0:
                added.append(f"{iface}:{cidr}")
            else:
                errors.append(f"add {iface} {cidr}: {r.stderr.strip()}")

        for cidr in sorted(current - desired):
            r = run_cmd(["ip", "-4", "route", "del", cidr, "dev", iface, "proto", ROUTE_PROTO])
            if r.returncode == 0:
                removed.append(f"{iface}:{cidr}")
            else:
                errors.append(f"del {iface} {cidr}: {r.stderr.strip()}")

    # Reconcile blackhole kill-switch routes (metric 1000, proto 199)
    current_bh = get_managed_blackholes()
    for cidr in sorted(desired_bh - current_bh):
        r = run_cmd(["ip", "-4", "route", "replace", "blackhole", cidr, "metric", "1000", "proto", ROUTE_PROTO])
        if r.returncode == 0:
            added.append(f"blackhole:{cidr}")
        else:
            errors.append(f"add blackhole {cidr}: {r.stderr.strip()}")

    for cidr in sorted(current_bh - desired_bh):
        r = run_cmd(["ip", "-4", "route", "del", "blackhole", cidr, "metric", "1000", "proto", ROUTE_PROTO])
        if r.returncode == 0:
            removed.append(f"blackhole:{cidr}")
        else:
            errors.append(f"del blackhole {cidr}: {r.stderr.strip()}")

    save_rules(rules)
    return {
        "added": added,
        "removed": removed,
        "errors": errors,
        "active_count": total_active,
        "killswitch_count": len(desired_bh),
    }


def get_iface_status(iface: str) -> dict:
    link = run_cmd(["ip", "-br", "addr", "show", "dev", iface])
    wg = run_cmd(["wg", "show", iface, "dump"])
    info = {
        "iface": iface,
        "up": link.returncode == 0 and ("UP" in link.stdout or "UNKNOWN" in link.stdout),
        "addr": link.stdout.strip(),
        "peers": 0,
        "endpoints": [],
        "handshake_ago": None,
        "rx_bytes": 0,
        "tx_bytes": 0,
        "full_tunnel": False,
        "managed_routes": sorted(get_managed_routes(iface)),
        "all_routes": get_all_routes(iface),
    }
    lines = [l for l in wg.stdout.splitlines() if l.strip()]
    now = int(time.time())
    best_hs = None
    for line in lines[1:]:
        cols = line.split("\t")
        if len(cols) >= 7:
            info["peers"] += 1
            if cols[2] and cols[2] != "(none)":
                info["endpoints"].append(cols[2])
            if "0.0.0.0/0" in cols[3]:
                info["full_tunnel"] = True
            hs = int(cols[4]) if cols[4].isdigit() else 0
            if hs > 0:
                ago = max(0, now - hs)
                if best_hs is None or ago < best_hs:
                    best_hs = ago
            info["rx_bytes"] += int(cols[5]) if cols[5].isdigit() else 0
            info["tx_bytes"] += int(cols[6]) if cols[6].isdigit() else 0
    info["handshake_ago"] = best_hs
    return info


def bg_refresher():
    # Extra early pass 15s after boot in case wg* comes up slightly after Docker
    time.sleep(15)
    with LOCK:
        try:
            reconcile_routes(load_rules())
        except Exception:
            pass
    while True:
        time.sleep(DNS_REFRESH_SEC)
        with LOCK:
            try:
                reconcile_routes(load_rules())
            except Exception:
                pass


HTML = """<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WG Route Manager</title>
<style>
  :root { --bg:#0f172a; --card:#1e293b; --muted:#94a3b8; --text:#f1f5f9; --accent:#38bdf8; --ok:#22c55e; --warn:#f59e0b; --err:#ef4444; --border:#334155; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); padding:24px; }
  .wrap { max-width:980px; margin:0 auto; }
  h1 { margin:0 0 16px; font-size:22px; display:flex; align-items:center; gap:10px; flex-wrap:wrap; }
  .badge { font-size:12px; padding:3px 8px; border-radius:999px; font-weight:600; display:inline-block; }
  .ok { background:#14532d; color:#86efac; }
  .warn { background:#78350f; color:#fcd34d; }
  .err { background:#7f1d1d; color:#fca5a5; }
  .ifaces { display:grid; grid-template-columns:repeat(auto-fit,minmax(300px,1fr)); gap:12px; margin-bottom:16px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; margin-bottom:16px; }
  .ifaces .card { margin-bottom:0; }
  .grid { display:grid; grid-template-columns:repeat(2,1fr); gap:10px; margin-top:10px; }
  .stat label { display:block; font-size:11px; color:var(--muted); margin-bottom:2px; }
  .stat div { font-size:13px; font-weight:600; word-break:break-all; }
  form { display:flex; flex-wrap:wrap; gap:8px; }
  input, select, button { background:#0f172a; color:var(--text); border:1px solid var(--border); border-radius:8px; padding:9px 12px; font-size:14px; }
  input { flex:1; min-width:160px; }
  button { cursor:pointer; background:#0284c7; border-color:#0284c7; font-weight:600; }
  button:hover { opacity:.9; }
  button.sec { background:#334155; border-color:#475569; }
  button.del { background:#991b1b; border-color:#991b1b; padding:5px 10px; font-size:12px; }
  table { width:100%; border-collapse:collapse; font-size:14px; }
  th, td { text-align:left; padding:10px 8px; border-bottom:1px solid var(--border); }
  th { color:var(--muted); font-weight:500; font-size:12px; text-transform:uppercase; }
  .mono { font-family:ui-monospace,SFMono-Regular,monospace; font-size:13px; }
  .muted { color:var(--muted); font-size:12px; }
  .row-actions { display:flex; gap:6px; justify-content:flex-end; }
  .toolbar { display:flex; gap:8px; flex-wrap:wrap; align-items:center; margin-bottom:16px; }
  #msg { margin-top:10px; font-size:13px; min-height:18px; }
</style>
</head>
<body>
<div class="wrap">
  <h1>WG Route Manager <span id="hostBadge" class="badge sec" style="background:#334155;color:#e2e8f0">...</span></h1>

  <div class="toolbar">
    <button class="sec" onclick="refreshAll()">Обновить статус</button>
    <button class="sec" onclick="reconcile()">Перерезолвить DNS / применить</button>
    <button class="sec" onclick="testIps()">Проверить IP (Direct + все WG)</button>
    <span id="ipResult" class="mono muted"></span>
  </div>

  <div id="ifaces" class="ifaces"></div>

  <div class="card">
    <form onsubmit="saveRule(event)">
      <input type="hidden" id="editId" value="">
      <select id="ifaceSel"></select>
      <select id="rtype">
        <option value="cidr">Подсеть / IP (CIDR)</option>
        <option value="domain">Домен (авто-DNS)</option>
      </select>
      <input id="target" placeholder="104.16.0.0/12 или api.openai.com" required>
      <input id="note" placeholder="Комментарий (опционально)" style="max-width:190px;">
      <label style="display:flex;align-items:center;gap:6px;font-size:13px;color:var(--muted);padding:0 4px;cursor:pointer;">
        <input id="ks" type="checkbox" style="min-width:auto;flex:none;width:16px;height:16px;"> Kill-switch
      </label>
      <button type="submit" id="submitBtn">Добавить маршрут</button>
      <button type="button" id="cancelBtn" class="sec" style="display:none;" onclick="cancelEdit()">Отмена</button>
    </form>
    <div id="msg"></div>
  </div>

  <div class="card">
    <table>
      <thead>
        <tr><th>Статус</th><th>WG</th><th>Тип</th><th>Цель</th><th>Маршруты (proto 199)</th><th>Комментарий</th><th></th></tr>
      </thead>
      <tbody id="tbody"></tbody>
    </table>
  </div>

  <div class="card">
    <div style="font-size:13px;font-weight:600;margin-bottom:8px;color:var(--muted);text-transform:uppercase;">Системные маршруты на WG (только чтение, не из панели)</div>
    <div id="sysRoutes" class="mono muted">-</div>
  </div>
</div>
<script>
let RULES_CACHE = [];
const fmtBytes = b => b < 1024 ? b+' B' : b < 1048576 ? (b/1024).toFixed(1)+' KB' : b < 1073741824 ? (b/1048576).toFixed(2)+' MB' : (b/1073741824).toFixed(2)+' GB';
async function api(path, opts) {
  const r = await fetch(path, opts);
  const d = await r.json();
  if (!r.ok) throw new Error(d.error || 'Error');
  return d;
}
function showMsg(t, isErr=false) {
  const el = document.getElementById('msg');
  el.textContent = t;
  el.style.color = isErr ? '#fca5a5' : '#86efac';
}
async function refreshAll() {
  const d = await api('api/state');
  document.getElementById('hostBadge').textContent = d.host;
  const ifWrap = document.getElementById('ifaces');
  const sel = document.getElementById('ifaceSel');
  const prevSel = sel.value;

  if (!d.interfaces.length) {
    ifWrap.innerHTML = '<div class="card muted">WireGuard-интерфейсы не найдены на хосте.</div>';
    sel.innerHTML = '';
  } else {
    ifWrap.innerHTML = d.interfaces.map(s => `
      <div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
          <strong class="mono" style="font-size:16px">${s.iface}</strong>
          <div>
            <span class="badge ${s.full_tunnel ? 'ok' : 'warn'}" title="${s.full_tunnel ? 'AllowedIPs включает 0.0.0.0/0' : 'У пиров ограниченный AllowedIPs (не 0.0.0.0/0)'}">${s.full_tunnel ? '0.0.0.0/0' : 'Restricted AllowedIPs'}</span>
            <span class="badge ${s.up ? 'ok' : 'err'}">${s.up ? 'UP' : 'DOWN'}</span>
          </div>
        </div>
        <div class="grid">
          <div class="stat"><label>Endpoint(s)</label><div class="mono">${s.endpoints.join(', ') || '-'}</div></div>
          <div class="stat"><label>Last Handshake</label><div>${s.handshake_ago !== null ? s.handshake_ago + 's ago' : 'none'}</div></div>
          <div class="stat"><label>RX / TX</label><div>${fmtBytes(s.rx_bytes)} / ${fmtBytes(s.tx_bytes)}</div></div>
          <div class="stat"><label>Routes (managed / total)</label><div>${s.managed_routes.length} / ${s.all_routes.length}</div></div>
        </div>
      </div>`).join('');

    sel.innerHTML = d.interfaces.map(s => `<option value="${s.iface}">${s.iface}</option>`).join('');
    if (prevSel && d.interfaces.some(s => s.iface === prevSel)) sel.value = prevSel;
  }

  const sysEl = document.getElementById('sysRoutes');
  const sysBlocks = d.interfaces.map(s => {
    const managed = new Set(s.managed_routes || []);
    const ext = (s.all_routes || []).filter(x => !managed.has(x));
    if (!ext.length) return `<div><strong>${s.iface}:</strong> нет</div>`;
    return `<div style="margin-bottom:6px;"><strong>${s.iface} (${ext.length}):</strong> ${ext.join(', ')}</div>`;
  });
  sysEl.innerHTML = sysBlocks.length ? sysBlocks.join('') : 'нет';

  RULES_CACHE = d.rules || [];
  const tb = document.getElementById('tbody');
  if (!d.rules.length) {
    tb.innerHTML = '<tr><td colspan="7" class="muted">Нет управляемых правил — системные маршруты не тронуты.</td></tr>';
    return;
  }
  tb.innerHTML = d.rules.map(r => `
    <tr>
      <td><span class="badge ${r.enabled ? 'ok' : 'err'}">${r.enabled ? 'ON' : 'OFF'}</span>${r.killswitch ? ' <span class="badge warn" title="blackhole metric 1000">KS</span>' : ''}</td>
      <td class="mono">${r.iface}</td>
      <td class="mono">${r.type}</td>
      <td class="mono">${r.target}</td>
      <td class="mono muted">${(r.resolved || []).join(', ') || '-'}</td>
      <td class="muted">${r.note || ''}</td>
      <td class="row-actions">
        <button class="sec" style="padding:5px 8px;font-size:12px" onclick="startEdit('${r.id}')">Ред.</button>
        <button class="sec" style="padding:5px 8px;font-size:12px" onclick="toggleKs('${r.id}')" title="Вкл/выкл blackhole kill-switch">KS</button>
        <button class="sec" style="padding:5px 10px;font-size:12px" onclick="toggleRule('${r.id}')">${r.enabled ? 'Выкл' : 'Вкл'}</button>
        <button class="del" onclick="delRule('${r.id}')">Удалить</button>
      </td>
    </tr>`).join('');
}
function startEdit(id) {
  const r = RULES_CACHE.find(x => x.id === id);
  if (!r) return;
  document.getElementById('editId').value = r.id;
  document.getElementById('ifaceSel').value = r.iface;
  document.getElementById('rtype').value = r.type;
  document.getElementById('target').value = r.target;
  document.getElementById('note').value = r.note || '';
  document.getElementById('ks').checked = !!r.killswitch;
  document.getElementById('submitBtn').textContent = 'Сохранить';
  document.getElementById('cancelBtn').style.display = 'inline-block';
  document.getElementById('target').focus();
  showMsg('Редактирование записи: ' + r.target);
}
function cancelEdit() {
  document.getElementById('editId').value = '';
  document.getElementById('target').value = '';
  document.getElementById('note').value = '';
  document.getElementById('ks').checked = false;
  document.getElementById('submitBtn').textContent = 'Добавить маршрут';
  document.getElementById('cancelBtn').style.display = 'none';
  showMsg('');
}
async function saveRule(e) {
  e.preventDefault();
  const editId = document.getElementById('editId').value;
  const payload = {
    iface: document.getElementById('ifaceSel').value,
    type: document.getElementById('rtype').value,
    target: document.getElementById('target').value.trim(),
    note: document.getElementById('note').value.trim(),
    killswitch: document.getElementById('ks').checked
  };
  try {
    if (editId) {
      const res = await api('api/rules/' + editId, {
        method:'PUT', headers:{'Content-Type':'application/json'},
        body: JSON.stringify(payload)
      });
      cancelEdit();
      showMsg('Сохранено. Активных маршрутов: ' + res.reconcile.active_count);
    } else {
      const res = await api('api/rules', {
        method:'POST', headers:{'Content-Type':'application/json'},
        body: JSON.stringify(payload)
      });
      cancelEdit();
      showMsg('Добавлено. Активных маршрутов: ' + res.reconcile.active_count);
    }
    refreshAll();
  } catch (err) { showMsg(err.message, true); }
}
async function toggleRule(id) {
  await api('api/rules/' + id + '/toggle', {method:'POST'});
  refreshAll();
}
async function toggleKs(id) {
  await api('api/rules/' + id + '/toggle-ks', {method:'POST'});
  refreshAll();
}
async function delRule(id) {
  await api('api/rules/' + id, {method:'DELETE'});
  showMsg('Удалено');
  refreshAll();
}
async function reconcile() {
  const res = await api('api/reconcile', {method:'POST'});
  showMsg('Обновлено: +' + res.added.length + ' / -' + res.removed.length);
  refreshAll();
}
async function testIps() {
  document.getElementById('ipResult').textContent = 'проверяю...';
  const d = await api('api/test-ip');
  const parts = ['Direct: ' + d.direct];
  for (const [k, v] of Object.entries(d.wg)) parts.push(k + ': ' + v);
  document.getElementById('ipResult').textContent = parts.join(' | ');
}
refreshAll();
setInterval(refreshAll, 15000);
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype="application/json"):
        raw = body.encode("utf-8") if isinstance(body, str) else json.dumps(body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self):
        n = int(self.headers.get("Content-Length", "0"))
        return json.loads(self.rfile.read(n).decode("utf-8")) if n else {}

    def _check_auth(self) -> bool:
        if not AUTH_USER or not AUTH_PASS:
            return True
        hdr = self.headers.get("Authorization", "")
        if hdr.startswith("Basic "):
            try:
                decoded = base64.b64decode(hdr[6:]).decode("utf-8")
                user, _, pwd = decoded.partition(":")
                if hmac.compare_digest(user, AUTH_USER) and hmac.compare_digest(pwd, AUTH_PASS):
                    return True
            except Exception:
                pass
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="WG Route Manager"')
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", "12")
        self.end_headers()
        self.wfile.write(b"Unauthorized")
        return False

    def do_GET(self):
        if not self._check_auth():
            return
        if self.path == "/":
            self._send(200, HTML, "text/html; charset=utf-8")
        elif self.path == "/api/state":
            with LOCK:
                ifaces = [get_iface_status(i) for i in list_wg_interfaces()]
                self._send(200, {"host": HOST_LABEL, "interfaces": ifaces, "rules": load_rules()})
        elif self.path == "/api/test-ip":
            d = run_cmd(["curl", "-4s", "--max-time", "5", "https://ifconfig.me"]).stdout.strip() or "err"
            wg_ips = {}
            for iface in list_wg_interfaces():
                ip = run_cmd(["curl", "-4s", "--interface", iface, "--max-time", "4", "https://ifconfig.me"]).stdout.strip()
                wg_ips[iface] = ip or "n/a"
            self._send(200, {"direct": d, "wg": wg_ips})
        else:
            self._send(404, {"error": "not found"})

    def _validate_rule_payload(self, body: dict):
        iface = str(body.get("iface", "")).strip()
        rtype = body.get("type", "cidr")
        target = str(body.get("target", "")).strip()
        note = str(body.get("note", "")).strip()[:80]
        ifaces = list_wg_interfaces()
        if iface not in ifaces:
            return None, f"Неизвестный интерфейс WG: {iface}"
        forbidden = get_dynamic_forbidden()
        if rtype == "cidr":
            try:
                net = ipaddress.ip_network(target, strict=False)
            except ValueError:
                return None, "Некорректная подсеть/IP (пример: 104.16.0.0/12)"
            if not isinstance(net, ipaddress.IPv4Network) or is_forbidden(net, forbidden):
                return None, "Запрещённая/служебная подсеть или endpoint WG"
            target = str(net)
        elif rtype == "domain":
            if not DOMAIN_RE.match(target):
                return None, "Некорректный домен (пример: api.openai.com)"
        else:
            return None, "Unknown type"
        return {
            "iface": iface,
            "type": rtype,
            "target": target,
            "note": note,
            "killswitch": bool(body.get("killswitch", False)),
        }, None

    def do_POST(self):
        if not self._check_auth():
            return
        if self.path == "/api/rules":
            body = self._read_json()
            parsed, err = self._validate_rule_payload(body)
            if err:
                return self._send(400, {"error": err})
            with LOCK:
                rules = load_rules()
                rule = {
                    "id": uuid.uuid4().hex[:10],
                    "enabled": True,
                    "resolved": [],
                    **parsed,
                }
                rules.append(rule)
                rec = reconcile_routes(rules)
            self._send(200, {"rule": rule, "reconcile": rec})
        elif self.path == "/api/reconcile":
            with LOCK:
                rec = reconcile_routes(load_rules())
            self._send(200, rec)
        elif self.path.startswith("/api/rules/") and self.path.endswith("/toggle"):
            rid = self.path.split("/")[3]
            with LOCK:
                rules = load_rules()
                for r in rules:
                    if r["id"] == rid:
                        r["enabled"] = not r.get("enabled", True)
                rec = reconcile_routes(rules)
            self._send(200, rec)
        elif self.path.startswith("/api/rules/") and self.path.endswith("/toggle-ks"):
            rid = self.path.split("/")[3]
            with LOCK:
                rules = load_rules()
                for r in rules:
                    if r["id"] == rid:
                        r["killswitch"] = not r.get("killswitch", False)
                rec = reconcile_routes(rules)
            self._send(200, rec)
        else:
            self._send(404, {"error": "not found"})

    def do_PUT(self):
        if not self._check_auth():
            return
        if self.path.startswith("/api/rules/"):
            rid = self.path.split("/")[3]
            body = self._read_json()
            parsed, err = self._validate_rule_payload(body)
            if err:
                return self._send(400, {"error": err})
            with LOCK:
                rules = load_rules()
                found = None
                for r in rules:
                    if r["id"] == rid:
                        r.update(parsed)
                        found = r
                        break
                if not found:
                    return self._send(404, {"error": "Rule not found"})
                rec = reconcile_routes(rules)
            self._send(200, {"rule": found, "reconcile": rec})
        else:
            self._send(404, {"error": "not found"})

    def do_DELETE(self):
        if not self._check_auth():
            return
        if self.path.startswith("/api/rules/"):
            rid = self.path.split("/")[3]
            with LOCK:
                rules = [r for r in load_rules() if r["id"] != rid]
                rec = reconcile_routes(rules)
            self._send(200, rec)
        else:
            self._send(404, {"error": "not found"})


if __name__ == "__main__":
    with LOCK:
        reconcile_routes(load_rules())
    threading.Thread(target=bg_refresher, daemon=True).start()
    print(f"wg-route-manager v2 listening on http://{BIND_HOST}:{BIND_PORT} (host={HOST_LABEL})", flush=True)
    ThreadingHTTPServer((BIND_HOST, BIND_PORT), Handler).serve_forever()
