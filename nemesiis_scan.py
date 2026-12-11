#!/usr/bin/env python3
"""Non-destructive validation: fingerprint + h2 negotiation + NemesIIS marker check.
Reuses (reviewed) path/request builders from dinosn's PoC. No command execution, no heap-corruption traffic.
usage: scan.py hosts.txt out.jsonl   (hosts: host | host:port | http(s)://host[:port])
"""
import sys, json, re, ssl, socket, uuid, hashlib, importlib.util, concurrent.futures as cf, time
import os; D = os.path.dirname(os.path.abspath(__file__)) + "/"
sp = importlib.util.spec_from_file_location("d", D + "vendor/dinosn_poc.py")
P = importlib.util.module_from_spec(sp); sp.loader.exec_module(P)
DIRS = [l.strip() for l in open(D + "vendor/winsxs_merged.txt") if l.strip()]
VEH = [(d, "default.aspx") for d in DIRS] + list(P.WINSXS_PAGES)
QUICK = [v for v in VEH if any(k in v[0] for k in ("15806.0_none_ef6e", "15713.0_none_ed85", "14305.0_none_fcbb"))]
T = 8

def conn(host, port, tls, alpn=None):
    s = socket.create_connection((host, port), timeout=T)
    if tls:
        c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
        try: c.set_ciphers("DEFAULT:@SECLEVEL=0")
        except Exception: pass
        if alpn: c.set_alpn_protocols(alpn)
        s = c.wrap_socket(s, server_hostname=host)
    s.settimeout(T); return s

def http(host, port, tls, path="/", method="GET"):
    req = f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: validation-check\r\nAccept: */*\r\nConnection: close\r\n\r\n".encode()
    s = conn(host, port, tls, ["http/1.1"]); s.sendall(req); b = b""
    try:
        while len(b) < 200000:
            c = s.recv(65536)
            if not c: break
            b += c
    except socket.timeout: pass
    s.close(); h, _, body = b.partition(b"\r\n\r\n")
    return h.decode("latin-1"), body

def h2probe(host, port, tls):
    """ALPN h2 (TLS) or prior-knowledge h2c; returns dict with SETTINGS evidence. Only sends preface+empty SETTINGS."""
    try:
        s = conn(host, port, tls, ["h2", "http/1.1"])
        alpn = s.selected_alpn_protocol() if tls else None
        if tls and alpn != "h2": s.close(); return {"h2": False, "alpn": alpn}
        s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\x00\x00\x00\x04\x00\x00\x00\x00\x00")
        d = b""
        try:
            while len(d) < 9:
                c = s.recv(4096)
                if not c: break
                d += c
        except socket.timeout: pass
        s.close()
        ok = len(d) >= 9 and d[3] == 4
        return {"h2": ok, "alpn": alpn, "first_frame_hex": d[:24].hex(), "settings_len": int.from_bytes(d[:3], "big") if ok else None}
    except Exception as e:
        return {"h2": False, "err": str(e)}

def parse_target(t):
    t = t.strip()
    if "://" not in t:
        if ":" not in t: return [(t, 443, True), (t, 80, False)]
        h, p = t.split(":"); return [(h, int(p), int(p) in (443, 8443, 9443))]
    from urllib.parse import urlsplit
    u = urlsplit(t); tls = u.scheme == "https"
    return [(u.hostname, u.port or (443 if tls else 80), tls)]

def nemesiis(host, port, tls, iis):
    ev = {"tried": 0}; rejects = forb = 0
    for d, page in (VEH if iis else QUICK):
        nonce = uuid.uuid4().hex[:8]
        path = P.path_universal(d, nonce, page=page)
        req = ("GET " + path + f" HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: nemesiis-cve-2026-142748-poc\r\nAccept: */*\r\nConnection: close\r\n\r\n").encode("ascii")
        try:
            s = conn(host, port, tls, ["http/1.1"]); s.sendall(req); b = b""
            try:
                while len(b) < 100000:
                    c = s.recv(65536)
                    if not c: break
                    b += c
            except socket.timeout: pass
            s.close()
        except Exception as e:
            ev["err"] = str(e); break
        ev["tried"] += 1
        h, _, body = b.partition(b"\r\n\r\n")
        if b"transfer-encoding: chunked" in h.lower(): body = P.dechunk(body)
        st = h.split(b"\r\n", 1)[0].decode("latin-1") if h else "NO RESPONSE"
        m = re.search(rb"NEMESIIS-RCE:([^\s<>&\"']{1,63})", body)
        hdr = re.search(rb"(?im)^x-nemesiis:[ \t]*" + nonce.encode() + rb"[ \t]*\r?$", h)
        scheme = "https" if tls else "http"
        curl_cmd = f"curl -sk --http1.1 --path-as-is -D - -o /dev/null '{scheme}://{host}:{port}{path}'"
        last = {"winsxs": d, "page": page, "status": st, "request_path": path, "request_curl": curl_cmd,
                "request_sha256": hashlib.sha256(req).hexdigest(),
                "resp_head": h.decode("latin-1")[:1200], "resp_body": body[:300].decode("latin-1")}
        if m or hdr:
            last.update(vulnerable=True, marker=("NEMESIIS-RCE:" + m.group(1).decode("latin-1")) if m else None, header="X-NemesIIS: " + nonce if hdr else None)
            return last | {"tried": ev["tried"]}
        code = st.split(" ")[1] if " " in st else ""
        rejects = rejects + 1 if code == "400" else 0; forb = forb + 1 if code == "403" else 0
        ev["last"] = last
        if rejects >= 2 or forb >= 3: break
    ev["vulnerable"] = False
    return ev

def scan(t):
    out = []
    for host, port, tls in parse_target(t):
        r = {"target": t, "host": host, "port": port, "tls": tls, "ts": time.strftime("%Y-%m-%d %H:%M:%S")}
        try: r["ip"] = socket.gethostbyname(host)
        except Exception as e: r["dns_err"] = str(e); out.append(r); continue
        try: h, body = http(host, port, tls)
        except Exception as e: r["conn_err"] = str(e); out.append(r); continue
        r["status"] = h.split("\r\n", 1)[0]; r["head"] = h[:1500]
        hl = h.lower()
        r["server"] = (re.search(r"(?im)^server:\s*(.+)$", h) or [None, None])[1]
        r["powered"] = (re.search(r"(?im)^x-powered-by:\s*(.+)$", h) or [None, None])[1]
        r["aspnet"] = (re.search(r"(?im)^x-aspnet-version:\s*(.+)$", h) or [None, None])[1]
        iis = "microsoft-iis" in hl or "asp.net" in hl or "x-aspnet" in hl
        r["iis_like"] = iis
        r["h2"] = h2probe(host, port, tls)
        r["nemesiis"] = nemesiis(host, port, tls, iis)
        out.append(r)
    return out

if __name__ == "__main__":
    sys.stdout.reconfigure(errors="replace")
    ts = [l.strip() for l in open(sys.argv[1]) if l.strip() and not l.startswith("#")]
    with cf.ThreadPoolExecutor(12) as ex, open(sys.argv[2], "w", encoding="utf-8") as f:
        for res in ex.map(scan, ts):
            for r in res:
                f.write(json.dumps(r, ensure_ascii=False) + "\n"); f.flush()
                n = r.get("nemesiis") or {}
                print(r["host"], r["port"], r.get("status") or r.get("dns_err") or r.get("conn_err"), "|", r.get("server"), "|", "VULN" if n.get("vulnerable") else "-", flush=True)
                if n.get("vulnerable"):
                    print("  payload que lo confirmo:", n.get("request_curl"))
                    print("  marcador devuelto:", n.get("marker") or n.get("header"))
