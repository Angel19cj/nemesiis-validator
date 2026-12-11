#!/usr/bin/env python3
"""Valida por banner (Server / X-Powered-By) + negociacion h2 si un host cae en rango vulnerable de nginx/OpenResty/PHP.
Entrada: uno o mas .jsonl generados por nemesiis_scan.py.  Salida: tabla + banner_findings.json
Rangos tomados de los hallazgos del ASM y de nginx2root-check.sh (fix nginx 1.30.7 stable / 1.31.9 mainline; PHP 8.2.36/8.3.37/8.4.28/8.5.13).
LIMITES: no se prueba explotacion; backports de distro (RHEL/Ubuntu) pueden corregir sin cambiar la version; los CVE que requieren
config (proxy_pass, HTTP/3, resolver, mail) no se verifican remotamente -> 'POSIBLE'."""
import sys, json, re

def v(s): return tuple(int(x) for x in s.split("."))
def inr(x, lo, hi): return v(lo) <= x <= v(hi)

NGINX = [  # (cve, rangos, requiere h2, nota)
 ("CVE-2026-123007", [("1.9.5","1.30.6"),("1.31.0","1.31.8")], True,  "HTTP/2 flow control overflow (heap) - Alto 8.1"),
 ("CVE-2026-123633", [("1.19.7","1.30.6"),("1.31.0","1.31.8")], True,  "HTTP/2 connection draining UAF (requiere proxy_pass; no verificable remoto)"),
]
OPENRESTY_BASE = lambda ver: ver.rsplit(".", 1)[0] if ver.count(".") == 3 else ver  # openresty/1.31.1.1 -> nginx 1.31.1
PHP_FIX = {(8,2):(8,2,36),(8,3):(8,3,37),(8,4):(8,4,28),(8,5):(8,5,13)}

def php_check(ver):
    t = v(ver)
    if (5,4,0) <= t < (8,2,0): return True, "rama 5.4-8.1 sin parche (EOL)"
    f = PHP_FIX.get(t[:2])
    if f: return t < f, f"corregido en {'.'.join(map(str,f))}"
    return False, "version fuera de las ramas listadas"

def main(files):
    out = []
    for fn in files:
        for l in open(fn, encoding="utf-8", errors="replace"):
            try: r = json.loads(l, strict=False)
            except Exception: continue
            if not r.get("status"): continue
            srv = (r.get("server") or "").strip(); pw = (r.get("powered") or "").strip()
            h2 = bool((r.get("h2") or {}).get("h2"))
            base = f'{"https" if r["tls"] else "http"}://{r["host"]}:{r["port"]}'
            m = re.match(r"(?i)(nginx|openresty)/([\d.]+)", srv)
            if m:
                ver = m.group(2); nv = OPENRESTY_BASE(ver) if m.group(1).lower() == "openresty" else ver
                try: nt = v(nv)
                except Exception: nt = None
                for cve, rngs, needh2, note in NGINX:
                    if nt and any(inr(nt, a, b) for a, b in rngs):
                        st = "VULNERABLE-POTENCIAL" if (h2 or not needh2) and "no verificable" not in note else "POSIBLE"
                        if needh2 and not h2: st = "NO (sin h2)"
                        out.append(dict(host=base, ip=r.get("ip"), product=srv, base_nginx=nv, cve=cve, status=st, h2=h2, note=note, behind_cdn=False))
                if nt and not any(inr(nt,a,b) for a,b in NGINX[0][1]):
                    out.append(dict(host=base, ip=r.get("ip"), product=srv, base_nginx=nv, cve="CVE-2026-123007", status="NO (version corregida)", h2=h2, note="", behind_cdn=False))
            elif re.fullmatch(r"(?i)nginx|openresty", srv):
                out.append(dict(host=base, ip=r.get("ip"), product=srv, cve="CVE-2026-123007/123633", status="INDETERMINADO (version oculta)", h2=h2, note="solo se puede confirmar con acceso al servidor (nginx -v / nginx2root-check.sh)"))
            pm = re.match(r"(?i)PHP/([\d.]+)", pw)
            if pm:
                bad, why = php_check(pm.group(1))
                cdn = bool(re.search(r"(?i)cloudflare|akamai|cloudfront", srv))
                out.append(dict(host=base, ip=r.get("ip"), product=pw, cve="CVE-2026-115560", status="VULNERABLE-POTENCIAL" if bad else "NO (version corregida)", note=why + "; requiere session.upload_progress + serializer no default", behind_cdn=cdn, h2=h2))
    seen = set(); res = []
    for o in out:
        k = (o["host"], o["cve"], o["product"])
        if k not in seen: seen.add(k); res.append(o)
    json.dump(res, open("banner_findings.json", "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    for o in sorted(res, key=lambda o: (o["status"], o["host"])):
        print(f'{o["status"]:32} {o["cve"]:24} {o["host"]:55} {o["product"]}')
if __name__ == "__main__": sys.stdout.reconfigure(errors="replace"); main(sys.argv[1:])
