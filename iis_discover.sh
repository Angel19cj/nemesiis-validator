#!/usr/bin/env bash
# Descubre subdominios (subfinder), huella con curl (IIS / ASP.NET) y prueba NemesIIS (CVE-2026-142748)
# con TODAS las carpetas WinSxS (vendor/winsxs_merged.txt + paginas alternativas) solo en los hosts IIS/ASP.NET.
# Solo marcador inofensivo (sin ejecucion de comandos). Usar unicamente en activos autorizados.
# Uso:  ./iis_discover.sh example.com www.example.com ...        |  ./iis_discover.sh -f dominios.txt
#       NO_SCAN=1 ./iis_discover.sh dominio   (solo descubrir/fingerprint, sin probar NemesIIS)
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${OUT:-$HERE/out/$(date +%Y%m%d_%H%M%S)}"; mkdir -p "$OUT"
DOMS=(); if [ "${1:-}" = "-f" ]; then mapfile -t DOMS < "$2"; else DOMS=("$@"); fi
[ ${#DOMS[@]} -eq 0 ] && { echo "uso: $0 dominio... | -f archivo"; exit 1; }

: > "$OUT/subs.txt"
for d in "${DOMS[@]}"; do echo "$d" >> "$OUT/subs.txt"; "$HERE/bin/subfinder.exe" -silent -all -d "$d" 2>/dev/null >> "$OUT/subs.txt"; done
sort -u "$OUT/subs.txt" -o "$OUT/subs.txt"; echo "[+] $(wc -l < "$OUT/subs.txt") hosts descubiertos"

fp() { # host -> linea TSV si IIS/ASP.NET
  local h="$1" sch hdr
  for sch in https http; do
    hdr="$(curl -sk -m 12 -I -A 'Mozilla/5.0 (validation)' "$sch://$h/" 2>/dev/null | tr -d '\r')"
    [ -z "$hdr" ] && continue
    # cookieless probe: IIS/ASP.NET responde distinto a /(S(x))/ (ASP.NET 4.x: 200/302 normal; resto: 404)
    local ck; ck="$(curl -sk -m 12 -o /dev/null -w '%{http_code}' "$sch://$h/(S(abcdefghijklmnop))/" 2>/dev/null)"
    if echo "$hdr" | grep -qiE '^(server: *microsoft-iis|x-powered-by: *asp\.net|x-aspnet|x-aspnetmvc|set-cookie: *(asp\.net_sessionid|\.aspxauth|aspsessionid))' \
       || echo "$hdr" | grep -qiE '^location:.*\.aspx'; then
      printf '%s\t%s\t%s\t%s\t%s\n' "$sch://$h" "$(echo "$hdr" | head -1)" \
        "$(echo "$hdr" | grep -i '^server:' | head -1)" "$(echo "$hdr" | grep -iE '^x-(powered-by|aspnet[a-z-]*):' | tr '\n' ' ')" "cookieless=$ck"
      return
    fi
  done
}
export -f fp
xargs -a "$OUT/subs.txt" -P 15 -I{} bash -c 'fp {}' > "$OUT/iis_hosts.tsv"
echo "[+] $(wc -l < "$OUT/iis_hosts.tsv") hosts con IIS/ASP.NET (ver $OUT/iis_hosts.tsv)"
cut -f1 "$OUT/iis_hosts.tsv" > "$OUT/iis_targets.txt"

[ "${NO_SCAN:-}" = 1 ] && exit 0
[ -s "$OUT/iis_targets.txt" ] || exit 0
python -I "$HERE/nemesiis_scan.py" "$OUT/iis_targets.txt" "$OUT/nemesiis_results.jsonl" | tee "$OUT/nemesiis_summary.txt"
echo "[+] evidencia completa: $OUT/nemesiis_results.jsonl"
