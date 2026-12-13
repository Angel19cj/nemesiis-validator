# NemesIIS / IIS2Bleed Validator — CVE-2026-142748 y CVE-2026-145705

**Detección, no explotación.** Un único GET con marcador inofensivo para confirmar si un IIS + ASP.NET Framework está expuesto a **NemesIIS (CVE-2026-142748)**, probando todas las rutas WinSxS conocidas combinadas de la comunidad. Sin ejecución de comandos, sin shell, sin payloads destructivos.

![Flujo de validación](images/arquitectura.png)

> ⚠️ **Solo para pruebas autorizadas.** Úsalo únicamente contra activos que tengas permiso explícito de evaluar.

## Escaneo completo, de una sola vez

Instala todo y corre las dos CVEs contra un dominio entero (descubrimiento + huella + NemesIIS +
IIS2Bleed), en un solo bloque:

```bash
# 1) instalar dependencias
pip install h2                                              # para iis2bleed_check.py
# subfinder (descubrimiento de subdominios), si no lo tienes ya en tools/bin:
#   https://github.com/projectdiscovery/subfinder/releases  -> descomprimir en bin/

# 2) descubrir subdominios, identificar los que son IIS/ASP.NET, y correr NemesIIS en cada uno
./iis_discover.sh tudominio.com
#   -> resultados en out/<fecha>/nemesiis_results.jsonl y nemesiis_summary.txt

# 2b) NemesIIS DEFINITIVO en un solo host (las 66 variantes, sin parar) + evasion de WAF
python deep_check.py <host> 443 https            # chequeo normal, completo
python deep_check.py <host> 443 https --waf      # si el normal da rechazo uniforme en las 66,
                                                   # esto distingue "parchado de verdad" de
                                                   # "un WAF bloqueando por el string 'WinSxS'"

# 3) IIS2Bleed contra cada host IIS que encontró el paso 2 (requiere HTTP/2)
while read -r host; do
  python iis2bleed_check.py "https://$host" --insecure --repeat 20
done < out/<fecha>/iis_targets.txt

# 4) si algo sale VULNERABLE, reproducelo a mano y guarda la evidencia
curl -sk --http1.1 --path-as-is -D - -o /dev/null '<URL que imprimio el paso 2 o 3>'

# 5) reglas para el SOC (Sigma + YARA), ya probadas: ver detection/
```

Para un solo host en vez de un dominio entero, salta el paso 1 de descubrimiento y usa
directamente `deep_check.py` / `curl_check.sh` (NemesIIS) e `iis2bleed_check.py` (IIS2Bleed) —
ver "Uso" más abajo.

## ¿Qué hace y qué NO hace?

| Hace | No hace |
|---|---|
| Envía una ruta cookieless `/(X(A))/...` que hace que ASP.NET compile una página del sistema (WinSxS) | Ejecutar comandos del sistema operativo |
| Busca un marcador de texto inofensivo (`NEMESIIS-RCE:<hostname>`) o una cabecera (`X-NemesIIS`) | Abrir una shell interactiva |
| Prueba **66 variantes** de carpeta/página conocidas, sin detenerse en el primer rechazo | Modificar, borrar o persistir nada en el servidor |
| Da un veredicto explícito: `VULNERABLE` / `NO CONFIRMADO` | Adivinar: si no hay marcador, no se afirma vulnerabilidad |

## Componentes

```
iis_discover.sh        Orquestador: subfinder -> huella curl (IIS/ASP.NET) -> NemesIIS
nemesiis_scan.py        Escaneo rápido en lote (host/puerto), se detiene ante 2 rechazos seguidos
deep_check.py            Chequeo DEFINITIVO (Python): todas las variantes, sin parar, veredicto + evidencia JSON
curl_check.sh            Misma validación DEFINITIVA, pero solo con curl (sin Python) — marcador en cabecera X-Marker
banner_vuln_check.py    Chequeo complementario por versión (nginx/OpenResty/PHP) sobre resultados ya escaneados
vendor/dinosn_poc.py    PoC base (detección, sin exec) de github.com/dinosn/CVE-2026-142748, usado como motor
vendor/winsxs_merged.txt   57 carpetas WinSxS + 9 páginas alternativas, combinadas de varios PoC públicos
```

## Instalación

```bash
# 1) subfinder (descubrimiento de subdominios)
#    https://github.com/projectdiscovery/subfinder/releases
# 2) curl (ya suele venir instalado)
# 3) Python 3.8+ (solo librería estándar)
```

## Uso

### 1. Descubrir y probar todo un dominio de un solo golpe

```bash
./iis_discover.sh example.com www.example.com
# o:  ./iis_discover.sh -f dominios.txt
```

![iis_discover.sh](images/iis_discover.png)

Esto: enumera subdominios → les hace huella con `curl` (busca `Server: Microsoft-IIS`, `X-Powered-By: ASP.NET`, cookies de sesión ASP.NET) → corre `nemesiis_scan.py` solo sobre los que parecen IIS.

### 2. Chequeo rápido en lote (host:puerto por línea)

```bash
python nemesiis_scan.py targets.txt resultados.jsonl
```

### 3. Chequeo definitivo de un solo activo (todas las 66 variantes, sin atajos)

```bash
python deep_check.py app.example.com 443 https
python deep_check.py app.example.com 443 https --waf   # alterna mayus/minus en "Windows/WinSxS"
```

`--waf` ayuda a distinguir "parchado de verdad" de "un WAF bloqueando por coincidencia literal
del string 'WinSxS'": si el chequeo normal da rechazo uniforme en las 66 variantes pero `--waf`
sí dispara el marcador, el host no estaba parchado — era un WAF de firmas, no el fix real.

### 3b. La misma validación definitiva, solo con curl (sin Python)

Útil cuando solo se tiene `curl` a mano, o para reproducir manualmente una línea suelta
(por ejemplo, para confirmar el hallazgo de otro analista con una sola carpeta WinSxS):

```bash
./curl_check.sh app.example.com https                              # recorre las 66 variantes
./curl_check.sh app.example.com https x86_netfx4-...-f151494915932ca3   # una sola carpeta
```

El marcador va en la cabecera de respuesta `X-Marker` (en vez del cuerpo), así que sirve
también para comprobar a mano una petición `curl` puntual que alguien más haya compartido.

**Ejemplo ilustrativo — resultado vulnerable:**

![vulnerable](images/flujo_vulnerable.png)

**Ejemplo ilustrativo — resultado no confirmado (parchado o filtrado):**

![no vulnerable](images/flujo_no_vulnerable.png)

> Las capturas de arriba son **datos de ejemplo** (`example.com`), no corresponden a ningún activo real.

### Ver el payload usado en cada intento

Las tres herramientas de chequeo (`deep_check.py`, `nemesiis_scan.py`, `curl_check.sh`)
imprimen, para cada carpeta WinSxS probada, el `GET` o el comando `curl` exacto que se
envió — no solo el veredicto — para que puedas confirmar con tus propios ojos qué se
probó y reproducir manualmente el intento que resultó vulnerable. En `deep_check.py` y
`nemesiis_scan.py`, esa misma petición también queda guardada en el JSON de evidencia
(`request_path` / `request_curl`), junto con la cabecera y el cuerpo de la respuesta.

### Cómo leer el veredicto

- **`VULNERABLE`**: alguna variante devolvió el marcador `NEMESIIS-RCE:<hostname>` o la cabecera `X-NemesIIS`. Confirmado.
- **`NO CONFIRMADO VULNERABLE`**: ninguna variante dio el marcador. Puede ser porque está parchado, porque hay un WAF/proxy filtrando, o porque la carpeta WinSxS exacta de ese servidor no está en la lista. **No es prueba de que esté a salvo**, solo de que este método no lo confirmó.
- Si **todas** las variantes devuelven el mismo código/cuerpo (p. ej. 66× `400 Bad Request` idéntico), es señal fuerte de build parcheada o de un filtro genérico anterior al paso vulnerable.
- Si el código varía entre variantes (algunas 404, alguna 500 "tarda" ~0.3s+), puede indicar que la página compiló pero el inyectado no corrió (p. ej. el sitio usa C# por defecto en vez de VB.NET) — revisar manualmente.

## Limitaciones

- Backports de distribución (Windows Update/ESU, imágenes corregidas) pueden corregir sin cambiar la versión visible.
- Un WAF puede bloquear el patrón de la URL sin que el servidor esté parchado.
- La lista de carpetas WinSxS depende de la combinación Windows + .NET Framework instalada; una build no listada aquí no se puede confirmar con esta herramienta.
- Este repositorio no incluye los módulos de ejecución de comandos / shell que existen en otros PoC públicos — por diseño, para quedarse en pura validación.

## IIS2Bleed (CVE-2026-145705)

Implementación propia y mínima, no una copia de un PoC existente: confirma únicamente
el **oráculo de fuga** (tier 1: sobre-lectura de heap vía `http.sys`/HTTP-2 multi-range),
usando como "vehículo" un archivo estático público e inocuo (`favicon.ico`, `iisstart.png`,
etc.). **Nunca apunta a `web.config`**, nunca examina el contenido de los bytes filtrados
en busca de secretos — solo calcula su huella SHA-256 como evidencia de que la fuga ocurrió.

```bash
python iis2bleed_check.py https://host/ --probe              # solo verifica que el host hable HTTP/2
python iis2bleed_check.py https://host/ --verbose            # un chequeo del oraculo
python iis2bleed_check.py https://host/ --repeat 30           # 30 intentos INDEPENDIENTES, con tasa de acierto
python iis2bleed_check.py https://host/owa/ --repeat 20 \
    --vehicle /owa/auth/15.1.2507/themes/resources/favicon.ico  # vehiculo a mano (ver abajo)
```

**OWA/ECP (Exchange) no exponen ningun candidato generico:** sus recursos estaticos viven bajo
`/owa/auth/<build exacto>/...`, no en la raiz. Saca el build real de la cabecera `X-OWA-Version`
(la trae el redirect de `/owa/`) o de un `href`/`src` dentro de `/owa/auth/logon.aspx`, y pasalo
con `--vehicle /owa/auth/<build>/themes/resources/favicon.ico`. **En Git Bash (Windows)**, antepon
`MSYS_NO_PATHCONV=1` al comando o MSYS convierte esa ruta en una ruta de Windows
(`C:/Program Files/Git/owa/...`) y el chequeo falla en silencio con "sin vehiculo".

**Importante: el bug es una condición de carrera en el kernel de `http.sys`, no determinística.** En la
validación real que motivó esto, dos hosts confirmados vulnerables dieron solo 2/33 y 1/33 en intentos
independientes — y aun así son hallazgos válidos: un host **parchado** da 0/N siempre, por diseño (el
código con el bug ya no existe), así que un solo acierto entre muchos intentos sigue siendo evidencia
real (el oráculo exige una coincidencia exacta de rango + longitud + contenido, algo que nunca ocurre por
azar). Por eso `deep_check.py`/`nemesiis_scan.py` (NemesIIS) paran en el primer fallo claro, pero
**`iis2bleed_check.py` necesita `--repeat` con una muestra decente (20-30) antes de concluir "no
confirmado"** — un solo intento sin éxito no prueba que el host esté a salvo.

**Requiere HTTP/2** (la vulnerabilidad está en el framer HTTP/2 de `http.sys`; HTTP/3 también
está afectado por el mismo mecanismo, pero este PoC solo implementa HTTP/2). Necesita
encontrar un archivo estático público de 4 KB–256 KB para usar de vehículo — si el sitio
redirige todo (p. ej. un endpoint OWA/ActiveSync) y no expone ningún archivo estático
servible directamente, el chequeo no puede ejecutarse y lo dice explícitamente
(`NO SE PUDO PROBAR`), en vez de reportar un falso "no vulnerable".

`pip install h2` es la única dependencia externa.

## Detección (Sigma + YARA) para el SOC

Reglas listas para producción, probadas de verdad (Sigma convertido a SPL/Lucene reales
con pySigma; YARA compilado y corrido con yara-python contra una muestra real y contra
código de webshell genérico): ver [`detection/`](detection/).

## Referencias

- Vulnerabilidad: CVSS 9.8, RCE no autenticado en IIS + ASP.NET Framework. Corregida en las actualizaciones de .NET Framework del 08/12/2026 (MSRC).
- PoC base: [dinosn/CVE-2026-142748](https://github.com/dinosn/CVE-2026-142748)
- Listas WinSxS combinadas de los PoC públicos de la comunidad (AabyssZG, ynsmroztas/IISniper, SimsekBerk, tijldeneut, entre otros).

## Licencia / uso

Publicado para investigación y pruebas de seguridad **autorizadas**. No se otorga permiso para usarlo contra sistemas sin autorización explícita del propietario.
