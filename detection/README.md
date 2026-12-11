# Detección — NemesIIS (CVE-2026-142748)

Reglas **probadas de verdad**, no copiadas de una plantilla: los Sigma se validaron parseando y convirtiendo con [pySigma](https://github.com/SigmaHQ/pySigma) a SPL (Splunk) y Lucene (Elastic) reales; las YARA se compilaron y se corrieron con `yara-python` contra una muestra real del log generado por el payload que validamos en este repo, y contra código de webshell genérico — no solo el marcador del PoC — confirmando 0 falsos positivos en tráfico/código benigno de prueba.

## Sigma (`sigma/`)

| Regla | Dónde se aplica | Nivel |
|---|---|---|
| `nemesiis_iis_weblog_cookieless_unicode_traversal.yml` | Logs W3C de IIS (`cs-uri-stem`) | critical |
| `nemesiis_proxy_waf_cookieless_unicode_traversal.yml` | Logs de proxy/WAF/CDN delante de IIS (Zeek, F5, Cloudflare, etc. — mapear el nombre del campo `url`) | critical |
| `nemesiis_httperr_rejected_requests.yml` | `C:\Windows\System32\LogFiles\HTTPERR\*.log` — detecta intentos **aunque IIS ya los rechace** (build parcheada) | high |
| `nemesiis_w3wp_suspicious_child_process.yml` | Creación de procesos (Sysmon EventID 1 / Security 4688) — `w3wp.exe` generando `cmd.exe`/`powershell.exe`/etc. | high |
| `nemesiis_w3wp_temp_output_staging.yml` | Creación de archivos (Sysmon EventID 11) — staging de salida de comandos bajo `%TEMP%` | medium (hunting) |

**Por qué el indicador es de alta fidelidad:** la combinación de la sesión cookieless `/(X(` + los caracteres Unicode codificados `%E2%80%A8`/`%E2%80%9C`/`%E2%80%9D` + `WinSxS` no ocurre nunca en tráfico ASP.NET legítimo — las sesiones cookieless reales de ASP.NET usan `(S(...))`, nunca referencian `WinSxS`, y jamás llevan esos bytes en la ruta. Esta cadena es idéntica en todos los PoC públicos (dinosn, AabyssZG, IISniper, plantilla de nuclei), así que detecta la técnica, no solo una herramienta.

Convertir a tu SIEM (ejemplo, ya probado):

```bash
pip install sigma-cli pysigma-backend-splunk pysigma-backend-elasticsearch
sigma convert -t splunk sigma/nemesiis_iis_weblog_cookieless_unicode_traversal.yml
sigma convert -t lucene sigma/nemesiis_w3wp_suspicious_child_process.yml
```

## YARA (`yara/`)

| Regla | Objetivo | Dónde correrla |
|---|---|---|
| `NemesIIS_CVE_2026_142748_WebLog_Pattern` | El patrón de la URL de ataque | Logs (IIS, HTTPERR, proxy/WAF, export de PCAP) |
| `NemesIIS_CVE_2026_142748_Public_PoC_Marker` | Marcadores exactos de los PoC públicos (`NEMESIIS-RCE:`, `X-NemesIIS`, `Thruster Security-RCE:`) | Logs, memoria, respuestas capturadas |
| `NemesIIS_Style_ASPNET_Inline_Process_Spawn` | **La técnica real**, no un PoC: código que lanza un proceso usando datos de la petición HTTP — detecta también payloads de atacantes reales, distintos al PoC | Disco (`Temporary ASP.NET Files`) y memoria de `w3wp.exe` |
| `NemesIIS_Style_ASPNET_Compiletime_Injection_Source` | Marcadores de la técnica de inyección en tiempo de compilación (`#ExternalSource`, `Shared Sub New`) | Disco y memoria |

```bash
# en disco
yara -r detection/yara/*.yar "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\"
yara -r detection/yara/*.yar "C:\inetpub\logs\LogFiles"
yara -r detection/yara/*.yar "C:\Windows\System32\LogFiles\HTTPERR"

# en memoria de w3wp.exe (con un volcado de procdump u otra herramienta)
procdump -ma <PID de w3wp.exe> w3wp.dmp
yara detection/yara/nemesiis_aspnet_inline_process_spawn.yar w3wp.dmp
```

## Falsos positivos esperados

- **Sigma `w3wp_suspicious_child_process`**: alguna app legacy que llama a `cmd.exe` a propósito. Pon esa combinación exacta `Image`+`CommandLine` en lista blanca, no desactives la regla.
- **Sigma `w3wp_temp_output_staging`** (hunting, nivel medium): archivos temporales normales de ASP.NET pueden coincidir por casualidad con el patrón de nombre. Confirma viendo si el mismo `w3wp.exe` lo vuelve a leer segundos después.
- **YARA `ASPNET_Inline_Process_Spawn`**: alguna app legítima que ejecuta una herramienta externa (conversor, generador de reportes) desde ASP.NET usando datos de la petición. Es poco común — si aparece, confírmalo con el equipo de la aplicación antes de escalar.
- El resto no tiene falsos positivos conocidos.
