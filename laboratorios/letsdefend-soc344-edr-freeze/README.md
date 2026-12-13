# Respuesta a incidente: manipulación del EDR con EDR-Freeze (LetsDefend SOC344)

> Plataforma: LetsDefend (entorno de entrenamiento, datos simulados) · Rol: Incident Responder
> Alerta: SOC344 – EDR Tampering Attempt via EDR-Freeze · EventID 322 · Severidad: High · Dificultad: Medium
> Fecha de la alerta: 2025-09-26 17:26:44 (+03:00) · Fecha de mi análisis: 2026-12-10

## Resumen
El servidor `WS-Prod-02` (Windows Server 2019, instancia AWS EC2) tenía RDP (3389) expuesto a Internet. Desde `212.8.243[.]56` hubo una ráfaga corta de logons fallidos (4625) seguida de un logon exitoso por RDP (4624, Logon Type 10). Después, `powershell.exe` se ejecutó con un proceso padre anómalo (`RuntimeBroker.exe`), descargó `EDR-Freeze_1.0.exe` desde GitHub y lo ejecutó contra el PID 6080 (Microsoft Defender). La herramienta abusó de `WerFaultSecure.exe`, que corre como proceso protegido (PPL), para suspender Defender durante 10 segundos. Clasificación: **True Positive**. Equipo contenido; alcance limitado a un solo host.

## Resultados

| Etiqueta | Detalle |
|---|---|
| **Hallazgo** | Acceso inicial por RDP desde una IP externa de hosting/VPN: 5 eventos desde `212.8.243[.]56` hacia `172.16.20.69:3389`, el último un 4624 Logon Type 10 (RemoteInteractive). |
| **Verificado** | Cadena `RuntimeBroker.exe → powershell.exe → EDR-Freeze_1.0.exe (PID 1684) → WerFaultSecure.exe /h /pid 6080 /tid 6076`. Descarga desde GitHub (`185.199.111.133`, AS36459) en el mismo segundo de la primera ejecución de PowerShell. Equipo contenido. |
| **Límite** | Pendientes: cifra de VirusTotal del hash y nombre exacto de la cuenta del 4624. No se observó qué hizo el atacante durante los 10 s en que Defender estuvo suspendido. La técnica T1489 (Service Stop) figura en el mapeo oficial, pero no la observé en la evidencia. El proceso padre `RuntimeBroker.exe` es compatible con inyección de proceso (T1055), pero no vi la inyección en sí. |

## Normalización horaria
Log Management muestra el logon exitoso a las 07:00:08 y Endpoint Security muestra la primera ejecución de PowerShell a las 13:01:30. En esta plataforma, Log Management va 6 h por detrás del endpoint: lo comprobé en SOC338, en [SOC326](../letsdefend-soc326-typosquat-mx/README.md#normalización-horaria), donde la misma visita web figura a las 07:32:13 en el proxy y a las 13:32:13 en el Browser History del equipo, y en [SOC336](../letsdefend-soc336-ole-rtf-cve-2025-21298/README.md#normalización-horaria), donde la descarga de `shell.sct` figura a las 02:06:08 en el proxy y a las 08:06:08 en Terminal History. Esos casos son de marzo de 2025 (SOC338), septiembre de 2024 (SOC326) y febrero de 2025 (SOC336), y este de septiembre de 2025: el desfase es el mismo en invierno y en verano, así que no lo explica un cambio de horario. **Aplicado aquí, el logon fue a las 13:00:08 (hora del endpoint) y el atacante ejecutó PowerShell 82 s después de entrar.** El desfase se verificó en otros casos de la plataforma, no con un evento duplicado de este caso.

La hora de la alerta (17:26:44 +03:00) no coincide con la ejecución de EDR-Freeze en el endpoint (13:03:28). La tomo como hora de generación de la alerta, no del evento.

## Línea de tiempo (hora de Endpoint Security)
| Hora | Fuente | Evento |
|---|---|---|
| 2025-09-26 12:59:54* | Log Management | 4625 desde `212.8.243[.]56` hacia 3389, usuario `admin` |
| 13:00:02* | Log Management | 4625, intento con contraseña rechazada |
| 13:00:08* | Log Management | **4624 Logon Type 10** desde `212.8.243[.]56` |
| 13:01:30 | Processes / Network | Primera ejecución de `powershell.exe` (padre `RuntimeBroker.exe`); conexión a `185.199.111.133` (GitHub) |
| 13:01:30–13:03:28 | Processes | 10 ejecuciones de PowerShell en 2 min (reconocimiento, p. ej. `whoami`, y descarga) |
| 13:03:28 | Processes | `EDR-Freeze_1.0.exe 6080 10000` (PID 1684) → `WerFaultSecure.exe /h /pid 6080 /tid 6076` |
| 13:03:28 y 13:04:17 | Processes | `services.exe` inicia `amazon-ssm-agent.exe` (legítimo, SYSTEM) |
| 13:03:29 | Network Action | `169.254.169.254` (AWS IMDS), coherente con el inicio del SSM Agent |
| — | Endpoint Security | Contención del equipo |

\* Hora de Log Management + 6 h (ver Normalización horaria).

## Investigación paso a paso
1. **Alerta**: `EDR-Freeze_1.0.exe` ejecutado desde `C:\Users\LetsDefend\Downloads\` con argumentos `6080 10000` (PID objetivo y 10 000 ms). Device Action: Allowed.
2. **Acceso inicial** (Log Management): filtro `source_address = 212.8.243.56` → 5 eventos, todos hacia `172.16.20.69:3389`. Fallos 4625 (incluido el usuario `admin`) y un 4624 Logon Type 10. Pocos intentos en unos 14 s antes del éxito: apunta más a una contraseña débil o adivinable que a una fuerza bruta masiva.
3. **Ejecución** (Endpoint Security → Processes): PowerShell con padre `RuntimeBroker.exe`, que nunca debería abrir una consola. Usuario `EC2AMAZ-ILGVOIN\LetsDefend`. La vista resumida del 4624 muestra `LetsDefendsuc`; falta confirmar en el Raw Log que es la misma cuenta.
4. **Evasión**: `EDR-Freeze_1.0.exe` (padre `powershell.exe`) lanza `WerFaultSecure.exe /h /pid 6080`. WerFaultSecure es un binario de Windows Error Reporting firmado por Microsoft que corre como PPL. Al generar un volcado suspende los hilos del proceso objetivo; EDR-Freeze suspende luego a WerFaultSecure y Defender queda congelado sin necesidad de un driver vulnerable.
5. **Red** (Network Action): clasifiqué cada destino (tabla de IOCs y [evidencia](evidencia.md)).
6. **Alcance**: búsqueda sin filtro de host de la IP del atacante, del nombre y hash de EDR-Freeze y del host interno `172.31.1.157` (0 eventos). Solo `WS-Prod-02` afectado.
7. **Contención**: equipo `WS-Prod-02` (172.16.20.69) aislado.

## Por qué no aparece la IP del atacante en Network Action
La conexión RDP es **entrante**: la inicia el atacante hacia el puerto 3389. Network Action muestra sobre todo conexiones que inician los procesos del equipo. Por eso el acceso del atacante consta en los eventos de logon (4625/4624) y no en el historial de red.

## IOCs
| Tipo | Valor (defangeado) | Fuente | Veredicto |
|---|---|---|---|
| IP | `212.8.243[.]56` | Log Management, AbuseIPDB, VirusTotal | Maliciosa por comportamiento (fuerza bruta + logon RDP) |
| SHA256 | `970c7834e58b6ef22473875167a333dbb33bf7b667d1cb814829f68579cd85f7` | Endpoint | Malicioso por comportamiento (suspende Defender). Cifra de VirusTotal pendiente |
| Archivo | `C:\Users\LetsDefend\Downloads\EDR-Freeze_1.0.exe` | Endpoint | Malicioso |
| Comportamiento | `WerFaultSecure.exe /h /pid <EDR>` lanzado por un proceso no del sistema | Endpoint | Indicador de manipulación del EDR |

**Reputación vs. comportamiento.** `212.8.243.56` tiene reputación baja: AbuseIPDB 31 % (17 reportes), VirusTotal 1/92 (solo GreyNoise: malicious), rango de hosting/VPN de WorldStream B.V. (AS49981, NL). Consulta del 2026-12-10. La clasifiqué como maliciosa por lo observado en los logs, no por su puntaje.

**Descartados como IOC:**
- `185.199.111.133`: GitHub, Inc. (RIPE, AS36459). Se usó para descargar la herramienta; bloquearlo rompería GitHub para toda la organización. El IOC útil es el hash.
- `169.254.169.254`: AWS Instance Metadata Service, consultado por el SSM Agent.
- `23.221.245.214`, `23.78.9.173`: CDN de Akamai, tráfico habitual de Windows.
- `amazon-ssm-agent.exe`: agente legítimo de AWS (padre `services.exe`, usuario SYSTEM, ruta `Program Files`).
- `172.31.1.157`: host interno de la VPC; 0 eventos en Log Management.

## Mapeo MITRE ATT&CK
| Táctica | Técnica | Evidencia en el caso |
|---|---|---|
| Credential Access | T1110 Brute Force | 4625 desde `212.8.243[.]56` antes del logon |
| Initial Access / Persistence | T1078 Valid Accounts | 4624 Logon Type 10 con una cuenta válida (`LetsDefendsuc` en la vista resumida; pendiente de confirmar) |
| Initial Access | T1133 External Remote Services | RDP (3389) expuesto a Internet |
| Execution | T1059.001 PowerShell | 10 ejecuciones en 2 min |
| Defense Evasion | T1055 Process Injection (compatible, no observada) | PowerShell con padre `RuntimeBroker.exe` |
| Command and Control | T1105 Ingress Tool Transfer | Descarga de EDR-Freeze desde GitHub |
| Defense Evasion | T1562.001 Disable or Modify Tools | Suspensión de Defender (PID 6080) vía WerFaultSecure |

**Comparación con el mapeo oficial de LetsDefend:** T1078, T1059.001, T1055, T1562, T1562.001, T1489. Agregué T1110, T1133 y T1105, observadas en la evidencia. T1489 (Service Stop) no la observé (Límite).

## Mi aporte documentado
- **Verifiqué cada eslabón de la nota del L1** con su propia evidencia: logon, ejecución, descarga y evasión.
- **Expliqué el mecanismo de EDR-Freeze**: abuso de un proceso PPL legítimo para suspender el EDR sin driver.
- **Separé IOCs de infraestructura legítima**: GitHub, IMDS, Akamai y el SSM Agent se descartaron con su justificación, para no proponer bloqueos dañinos.
- **Distinguí reputación de comportamiento**: una IP con 1/92 en VirusTotal se clasificó como maliciosa por lo observado en los logs.
- **Documenté el alcance con búsquedas** sin filtro de host, incluido un resultado negativo.

## Recomendaciones / detección
- Cerrar 3389 a Internet en el Security Group de AWS; acceso remoto por VPN o SSM Session Manager.
- Bloqueo de cuenta tras intentos fallidos, contraseñas largas y MFA en el acceso remoto. Deshabilitar y restablecer la cuenta comprometida (no borrarla, para conservar evidencia).
- Revisar el acceso a IMDS (forzar IMDSv2) y los permisos del rol IAM de la instancia.
- Activar la protección contra manipulación (tamper protection) del EDR y bloquear el hash de EDR-Freeze.
- Detección: ráfaga de 4625 seguida de 4624 Logon Type 10 desde una IP externa.
- Detección: `WerFaultSecure.exe` con `/pid` lanzado por un proceso que no sea `WerFault.exe` ni del sistema.
- Detección: `powershell.exe` con padre `RuntimeBroker.exe`; ejecutables lanzados desde `Downloads` en servidores.
- Detección: pérdida de heartbeat o suspensión del agente EDR.

## Decisiones de respuesta
Cada decisión del cierre, con la evidencia que la sostiene:

1. **¿Es un incidente real?** Sí: verdadero positivo. Un acceso RDP externo, PowerShell con un padre anómalo y la suspensión de Defender forman una cadena de ataque completa en el mismo host y en pocos minutos. Ninguna actividad legítima la explica.
2. **¿Qué técnica de evasión se usó?** Debilitar las defensas (*Impair Defenses*, T1562.001): EDR-Freeze abusó de `WerFaultSecure.exe` para suspender Defender (PID 6080) durante 10 s.
3. **¿Hay indicadores accionables?** Sí: la IP de origen del RDP, el hash y la ruta de EDR-Freeze, y el patrón `WerFaultSecure.exe /h /pid` lanzado por un proceso que no es del sistema. GitHub, IMDS, Akamai y el SSM Agent se descartaron como indicadores.
4. **¿Qué dice la reputación?** Es sospechosa, pero no decide el caso: la IP tiene 1/92 en VirusTotal y 31 % en AbuseIPDB. La clasificación se apoya en el comportamiento observado en los logs. La cifra de VirusTotal del hash está pendiente.
5. **¿Hay más equipos afectados?** No: las búsquedas sin filtro de host de la IP, del nombre y del hash solo devuelven `WS-Prod-02`.
6. **¿Hay que aislar el equipo?** Sí, y se aisló: el host está comprometido, el EDR estuvo ciego 10 s sin evidencia de lo ocurrido en ese tiempo y hay que impedir el movimiento lateral.

## Resultado y alcance
- Clasificación final: **True Positive** · cerrada el 2026-12-10.
- Equipo `WS-Prod-02` aislado; alcance de un solo host.
- Laboratorio de entrenamiento con datos simulados; sin sistemas reales ni de terceros.

## Evidencia
Extractos saneados en [evidencia.md](evidencia.md). Las capturas originales se conservan fuera del repositorio.
