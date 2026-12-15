# Respuesta a incidente: falsa oferta de empleo atribuida a Lazarus (LetsDefend SOC337)

> Plataforma: LetsDefend (entorno de entrenamiento, datos simulados) · Rol: Incident Responder
> Alerta: SOC337 – Lazarus Phishing Campaign Detected (APT38) · EventID 315 · Severidad: High · Tipo: APT Group · Dificultad: Medium
> Fecha de la alerta: 2025-03-06 07:15 (+03:00) · Fecha de mi análisis: 2026-12-15

## Resumen
Ellen recibió desde una cuenta de Gmail una invitación a una "evaluación de contratación" para un puesto de trader de criptomonedas en Coinbase. El botón *Continue* llevaba a `blockchainjobhub[.]com`, un sitio que la comunidad de VirusTotal asocia a Lazarus. Unas 17 h después de recibir el correo, Ellen abrió el enlace. Cuatro minutos más tarde, `curl.exe` se ejecutó con `explorer.exe` como proceso padre, y el equipo se conectó a un rango de AWS S3. Después, PowerShell extrajo `nvidiaupdate.zip`, un supuesto controlador de NVIDIA. El patrón coincide con las campañas de falsas entrevistas de trabajo atribuidas a Lazarus. Clasificación: **True Positive**. Equipo contenido.

## Resultados

| Etiqueta | Detalle |
|---|---|
| **Hallazgo** | Correo de `trevorgreer9312@gmail[.]com` entregado a `Ellen@letsdefend.io` desde `152.89.61[.]96` (Allowed), con enlace a `hxxps://blockchainjobhub[.]com/invite/E3fM8yF7`. |
| **Verificado** | En el equipo de Ellen (`172.16.17.214`) constan, en este orden: la visita a la URL, una conexión a `152.89.61[.]96` en el mismo segundo, `curl.exe` con padre `explorer.exe`, una conexión a `3.5.131[.]199` (AWS) y la extracción de `nvidiaupdate.zip` con PowerShell (`$?` True en la transcripción). |
| **Límite** | No hay URL exacta ni línea de comandos de la descarga: que `curl` haya bajado el ZIP desde S3 es una inferencia por orden y cercanía de tiempo. Los scripts extraídos son inertes y no se observó un payload final. No se analizó el EML ni hay hashes. |

## Normalización horaria
Log Management va 6 h por detrás del endpoint, como en SOC326, SOC336, SOC338 y SOC344. El log de Exchange muestra la entrega a las 01:15:25, que equivale a 07:15:25 en la hora del endpoint y coincide con la hora de la alerta (07:15:00 +03:00). **Toda la línea de tiempo está en hora del endpoint (+03:00).**

## Línea de tiempo (+03:00)
| Hora | Fuente | Evento |
|---|---|---|
| 2025-03-06 07:15:25 | Exchange (Log Management) | `152.89.61[.]96` → `172.16.17.214:25` (destino tal como figura en el log), correo para Ellen, Allowed |
| 2025-03-07 00:21:35 | Browser History, Network Action | Visita a `hxxps://blockchainjobhub[.]com/invite/E3fM8yF7` y conexión a `152.89.61[.]96` en el mismo segundo |
| 00:25:05 | Processes | `curl.exe` (PID 5124), padre `explorer.exe`, usuario `EC2AMAZ-ILGVOIN\LetsDefend` |
| 00:25 | Network Action | Conexión a `3.5.131[.]199` (rango de AWS S3) |
| 00:25:27–00:25:42 | Terminal History, transcripción de PowerShell | `Expand-Archive` de `C:\Users\LetsDefend\nvidiaupdate.zip` en `C:\Users\LetsDefend\nvidiadrive` (7 ejecuciones; la de 00:25:38 termina con `$?` True) |
| — | Endpoint Security | Contención del equipo |

## Investigación paso a paso
1. **Alerta**: la regla atribuye el correo a Lazarus (APT38). Remitente de Gmail, asunto *"Invitation: Coinbase Crypto Trader Hiring Assessment"*.
2. **Correo** (Email Security): oferta de trabajo con requisitos creíbles (3 años de experiencia, DeFi, ERC-20) y un botón *Continue* que oculta la URL. El gancho es profesional y está dirigido a una persona concreta.
3. **Cabeceras**: el *Return-Path* y el *From* coinciden. No hay suplantación del remitente: la cuenta de Gmail pertenece al atacante. En el playbook respondí que había *spoofing* y era incorrecto (ver Lección aprendida).
4. **Reputación**: `152.89.61[.]96` (AS30860 Virtual Systems LLC, UA) tiene 4/92 en VirusTotal, todas las detecciones como *phishing*. La URL tiene 16/93, y la comunidad la etiqueta como Lazarus.
5. **Interacción** (equipo de Ellen): Browser History tiene una sola visita a la URL. Network Action muestra una conexión a `152.89.61[.]96` en el mismo segundo.
6. **Ejecución**: `curl.exe` con padre `explorer.exe` significa que no lo lanzó un script ni un servicio, sino una acción del usuario en su sesión, por ejemplo un comando pegado en *Ejecutar*. Es compatible con la técnica de "copia y pega este comando" de estas campañas, pero no hay evidencia directa del comando.
7. **Extracción**: PowerShell descomprime `nvidiaupdate.zip`. Contenido: `MiniCtaDriver.sys`, `.inf` y `.cat` (fechados en 2021) como señuelo de controlador, y `gobatch.bat` y `update.vbs` (2024). Los dos scripts usan valores de ejemplo (`example.com`, `$BASE_URL`) y descargan un `.run` de Linux, así que en este escenario no hacen nada dañino.
8. **Ruido descartado**: `amazon-ssm-agent`, `sdiagnhost.exe` con `TS_WERQueue.ps1` (diagnóstico de Windows Error Reporting), `silcollector.cmd` (Software Inventory Logging), el descompresor de Chrome y un `project.zip` de 2024 en Descargas.
9. **Respuesta**: equipo contenido.

## IOCs
| Tipo | Valor (defangeado) | Fuente | Veredicto |
|---|---|---|---|
| Remitente | `trevorgreer9312@gmail[.]com` | Alerta, Email Security | Malicioso (cuenta del atacante) |
| IP | `152.89.61[.]96` | Exchange, Network Action, VirusTotal | Malicioso: entrega el correo y recibe la conexión del equipo al abrir la URL |
| URL | `hxxps://blockchainjobhub[.]com/invite/E3fM8yF7` | Email Security, Browser History | Malicioso (16/93, comunidad: Lazarus) |
| Dominio | `blockchainjobhub[.]com` | Email Security, Browser History | Malicioso |
| IP | `91.231.86[.]6` | VirusTotal (resolución del dominio) | Infraestructura asociada, no observada en los logs del caso |
| Archivo | `nvidiaupdate.zip` → `C:\Users\LetsDefend\nvidiadrive\` | Terminal History, transcripción | Señuelo descargado tras la visita; sin hash |

**No incluidos como IOC verificados:** `3.5.131[.]199` (rango compartido de AWS S3: bloquearlo afectaría servicios legítimos), y `v-sys.org` y el bucket `files-ld`, que solo aparecen en un comentario de VirusTotal y no en la evidencia del caso.

## Mapeo MITRE ATT&CK
| Táctica | Técnica | Evidencia en el caso |
|---|---|---|
| Resource Development | T1585.002 Establish Accounts: Email Accounts | Cuenta de Gmail creada para la campaña |
| Initial Access | T1566.002 Spearphishing Link | Correo con botón que oculta la URL |
| Execution | T1204.001 User Execution: Malicious Link | Ellen abrió la URL |
| Command and Control | T1105 Ingress Tool Transfer | `curl.exe` y conexión a S3 antes de que aparezca el ZIP (inferido) |
| Execution | T1059.001 PowerShell | `Expand-Archive` del ZIP |
| Defense Evasion | T1036 Masquerading | ZIP y archivos que se hacen pasar por un controlador de NVIDIA |

**Comparación con el mapeo oficial de LetsDefend:** T1598.002, T1566, T1059, T1059.001, T1204.001, T1105. Coincidimos en el phishing con enlace, la ejecución por el usuario, PowerShell y la descarga. LetsDefend incluye T1598.002 (*Spearphishing Attachment* para obtener información), pero el correo no traía adjuntos. Agregué T1585.002 por la cuenta de Gmail del atacante y T1036 por el señuelo de NVIDIA.

## Lección aprendida
Respondí que el encabezado mostraba suplantación (*spoofing*) y fallé esa pregunta del playbook (89 %). Suplantación es cuando el *From* muestra una dirección que el remitente no controla, y se nota porque el *Return-Path* o la autenticación (SPF, DKIM) apuntan a otro lado. Aquí *Return-Path* y *From* coincidían: el atacante usó su propia cuenta de Gmail. Que un remitente sea malicioso no significa que esté suplantado.

## Mi aporte documentado
- **Reconstruí la cadena en el endpoint**: visita, conexión, `curl` y extracción del ZIP, con 4 minutos entre la visita y la descarga.
- **Interpreté el proceso padre**: `explorer.exe` como padre de `curl.exe` indica una ejecución iniciada por el usuario, no automática.
- **Revisé el contenido del ZIP** con `Get-ChildItem` y `Get-Content`, y concluí que los scripts son inertes en lugar de suponer un payload.
- **Separé la evidencia del contexto**: los dominios y buckets que solo menciona la comunidad de VirusTotal no figuran como IOC verificados.
- **Descarté el ruido del sistema**: SSM Agent, diagnóstico de WER, Software Inventory Logging y archivos antiguos de Descargas.

## Recomendaciones / detección
- Eliminar el correo del buzón de Ellen si sigue ahí, y bloquear el remitente, `152.89.61.96` y `blockchainjobhub.com` en el gateway de correo, el proxy y el DNS.
- Revisar el equipo de Ellen antes de liberarlo, eliminar `nvidiaupdate.zip` y `nvidiadrive\`, y restablecer las credenciales usadas en esa sesión.
- Detección: `curl.exe`, `powershell.exe` o `mshta.exe` con padre `explorer.exe` y argumentos que contienen una URL externa.
- Detección: `Expand-Archive` sobre archivos con nombres de controladores o actualizaciones descargados fuera de los canales oficiales.
- Concienciación: las empresas no envían evaluaciones técnicas desde cuentas de Gmail ni piden ejecutar comandos o instalar controladores para una entrevista.

## Decisiones de respuesta
1. **¿El correo trae URL o adjunto?** URL, oculta tras el botón *Continue*.
2. **¿Es maliciosa?** Sí: reputación (16/93, comunidad Lazarus), señuelo de oferta falsa y actividad en el equipo después de la visita.
3. **¿Se entregó?** Sí: Device Action Allowed y entrega SMTP en el log de Exchange.
4. **¿Alguien abrió la URL?** Sí: Browser History y conexión del equipo de Ellen, seguidas de la descarga y extracción del ZIP.
5. **¿Hubo suplantación del remitente?** No: *Return-Path* y *From* coinciden (mi respuesta en el playbook fue incorrecta).
6. **¿Qué se hizo?** Se contuvo el equipo de Ellen.

## Resultado y alcance
- Clasificación final: **True Positive** · cerrada el 2026-12-15.
- Una destinataria y un equipo afectados; equipo contenido.
- Laboratorio de entrenamiento con datos simulados; sin sistemas reales ni de terceros.

## Evidencia
Extractos saneados en [evidencia.md](evidencia.md). Las capturas originales se conservan fuera del repositorio.
