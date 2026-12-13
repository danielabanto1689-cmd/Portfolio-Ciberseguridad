# Triaje SOC: dominio typosquat con cambio de MX y phishing (LetsDefend SOC326)

> Plataforma: LetsDefend (entorno de entrenamiento, datos simulados) · Rol: Security Analyst
> Alerta: SOC326 – Impersonating Domain MX Record Change Detected · EventID 304 · Severidad: Medium · Tipo: ThreatIntel · Dificultad: Medium
> Fecha de la alerta: 2024-09-17 12:05 (+03:00) · Fecha de mi análisis: 2026-12-11

## Resumen
Un feed de inteligencia de amenazas avisó que el dominio `letsdefwnd[.]io`, un typosquat de `letsdefend.io`, había configurado un registro MX. La alerta solo indicaba preparación; la investigación confirmó que la campaña pasó a la acción. Al día siguiente, `voucher@letsdefwnd[.]io` envió a Mateo un correo de "voucher ganado" que el gateway dejó pasar, y cinco horas y media después Mateo abrió el enlace desde su equipo. El mismo servidor (`45.33.23[.]183`) entregó el correo y aloja la web. Clasificación: **True Positive**. Correo eliminado y equipo contenido.

## Resultados

| Etiqueta | Detalle |
|---|---|
| **Hallazgo** | Typosquat `letsdefwnd[.]io` (la `e` cambiada por la `w`, tecla contigua) con MX `mail.mailerhost[.]net`, reportado por el feed CTI. |
| **Verificado** | Correo de phishing entregado a `mateo@letsdefend.io` desde `45.33.23[.]183` (log de Exchange, puerto 25). Mateo (`172.16.17.162`, `chrome.exe`) abrió el dominio con permiso del proxy (`hxxps://letsdefwnd[.]io`); el Browser History registra en el mismo segundo, ya normalizado, `hxxp://www.letsdefwnd[.]io/`. Solo Mateo recibió el correo. |
| **Límite** | Hubo una sola visita a la página de inicio, sin navegación, descargas ni procesos posteriores. Los logs disponibles no permiten confirmar ni descartar que Mateo haya introducido credenciales. |

## Normalización horaria
Email Security y Log Management muestran las horas 6 h por detrás del endpoint, igual que en SOC338. Prueba en este caso: el proxy registra la visita a las 07:32:13 y el Browser History del equipo de Mateo a las 13:32:13, el mismo segundo con 6 h exactas de diferencia. Las URL no son idénticas: el proxy guarda `hxxps://letsdefwnd[.]io` y el navegador `hxxp://www.letsdefwnd[.]io/`. Las trato como la misma visita porque coinciden el equipo, el dominio y el segundo, y cada registro contiene una sola visita al dominio. **Toda la línea de tiempo está en hora del endpoint.** La alerta trae su propia zona (+03:00); este caso no permite comprobar que el endpoint use esa misma zona.

## Línea de tiempo (hora del endpoint)
| Hora | Fuente | Evento |
|---|---|---|
| 2024-09-17 12:05 (+03:00, hora de la alerta) | Alerta (feed CTI) | Cambio de MX en `letsdefwnd[.]io` → `mail.mailerhost[.]net` |
| 2024-09-18 08:00:00 | Email Security, Exchange | Correo `voucher@letsdefwnd[.]io` → `mateo@letsdefend.io`, SMTP `45.33.23[.]183:32452 → 172.16.20.3:25`, Allowed |
| 13:32:13 | Proxy, Browser History | Mateo (`172.16.17.162`, `chrome.exe`) abre el dominio: proxy `hxxps://letsdefwnd[.]io` (`45.33.23[.]183:443`), Allowed; navegador `hxxp://www.letsdefwnd[.]io/` |
| — | Email Security, Endpoint Security | Correo eliminado · equipo contenido |

## Investigación paso a paso
1. **Alerta**: origen `no-reply@cti-report.io` → `soc@letsdefend.io`. Es un aviso de un feed de inteligencia, no el ataque. Un MX permite que el dominio falso **reciba** correo, por ejemplo las respuestas de víctimas.
2. **Correo** (Email Security): búsqueda por el dominio remitente con fecha posterior a la alerta. Un único correo: asunto *"Congratulations! You've Won a Voucher"*, botón "Claim Your Voucher" y URL `hxxp://letsdefwnd[.]io/`. Señales: premio como gancho, oferta por tiempo limitado, dominio typosquat, enlace HTTP y pie que suplanta a LetsDefend.
3. **Origen real**: el campo Sender IP de Email Security (`172.16.20.3`) es el servidor Exchange interno. El log de Exchange en Log Management muestra la IP externa: `45.33.23[.]183`.
4. **Interacción** (Log Management): la búsqueda de `letsdefwnd` devuelve la conexión de proxy de Mateo hacia la misma IP con la URL del dominio, Device Action Allowed. La URL del correo y la del Browser History son HTTP (la del navegador con `www`), y la conexión del proxy fue HTTPS (443) sin `www`. Es compatible con una redirección del sitio, que estos logs no permiten confirmar.
5. **Equipo de Mateo** (Endpoint Security): Browser History con una sola visita. El único proceso destacado, `TiWorker.exe` (padre `TrustedInstaller.exe` → `services.exe`, SYSTEM, `C:\Windows\winsxs`), es Windows Update y se ejecutó 12 h antes del clic.
6. **Alcance**: el dominio solo aparece en el correo a Mateo y en su conexión.
7. **Respuesta**: correo eliminado del buzón y equipo `172.16.17.162` contenido.

## IOCs
| Tipo | Valor (defangeado) | Fuente | Veredicto |
|---|---|---|---|
| Dominio | `letsdefwnd[.]io` | Alerta CTI, Email Security, Proxy | Malicioso (typosquat con phishing activo) |
| Remitente | `voucher@letsdefwnd[.]io` | Email Security | Malicioso |
| URL | `hxxps://letsdefwnd[.]io` | Proxy | Malicioso |
| URL | `hxxp://www.letsdefwnd[.]io/` | Browser History | Malicioso (misma visita, ver Normalización horaria) |
| IP | `45.33.23[.]183` | Exchange, Proxy | Infraestructura del atacante: envía el correo y aloja la web |

**Reputación vs. contexto.** `45.33.23.183` (Linode / Akamai Connected Cloud, AS63949, EE. UU.): AbuseIPDB 0 % hoy, pero con 85 reportes históricos de 21 fuentes; VirusTotal 3/92 y puntuación de comunidad -7. Consulta del 2026-12-11. El dominio se clasificó como malicioso por el contexto, no por un puntaje.

**Descartado como IOC:** `mail.mailerhost[.]net`, el servidor MX, porque es un servicio de correo de terceros que el atacante usa y no es malicioso por sí mismo. Tampoco las IP internas.

## Mapeo MITRE ATT&CK
| Táctica | Técnica | Evidencia en el caso |
|---|---|---|
| Resource Development | T1583.001 Acquire Infrastructure: Domains | Registro del typosquat y configuración del MX |
| Initial Access | T1566.002 Spearphishing Link | Correo con enlace a `letsdefwnd[.]io` |
| Defense Evasion | T1656 Impersonation | Remitente, dominio y pie que suplantan a LetsDefend |
| Execution | T1204.001 User Execution: Malicious Link | Mateo abrió la URL |

**Comparación con el mapeo oficial de LetsDefend:** T1598.003, T1566, T1656. Coincidimos en el phishing con enlace y la suplantación. LetsDefend usa T1598.003 (*Spearphishing Link* para obtener información), compatible con un posible robo de credenciales que no pude confirmar. Agregué T1583.001, que es justo lo que detectó la alerta, y T1204.001, observada en el proxy.

## Mi aporte documentado
- **Pasé de una alerta de preparación a un incidente confirmado**: busqué actividad posterior a la alerta en vez de cerrarla como solo informativa.
- **Encontré el origen real del correo**: distinguí el Exchange interno de la IP externa y lo correlacioné con el log SMTP.
- **Vinculé correo y web con la misma IP**: es infraestructura del atacante, no tráfico casual.
- **Confirmé la zona horaria con el propio caso**: el mismo evento aparece en el proxy y en el Browser History con 6 h exactas de diferencia.
- **Descarté falsos indicios**: `TiWorker.exe` es Windows Update y es anterior al clic, y el MX es un servicio de terceros.

## Recomendaciones / detección
- Cuenta de Mateo: restablecer la contraseña, cerrar las sesiones activas, verificar el MFA y revisar los inicios de sesión posteriores al clic.
- Bloquear `letsdefwnd[.]io` en el gateway de correo (dominio remitente), en el proxy y en el DNS; bloquear `45.33.23[.]183` en el firewall como medida complementaria (es un hosting compartido).
- Vigilar el registro de dominios parecidos a `letsdefend` (typosquats, guiones, otros TLD).
- Detección: correo entrante desde dominios a distancia de edición 1–2 del dominio propio.
- Detección: navegación a dominios recién vistos que coinciden con un remitente de correo reciente.
- Concienciación: ningún premio legítimo llega de un dominio parecido al de la empresa.

## Decisiones de respuesta
Cada decisión del cierre, con la evidencia que la sostiene:

1. **¿El correo trae URL o adjunto?** URL: `hxxp://letsdefwnd[.]io/` en el botón y en el texto. Sin adjuntos.
2. **¿La URL es maliciosa?** Sí: typosquat del dominio propio, MX recién configurado, la misma IP envía el correo y aloja la web, y el gancho suplanta a LetsDefend.
3. **¿Se entregó?** Sí: Action Allowed en Email Security y conexión SMTP en el log de Exchange.
4. **¿Alguien abrió la URL?** Sí: el proxy muestra a Mateo conectándose con `chrome.exe`, con permiso; Browser History lo confirma.
5. **¿Qué se hizo?** Se eliminó el correo del buzón y se contuvo el equipo, porque hubo interacción y no se puede descartar el robo de credenciales.

## Resultado y alcance
- Clasificación final: **True Positive** · cerrada el 2026-12-11.
- Un destinatario y un equipo afectados; correo eliminado y equipo contenido.
- Laboratorio de entrenamiento con datos simulados; sin sistemas reales ni de terceros.

## Evidencia
Extractos saneados en [evidencia.md](evidencia.md). Las capturas originales se conservan fuera del repositorio.
