# Evidencia saneada: LetsDefend SOC326

Extractos transcritos de la plataforma LetsDefend el 11 de diciembre de 2026. Son datos simulados del entorno de entrenamiento. Dominios, URLs e IPs maliciosas están defangeados. Las horas se conservan tal como las mostraba cada fuente; la [normalización a la hora del endpoint](README.md#normalización-horaria) está en el informe.

| Criterio | Fuente | Resultado | Evidencia o límite |
| --- | --- | --- | --- |
| Preparación del dominio | Alerta CTI | Verificado | Cambio de MX en `letsdefwnd[.]io`. |
| Correo de phishing entregado | Email Security, Log Management (Exchange) | Verificado | Action: Allowed. SMTP desde `45.33.23[.]183`. |
| Origen externo del correo | Log Management (Exchange) | Verificado | `45.33.23[.]183:32452 → 172.16.20.3:25`. |
| Interacción del usuario | Proxy, Browser History | Verificado | Conexión permitida de `chrome.exe` a `hxxps://letsdefwnd[.]io`; el navegador registra `hxxp://www.letsdefwnd[.]io/` en el mismo segundo normalizado. |
| Alcance | Email Security, Log Management | Verificado | Solo Mateo. |
| Envío de credenciales | Proxy, Browser History | No verificado | Una sola visita a la página de inicio; sin registros del contenido. |

## Alerta

```text
EventID: 304 · Rule: SOC326 - Impersonating Domain MX Record Change Detected
Event Time: 2024-09-17T12:05:00+03:00 · Severity: Medium · Type: ThreatIntel
Domain: letsdefwnd[.]io · Mx_record: mail.mailerhost[.]net
Source Address: no-reply@cti-report.io · Destination Address: soc@letsdefend.io
Device Action: Allowed
Trigger Reason: The MX record of a suspicious domain was changed, suggesting potential phishing activity.
```

## Correo (Email Security)

```text
From:      voucher@letsdefwnd[.]io
To:        mateo@letsdefend.io
Subject:   Congratulations! You've Won a Voucher
Sender IP: 172.16.20.3   (servidor Exchange interno, no el origen)
Date:      2024-09-18 02:00:00   (equivale a 08:00 en hora del endpoint)
Action:    Allowed

Fragmento del cuerpo:
Dear Mateo, We are pleased to inform you that you are eligible for an exclusive voucher.
[Claim Your Voucher]
Offer valid for a limited time.
If the button doesn't work, copy and paste the following URL into your browser:
hxxp://letsdefwnd[.]io/
© 2024 LetsDefend. All rights reserved.
```

## Log Management

```text
type=Exchange  src=45.33.23[.]183:32452   dst=172.16.20.3:25    time=2024-09-18 02:00:00
               sender=voucher@letsdefwnd[.]io  recipient=mateo@letsdefend.io
type=Proxy     src=172.16.17.162:34234    dst=45.33.23[.]183:443 time=2024-09-18 07:32:13
               url=hxxps://letsdefwnd[.]io  user=Mateo  process=chrome.exe  action=Allowed
```

## Endpoint Security: equipo de Mateo (172.16.17.162)

```text
Browser History
2024-09-18 13:32:13  hxxp://www.letsdefwnd[.]io/   (única visita al dominio)

Processes
Sep 18 2024 01:32:51  PID 7228  TrustedInstaller.exe  parent: services.exe  user: NT AUTHORITY\SYSTEM
                      target: C:\Windows\winsxs\amd64_microsoft-windows-servicingstack_...\TiWorker.exe -Embedding
                      (Windows Update; 12 h antes del clic)

Containment: activado
```

## Reputación (consulta 2026-12-11)

```text
AbuseIPDB   45.33.23.183  0 % (Low Risk) · 85 reports, 21 reporters, latest 6 months ago
                          Linode · AS63949 · US (Richardson, Texas) · Data Center/Web Hosting
VirusTotal  45.33.23.183  3/92 · community score -7 · AS63949 Akamai Connected Cloud
```
