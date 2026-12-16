# Evidencia saneada: LetsDefend SOC337

Extractos transcritos de la plataforma LetsDefend el 15 de diciembre de 2026. Son datos simulados del entorno de entrenamiento. Dominios, URLs e IPs maliciosas están defangeados. Las horas se conservan tal como las mostraba cada fuente; la [normalización a +03:00](README.md#normalización-horaria) está en el informe.

| Criterio | Fuente | Resultado | Evidencia o límite |
| --- | --- | --- | --- |
| Correo malicioso entregado | Alerta, Email Security, Exchange | Verificado | Allowed; SMTP desde `152.89.61[.]96`. |
| Suplantación del remitente | Playbook | Descartado | *Return-Path* = *From*; cuenta propia del atacante. |
| Visita a la URL | Browser History, Network Action | Verificado | 00:21:35, con conexión a `152.89.61[.]96` en el mismo segundo. |
| Descarga del ZIP | Processes, Network Action | Inferido | `curl.exe` y conexión a AWS S3 justo antes de que aparezca el ZIP; sin URL ni línea de comandos. |
| Extracción del ZIP | Terminal History, transcripción | Verificado | `Expand-Archive` con `$?` True. |
| Payload final | Contenido del ZIP | No observado | Scripts con valores de ejemplo y un `.run` de Linux. |

## Alerta

```text
EventID: 315 · Rule: SOC337 - Lazarus Phishing Campaign Detected (APT38)
Event Time: 2025-03-06T07:15:00+03:00 · Severity: High · Type: APT Group · Role: Incident Responder
SMTP Address: 152.89.61[.]96 · Device Action: Allowed
E-mail Subject: Invitation: Coinbase Crypto Trader Hiring Assessment
Source Address: trevorgreer9312@gmail[.]com · Destination Address: Ellen@letsdefend.io
MITRE (oficial): T1598.002, T1566, T1059, T1059.001, T1204.001, T1105
```

## Correo (Email Security), extracto

```text
Hello Ellen, Welcome to Coinbase Crypto Trader Hiring Assessment
Test Duration: 20 mins · No. of Questions: 3 questions
Key Requirements: Minimum 3 years of experience in cryptocurrency trading ... DeFi ... ERC-20 tokens ...
[Continue] → hxxps://blockchainjobhub[.]com/invite/E3fM8yF7
```

## Endpoint Security: Ellen (172.16.17.214, EC2AMAZ-ILGVOIN)

```text
Browser History
2025-03-07 00:21:35  hxxps://blockchainjobhub[.]com/invite/E3fM8yF7   (única entrada)

Network Action (extracto)
Mar 7 2025 00:21:25  142.250.191.138
Mar 7 2025 00:21:32  169.254.169.250
Mar 7 2025 00:21:35  152.89.61[.]96
Mar 7 2025 00:21:37  142.250.190.74
Mar 7 2025 00:21:57  169.254.169.254
Mar 7 2025 00:25     3.5.131[.]199   (rango de AWS S3)

Processes
Mar 7 2025 00:25:05  PID 5124  curl.exe  Image: C:\Windows\System32\curl.exe
                     Parent: C:\Windows\explorer.exe  User: EC2AMAZ-ILGVOIN\LetsDefend
                     (la línea de comandos de destino muestra conhost.exe 0xffffffff -ForceV1, no los argumentos de curl)

Terminal History (7 ejecuciones, 00:25:27 a 00:25:42)
"C:\Windows\system32\WindowsPowerShell\v1.0\PowerShell.exe" -Command "Expand-Archive -Force
 -Path 'C:\Users\LetsDefend\nvidiaupdate.zip' -DestinationPath 'C:\Users\LetsDefend\nvidiadrive'"
Ruido del sistema anterior: 00:19:38–00:19:47 silcollector.cmd y reg.exe query ...softwareinventorylogging
```

## Transcripción de PowerShell (extracto)

```text
Start time: 20250307002538 · Username: EC2AMAZ-ILGVOIN\LetsDefend · Process ID: 3592
PS>Expand-Archive -Force -Path 'C:\Users\LetsDefend\nvidiaupdate.zip' -DestinationPath 'C:\Users\LetsDefend\nvidiadrive'
PS>$global:?
True
End time: 20250307002542

Start time: 20250307002831 · Host Application: C:\Windows\System32\sdiagnhost.exe -Embedding
TS_WERQueue.ps1, TS_DiagnosticHistory.ps1   (diagnóstico de Windows, descartado)
```

## Contenido de nvidiadrive

```text
10/31/2024   9:25 AM     570  gobatch.bat
10/26/2021   8:14 PM   24372  minictadriver.cat
10/26/2021   7:38 PM    4384  MiniCtaDriver.inf
10/26/2021   8:14 PM   28160  MiniCtaDriver.sys
10/31/2024  10:32 AM    1410  update.vbs

gobatch.bat: ejecuta nvidia-smi, pregunta Y/N y llama a
  curl -fSsl -O $BASE_URL/$DRIVER_VERSION/NVIDIA-Linux-x86_64-$DRIVER_VERSION.run
update.vbs: misma lógica con baseUrl = "http://example.com/path/to/drivers" y driverVersion = "x.xx.x"
```

## Reputación (consulta 2026-12-15)

```text
VirusTotal  152.89.61.96   4/92 (BitDefender, G-Data, Gridinsoft, SOCRadar: Phishing) · community -2
                           AS30860 Virtual Systems LLC · UA
VirusTotal  URL blockchainjobhub.com/invite/E3fM8yF7   16/93 · comunidad: #Lazarus · resuelve a 91.231.86[.]6
Comentario de la comunidad (no verificado en el caso): menciona v-sys.org y un bucket S3 "files-ld" como C2.
```
