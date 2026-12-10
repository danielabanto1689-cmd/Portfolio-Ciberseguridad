# Evidencia saneada: LetsDefend SOC344

Extractos transcritos de la plataforma LetsDefend el 10 de diciembre de 2026. Son datos simulados del entorno de entrenamiento. Las horas se conservan tal como las mostraba cada fuente; la [normalización](README.md#normalización-horaria) está en el informe.

| Criterio | Fuente | Resultado | Evidencia o límite |
| --- | --- | --- | --- |
| Acceso inicial por RDP | Log Management | Verificado | 4625 y 4624 Logon Type 10 desde `212.8.243[.]56` hacia `172.16.20.69:3389`. |
| Ejecución anómala de PowerShell | Processes | Verificado | Padre `RuntimeBroker.exe`, usuario `EC2AMAZ-ILGVOIN\LetsDefend`. La relación con la cuenta del 4624 está pendiente de confirmar en el Raw Log. |
| Descarga de la herramienta | Network Action, whois RIPE | Verificado | `185.199.111.133` (GitHub) a las 13:01:30. |
| Suspensión del EDR | Processes | Verificado | `WerFaultSecure.exe /h /pid 6080` lanzado por EDR-Freeze. |
| Alcance | Log Management, Endpoint Security | Verificado | Solo `WS-Prod-02`. |
| Actividad durante la suspensión | Processes, Network Action | No verificado | Sin evidencia de T1489 ni de otras acciones en esos 10 s. |

## Alerta

```text
EventID: 322 · Rule: SOC344 - EDR Tampering Attempt via EDR-Freeze
Event Time: 2025-09-26T17:26:44+03:00 · Severity: High · Type: Malware
Hostname: WS-Prod-02 · IP: 172.16.20.69
SHA256: 970c7834e58b6ef22473875167a333dbb33bf7b667d1cb814829f68579cd85f7
Command Line: "C:\Users\LetsDefend\Downloads\EDR-Freeze_1.0.exe" 6080 10000
Parent Process: powershell.exe · Device Action: Allowed
```

## Host

```text
Hostname: WS-Prod-02 · IP: 172.16.20.69 · OS: Windows Server 2019 64-bit · Server
Domain: LetsDefend · Primary User: LetsDefend · Last Login: 2025-09-25 19:05:00
```

## Log Management

```text
Source Address contains "212.8.243.56" → 5 events
2025-09-26 06:59:54  212.8.243[.]56 → 172.16.20.69:3389  EventID 4625  Username: admin
2025-09-26 07:00:02  212.8.243[.]56 → 172.16.20.69:3389  EventID 4625  (contraseña rechazada)
2025-09-26 07:00:08  212.8.243[.]56 → 172.16.20.69:3389  EventID 4624  Logon Type 10 (RemoteInteractive)  Username: LetsDefendsuc (vista resumida; Raw Log pendiente)
Raw Log contains "172.31.1.157" → 0 events
```

## Endpoint Security: WS-Prod-02

```text
Processes
Sep 26 2025 13:03:28  PID 8     powershell.exe      parent: RuntimeBroker.exe
                      user: EC2AMAZ-ILGVOIN\LetsDefend
                      target cmd: "C:\Users\LetsDefend\Downloads\EDR-Freeze_1.0.exe" 6080 10000
Sep 26 2025 13:03:28  PID 1684  EDR-Freeze_1.0.exe  parent: powershell.exe
                      SHA256: 970c7834...cd85f7
                      target cmd: C:\Windows\System32\WerFaultSecure.exe /h /pid 6080 /tid 6076 /encfile 236 /cancel 300 /type 268310
Sep 26 2025 13:03:28  PID 996   services.exe → "C:\Program Files\Amazon\SSM\amazon-ssm-agent.exe" (NT AUTHORITY\SYSTEM)
Sep 26 2025 13:04:17  PID 996   services.exe → "C:\Program Files\Amazon\SSM\amazon-ssm-agent.exe" (NT AUTHORITY\SYSTEM)
powershell.exe: 10 ejecuciones entre 13:01:30 y 13:03:28

Búsqueda "EDR-Freeze" → solo WS-Prod-02 (172.16.20.69)

Network Action
12:59:39  172.31.1.157     (VPC interna AWS)
13:00:17  23.221.245.214   (Akamai)
13:01:02  169.254.169.254  (AWS IMDS)
13:01:30  185.199.111.133  (GitHub)
13:02:14  127.0.0.1        (loopback)
13:02:33  23.78.9.173      (Akamai)
13:03:29  169.254.169.254  (AWS IMDS)

Containment: activado
```

## Reputación (consulta 2026-12-10)

```text
AbuseIPDB   212.8.243.56     31 % (Elevated) · 17 reports · WorldStream B.V. · AS49981 · NL · Data Center/Web Hosting
VirusTotal  212.8.243.56     1/92 (GreyNoise: Malicious; alphaMountain.ai: Suspicious) · tag: vpn
VirusTotal  970c7834...cd85f7  pendiente de consultar (no se registró la cifra)
whois RIPE  185.199.111.133  inetnum 185.199.108.0 - 185.199.111.255 · US-GITHUB-20170413 · GitHub, Inc. · AS36459
```
