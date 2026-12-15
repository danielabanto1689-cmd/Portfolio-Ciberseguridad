# Portfolio de Ciberseguridad · Daniel Abanto

Documentación de mis laboratorios de ciberseguridad: análisis de exposición, controles de autenticación y límites de confianza, con enfoque en detección, análisis y respuesta para operaciones SOC.

Cada caso presenta el objetivo, el método, los resultados documentados, su interpretación y los aprendizajes. Los ejercicios se realizaron en un entorno de laboratorio autorizado o en plataformas de entrenamiento con datos simulados; no representan incidentes de clientes ni experiencia laboral.

## Laboratorios documentados

| Laboratorio | Enfoque | Resultado y alcance |
| --- | --- | --- |
| [LetsDefend SOC326: typosquat con cambio de MX y phishing](laboratorios/letsdefend-soc326-typosquat-mx/README.md) | Triaje de una alerta de inteligencia de amenazas en LetsDefend: dominio, correo, proxy y endpoint | Verdadero positivo: el typosquat `letsdefwnd[.]io` envió un phishing de "voucher" que el usuario abrió; la misma IP entregó el correo y aloja la web. Correo eliminado y equipo contenido. El envío de credenciales no se pudo confirmar ni descartar. |
| [LetsDefend SOC344: manipulación del EDR con EDR-Freeze](laboratorios/letsdefend-soc344-edr-freeze/README.md) | Respuesta a incidente en la plataforma de entrenamiento LetsDefend: logons RDP, cadena de procesos, red y alcance | Verdadero positivo: acceso por RDP expuesto, PowerShell con padre anómalo y EDR-Freeze suspendiendo Microsoft Defender mediante `WerFaultSecure.exe`. Equipo contenido; alcance de un solo host. Lo ocurrido durante los 10 s de suspensión no se verificó. |
| [LetsDefend SOC336: RTF que explota Windows OLE (CVE-2025-21298)](laboratorios/letsdefend-soc336-ole-rtf-cve-2025-21298/README.md) | Triaje de una alerta crítica de malware en LetsDefend: correo, reputación, proxy y cadena de procesos | Verdadero positivo: Outlook lanzó `cmd.exe` y `regsvr32.exe` descargó y ejecutó `shell.sct` desde la IP que envió el correo (Squiblydoo). Correo eliminado y equipo contenido. La actividad posterior del payload no se verificó. |
| [LetsDefend SOC337: falsa oferta de empleo atribuida a Lazarus](laboratorios/letsdefend-soc337-lazarus-oferta-falsa/README.md) | Respuesta a incidente en LetsDefend: correo, cabeceras, reputación, navegador, procesos y PowerShell | Verdadero positivo: la usuaria abrió el enlace de una oferta falsa; después `curl.exe`, lanzado desde `explorer.exe`, y PowerShell extrajo un ZIP disfrazado de controlador de NVIDIA. Equipo contenido. La descarga desde S3 es una inferencia y no se observó un payload final. |
| [LetsDefend SOC338: Lumma Stealer vía ClickFix](laboratorios/letsdefend-soc338-lumma-clickfix/README.md) | Triaje de una alerta crítica de phishing en la plataforma de entrenamiento LetsDefend: correo, reputación, endpoint y logs | Verdadero positivo: el usuario ejecutó un comando ClickFix, `mshta.exe` descargó el payload con permiso del firewall y el equipo se contuvo. La actividad posterior del payload no se verificó. |
| [Triaje SOC de intentos de acceso SSH](laboratorios/ssh-triaje-local/README.md) | Registros reales de OpenSSH en un laboratorio local, triaje del caso prioritario y regla de detección | La ráfaga de cinco fallos seguida de un acceso se abrió como P2 y se clasificó como verdadero positivo benigno. Durante el montaje se detectó y corrigió que `DisableForwarding` no bloqueaba el reenvío de agente. |
| [Grafana: exposición de métricas y retest](laboratorios/grafana.md) | Acceso HTTP sin sesión y comprobación posterior | `/metrics` pasó de HTTP 200 a 404 desde el origen de prueba. No se verificó el mecanismo interno de la corrección. |
| [OpenSearch Dashboards: autenticación y superficie HTTP](laboratorios/opensearch.md) | Rutas privadas, estadísticas públicas y cabeceras | Las rutas privadas comprobadas exigieron autenticación mediante 401/302; se documentaron excepciones públicas y oportunidades de endurecimiento. |
| [Wazuh: enrolamiento de agentes y límites de confianza](laboratorios/wazuh.md) | Registro, comunicación y política de admisión | Se documentó entrega de material de enrolamiento y comunicación de una identidad. La política de admisión y la recepción de eventos en el manager siguen pendientes de validar. |

## Herramientas y prácticas

- Grafana, OpenSearch Dashboards y Wazuh como tecnologías evaluadas.
- LetsDefend (Email Security, Log Management, Endpoint Security, Threat Intel), VirusTotal y MITRE ATT&CK en el triaje de alertas.
- Kali Linux, curl y Nmap como herramientas descritas en los informes.
- Comparación de respuestas HTTP, revisión de autenticación y análisis de evidencia documental.
- Distinción entre exposición potencial, impacto confirmado y verificaciones pendientes.

## Evidencia y limitaciones

Los informes publicados son versiones saneadas de la documentación aportada por el operador del laboratorio. **En Grafana, OpenSearch y Wazuh, los archivos originales de las pruebas —capturas, respuestas HTTP, logs y anexos de Kali— no están adjuntos a este repositorio.** Los laboratorios SSH y LetsDefend (SOC326, SOC336, SOC337, SOC338 y SOC344) sí incluyen extractos saneados de sus registros.

Los resultados se presentan como evidencia documental; no se repitieron las pruebas para preparar esta publicación. La ausencia de un hallazgo en las solicitudes examinadas no acredita la seguridad de todo el sistema. El enrolamiento de un agente no demuestra por sí solo recepción ni indexación de eventos, ni una vulnerabilidad del producto.

## Privacidad y uso responsable

Se omiten direcciones, hosts internos, topología concreta, identidades de agentes, rutas personales y material de acceso. No se publican claves, cookies, cuerpos de métricas ni originales privados.

Los ejemplos solo deben utilizarse en sistemas propios o con autorización expresa. El ejemplo de Grafana usa un dominio reservado `.invalid`; no apunta al entorno del ejercicio. El informe Wazuh no incluye comandos de alta porque crearían nuevas identidades.

## Organización

```text
laboratorios/
├── letsdefend-soc326-typosquat-mx/
├── letsdefend-soc336-ole-rtf-cve-2025-21298/
├── letsdefend-soc337-lazarus-oferta-falsa/
├── letsdefend-soc338-lumma-clickfix/
├── letsdefend-soc344-edr-freeze/
├── ssh-triaje-local/
├── grafana.md
├── opensearch.md
└── wazuh.md
```

Este repositorio reúne el material técnico de los laboratorios. El código de la página web del portfolio se mantiene por separado.

## Próximos pasos

- Incorporar anexos originales únicamente después de revisar su privacidad y procedencia.
- Ampliar cada caso con las verificaciones pendientes indicadas en su informe.
- Añadir nuevos laboratorios cuando cuenten con documentación propia y resultados comprobables.
