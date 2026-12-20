# Selected investigation evidence

Selected screenshots from the original Splunk lab work support the investigation report. This is a controlled TryHackMe training exercise.

| Screenshot | What it demonstrates |
|---|---|
| 01-sysmon-file-creation-event.png | Sysmon Event ID 11 file-creation telemetry and target filename field. |
| 02-file-hash-investigation.png | Splunk hash pivot and hash fields in an event. |
| 03-sysmon-remote-thread-powershell.png | Sysmon Event ID 8 with PowerShell as the source process. |
| 04-sysmon-remote-thread-lsass.png | Sysmon Event ID 8 with LSASS as the target process; this requires contextual validation and does not prove malicious injection by itself. |
| 05-iis-exchange-request-analysis.png | IIS requests involving Exchange OWA/ECP paths; an investigation lead, not proof of exploitation. |
| 06-process-activity-overview.png | Process-image distribution in Windows Sysmon telemetry. |
| 07-splunk-windows-telemetry-sources.png | Overview of Windows Security, System, Sysmon and IIS data sources. |

Credentials and the screenshot containing a plaintext password are intentionally excluded. TryHackMe question/answer pages are also excluded.