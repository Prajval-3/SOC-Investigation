# Selected investigation evidence

The screenshots below are selected from the user's Splunk lab work and support the report. They show training-environment telemetry, not a production incident.

| File | Evidence represented | Interpretation |
|---|---|---|
| `01-sysmon-file-creation-event.png` | Sysmon Event ID 11 and target filename | File creation observed; not proof of encryption |
| `02-file-hash-investigation.png` | Splunk event with hash fields | Hash pivot; validate the file-to-hash relationship |
| `03-sysmon-remote-thread-powershell.png` | Sysmon Event ID 8, PowerShell source | Remote-thread event requiring process-context review |
| `04-sysmon-remote-thread-lsass.png` | Sysmon Event ID 8, LSASS target | High-priority investigation lead; not proof of injection |
| `05-iis-exchange-request-analysis.png` | IIS requests involving Exchange paths | Web-request lead; not proof of successful exploitation |
| `06-process-activity-overview.png` | Process-image activity overview | Context for endpoint process review |
| `07-splunk-windows-telemetry-sources.png` | Available Windows and Sysmon sources | Shows telemetry categories available for searching |

## Handling notes

- The original screenshot containing a plaintext password is excluded.
- Screenshots that expose TryHackMe question/answer content are excluded.
- Screenshots are not presented as proof of a real-world compromise.
- Keep original source images privately; only publish copies that have been checked for credentials, tokens, personal details, private lab identifiers, and room-answer content.
