# Ransomware-Related Activity Investigation with Splunk

**Environment:** TryHackMe training lab  
**SIEM:** Splunk  
**Sources reviewed:** Windows events, Sysmon Operational events and IIS logs

## Executive summary

I reviewed Windows endpoint and IIS telemetry in Splunk to investigate suspicious activity in a controlled lab. The screenshots show file creation, process hashes, remote-thread events and Exchange-related web requests.

**Verdict:** Suspicious activity warrants further investigation, but the available evidence does not confirm ransomware, a complete attack chain or successful Exchange compromise.

**Confidence:** Moderate that the combined telemetry is suspicious; low confidence in malware attribution or a confirmed compromise. The findings below are observations from screenshots, not independently validated raw logs.

## Scope and method

I reviewed the available data sources, searched Sysmon process and file events, inspected hash fields, reviewed remote-thread activity and examined IIS request paths. I did not access a production system or independently execute or reverse-engineer malware.

![Windows and Sysmon telemetry sources visible in Splunk](evidence/07-splunk-windows-telemetry-sources.png)

## Findings

### 1. File creation and unusual process location

A Sysmon Event ID 11 (FileCreate) screenshot shows `C:\\Users\\Administrator\\Documents\\cmd.exe` creating `C:\\Users\\Default\\AppData\\Roaming\\readme.txt`. The displayed UTC timestamp is **8 September 2021, 20:08:34.900**.

![Sysmon Event ID 11 showing the file-creation event](evidence/01-sysmon-file-creation-event.png)

The location of `cmd.exe` is unusual because the Windows command interpreter is normally expected in a system directory such as `C:\\Windows\\System32`. A copy in Documents could be a copied utility or an attempt to make a program look ordinary. The path alone does not prove malware. I would validate its signature, hash, file origin, parent process, command line and surrounding events.

### 2. Hash fields

A Splunk event for the Documents-path `cmd.exe` displayed these values:

- **MD5:** `290C7DFB01E50CEA9E19DA81A781AF2C`
- **SHA-256:** `53B1C1B2F41A7FC300E97D036E57539453FF82001DD3F6ABF07F4896B1F9CA22`
- **IMPHASH:** `23F815785DB238377F4513BE54DBA574`

![Splunk event showing the hash fields](evidence/02-file-hash-investigation.png)

These are values visible in the lab event. I have not independently checked them against threat-intelligence sources or confirmed that they identify a known malicious file.

### 3. Remote-thread activity

The screenshots show Sysmon Event ID 8 (CreateRemoteThread) events. One lists PowerShell as the source and `unsecapp.exe` as the target. Another lists `unsecapp.exe` as the source and `lsass.exe` as the target.

![Sysmon Event ID 8 showing PowerShell as the source process](evidence/03-sysmon-remote-thread-powershell.png)

![Sysmon Event ID 8 showing LSASS as the target process](evidence/04-sysmon-remote-thread-lsass.png)

A process-activity overview is also available for context:

![Splunk process activity overview](evidence/06-process-activity-overview.png)

Remote-thread creation can be relevant to process-injection investigations, but Event ID 8 alone does not prove malicious injection. Process lineage, signatures, user context and surrounding events need review.

### 4. Exchange-related IIS requests

A Splunk field summary shows six request paths in the selected result set:

| Request path | Events |
|---|---:|
| `/ecp/DDI/DDIService.svc/GetList` | 171 |
| `/owa/auth.owa` | 8 |
| `/owa/auth/i3gfPctK1c2x.aspx` | 4 |
| `/ecp/DDI/DDIService.svc/NewObject` | 2 |
| `/ecp/DDI/DDIService.svc/GetObject` | 1 |
| `/owa/lang.owa` | 1 |

![Splunk IIS request analysis showing Exchange-related paths](evidence/05-iis-exchange-request-analysis.png)

The unusual-looking ASPX path under the Exchange OWA authentication directory is an investigation lead. The screenshot includes HTTP 200 responses, but a 200 status does not establish malicious activity or successful exploitation.

## Timeline

Only one exact event timestamp is transcribed in the report from the visible screenshot evidence. I have not added estimated times for the other screenshots.

| Timestamp shown in screenshot (UTC) | Observed event |
|---|---|
| 2021-09-08 20:08:34.900 | Sysmon Event ID 11: Documents-path `cmd.exe` created `readme.txt` in the Default user's Roaming AppData path. |

## Candidate MITRE ATT&CK mapping

These are hypotheses, not confirmed techniques:

| Behaviour | Candidate technique | Limitation |
|---|---|---|
| Remote-thread events | [T1055 — Process Injection](https://attack.mitre.org/techniques/T1055/) | Event ID 8 requires process-context validation. |
| Unusual Exchange-related ASPX request | [T1505.003 — Web Shell](https://attack.mitre.org/techniques/T1505/003/) | A request path does not prove a web shell was installed or executed. |

## Recommended next steps

1. Validate the Documents-path `cmd.exe` signature, hash, origin and parent process.
2. Inspect the created `readme.txt` and correlate nearby file and process events.
3. Review source and target process context for both Event ID 8 records.
4. Compare the unusual IIS path with the Exchange server's actual files and deployment baseline.
5. Correlate IIS requests with authentication, endpoint and file-integrity telemetry.
6. Preserve raw events and timestamps before drawing a final incident conclusion.

## Detection opportunities

- Review Sysmon Event ID 11 for unusual file creation and unexpected creating processes.
- Review Sysmon Event ID 8 with process lineage and environment baselines.
- Monitor unusual ASPX requests and unexpected scripts in web-accessible directories.
- Correlate web-server, endpoint and authentication records rather than treating one event as proof.

## Limitations and conclusion

This is a guided training-lab investigation based on screenshots. I have not independently revalidated the complete raw event dataset, and the screenshots do not establish a complete attack chain. File creation does not prove encryption; remote-thread activity does not prove malicious injection; and Exchange-related requests do not prove successful exploitation.

This project demonstrates practice reviewing Splunk events, interpreting Sysmon telemetry, pivoting to hash fields, examining IIS activity and separating observations from hypotheses. Further raw-event validation is required before confirming compromise.
