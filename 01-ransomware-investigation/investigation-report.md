# Ransomware Activity Investigation Using Splunk

**Project type:** Hands-on SOC investigation lab  
**Platform:** TryHackMe  
**Primary tool:** Splunk  
**Telemetry reviewed:** Windows event data, Sysmon Operational events, and IIS web-server logs  
**Status:** Documented from available lab screenshots; further validation and evidence curation remain in progress.

## 1. Executive summary

This case study documents a hands-on investigation of ransomware-related activity in a controlled TryHackMe environment using Splunk. Available screenshots show Windows and Sysmon telemetry associated with file creation, process execution, account-related command activity, and remote-thread creation. IIS logs also contain requests to Exchange-related web paths, including OWA and ECP endpoints.

The investigation demonstrates how an analyst can pivot between event sources, inspect process and file fields, identify suspicious administrative activity, and develop detection ideas. The screenshots are lab evidence and do not establish that a real-world ransomware incident occurred.

## 2. Scope and environment

The work was performed in a training environment with Splunk used to search pre-collected Windows telemetry. Evidence includes:

- WinEventLog:Microsoft-Windows-Sysmon/Operational
- Windows Security and other Windows event sources visible in Splunk
- IIS web-server log files
- Process, file, account-command, and network-related fields

Exact lab hostnames, private IP addresses, and internal domain names are not reproduced here.

## 3. Investigation workflow

1. Review available indexes and event sources.
2. Identify relevant Windows and Sysmon telemetry.
3. Pivot on suspicious file and process indicators.
4. Inspect command-line activity related to account creation and group membership.
5. Review Sysmon remote-thread events for unusual process relationships.
6. Examine IIS requests for unusual Exchange-related paths.
7. Correlate observations by event time and document detection opportunities.

## 4. Findings supported by available screenshots

### Finding 1 — File creation activity

A Sysmon **Event ID 11 (FileCreate)** is visible. The event records creation of a readme.txt file under a user-profile path. Repeated file-creation events and multiple target paths were visible in the search results.

**Why it matters:** Unexpected creation of similarly named files across multiple directories can be worth investigating during a suspected ransomware incident. Event ID 11 alone does not prove encryption or malicious intent; correlate it with process, user, and file context.

### Finding 2 — File-hash investigation

A Splunk search was performed against Sysmon data for a process image and an MD5-related field. The returned event exposed MD5, SHA-256, and IMPHASH values.

**Why it matters:** Hashes can help an analyst pivot across endpoint telemetry and compare a file against trusted threat-intelligence sources. Confirm which file a hash belongs to before treating it as a malware indicator.

### Finding 3 — Account and group-membership commands

The screenshots show Windows net.exe command-line activity to create a local account and add an account to the local Administrators group. The observed lab account name is securityninja.

**Why it matters:** Unexpected local account creation and privileged-group membership changes may indicate persistence or privilege escalation. A password is visible in one original screenshot and is deliberately not reproduced. That screenshot must not be published in its current form.

### Finding 4 — Sysmon remote-thread activity

Sysmon **Event ID 8 (CreateRemoteThread)** events are visible. One event shows PowerShell as the source process and unsecapp.exe as the target. Another shows unsecapp.exe as the source and lsass.exe as the target.

**Why it matters:** Remote-thread creation can be associated with process injection, but Event ID 8 is not proof of malicious injection by itself. Validate process lineage, command lines, signatures, parent processes, target process, and surrounding events.

### Finding 5 — IIS requests to Exchange-related paths

IIS evidence includes requests involving OWA and ECP-related paths, including an unusual .aspx path under an OWA authentication directory and Exchange Control Panel DDI service requests.

**Why it matters:** Unexpected web files and unusual requests to Exchange endpoints may warrant investigation. The available screenshots alone do not establish exploitation, successful compromise, or web-shell execution.

## 5. Selected evidence

The following original lab screenshots support the observations above. They are included as evidence of the training investigation, not as proof of a production incident.

### File creation and hash pivot

![Sysmon file-creation event](evidence/01-sysmon-file-creation-event.png)

![File-hash investigation in Splunk](evidence/02-file-hash-investigation.png)

### Process and remote-thread activity

![Sysmon remote-thread event with PowerShell as source](evidence/03-sysmon-remote-thread-powershell.png)

![Sysmon remote-thread event targeting LSASS](evidence/04-sysmon-remote-thread-lsass.png)

### Web and telemetry-source review

![IIS Exchange request analysis](evidence/05-iis-exchange-request-analysis.png)

![Process activity overview](evidence/06-process-activity-overview.png)

![Splunk Windows telemetry sources](evidence/07-splunk-windows-telemetry-sources.png)

## 6. Preliminary event sequence

The screenshots show events dated **8 September 2021** in the lab dataset. This is a thematic sequence, not a fully validated incident timeline.

| Observed activity | Evidence source | Analyst interpretation |
|---|---|---|
| Process execution and command-line activity | Sysmon process events | Review process tree and command context |
| Local account creation / group change | Sysmon process command-line fields | Possible account manipulation; validate against Security logs |
| File creation events | Sysmon Event ID 11 | Review file paths, process GUID, and repeated creation |
| Remote-thread creation | Sysmon Event ID 8 | Investigate possible process injection |
| Exchange-related web requests | IIS logs | Review unusual OWA/ECP paths and correlate with endpoint events |

Exact event timestamps should be extracted and verified before publishing a minute-by-minute timeline.

## 6. MITRE ATT&CK mapping — hypotheses to validate

These are candidate mappings based on observed behaviour. They should not be presented as confirmed attacker techniques until full event context is validated.

| Observed behaviour | Candidate technique | Reason |
|---|---|---|
| Local account creation | [T1136.001 — Create Account: Local Account](https://attack.mitre.org/techniques/T1136/001/) | A command creates a local account |
| Adding an account to Administrators | [T1098 — Account Manipulation](https://attack.mitre.org/techniques/T1098/) | Group membership is modified to grant elevated access |
| Remote-thread creation | [T1055 — Process Injection](https://attack.mitre.org/techniques/T1055/) | Event ID 8 records remote-thread creation; further validation is required |
| Suspicious Exchange web-path activity | [T1505.003 — Web Shell](https://attack.mitre.org/techniques/T1505/003/) (investigative lead only) | An unusual .aspx path warrants review, but the screenshot does not prove a web shell |

## 7. Detection ideas

### Unexpected local account creation
Monitor Windows Security Event ID 4720 and correlate with process command lines showing net.exe or net1.exe account creation.

### Privileged-group membership changes
Monitor Security Event ID 4732 for additions to local security-enabled groups. Alert on unexpected additions to local Administrators and validate the initiating account and host.

### Remote-thread creation
Review Sysmon Event ID 8 and correlate SourceImage, TargetImage, process GUIDs, user context, and nearby process-creation events. Avoid alerting on Event ID 8 alone without context.

### Unusual file-creation bursts
Use Sysmon Event ID 11 to identify unusually high volumes of file creation, repeated filenames, or activity from unexpected processes. Baseline normal activity to reduce false positives.

### Suspicious Exchange/IIS requests
Monitor unusual .aspx requests, unexpected files in web-accessible directories, abnormal request patterns, and web-server child processes. Correlate IIS records with endpoint telemetry and authentication events.

## 8. Defensive recommendations

- Restrict local administrator membership and review changes regularly.
- Alert on unexpected local account creation and privileged-group modifications.
- Maintain Sysmon telemetry with useful process, file, and network event collection.
- Correlate endpoint events with IIS and authentication logs.
- Investigate unusual remote-thread creation using process lineage and trusted-software baselines.
- Monitor web-server directories for unexpected script files and integrity changes.
- Maintain tested offline or immutable backups and validate recovery procedures.
- Preserve event timestamps and original evidence during incident response.

## 9. Limitations

- This is a controlled training-lab exercise, not a production investigation.
- Findings are based on screenshots currently available; raw event exports and the complete original write-up have not yet been independently rechecked.
- No malware sample was executed or reverse-engineered as part of this documented work.
- A file-creation event does not by itself prove file encryption.
- A remote-thread event does not by itself prove malicious process injection.
- Exchange-related requests do not by themselves prove successful exploitation.
- Exact SPL searches, timestamps, and full IOC values should be added only after verifying the original search history and event records.
- The password visible in an original screenshot is excluded from this public report.

## 10. Learning outcomes

This lab strengthened practical familiarity with Splunk search results and event fields, Windows and Sysmon event sources, Sysmon Event IDs 8 and 11, command-line evidence for account and group changes, process/file pivots, and correlation of endpoint and web-server telemetry.

## 11. Conclusion

The investigation demonstrates a structured approach to reviewing Windows endpoint and IIS telemetry in Splunk. The strongest evidence leads are file creation, account and group changes, remote-thread activity, and unusual Exchange-related web requests. Further validation of raw events and timestamps is needed before treating the activity as a confirmed attack chain.

**Project context:** Hands-on TryHackMe training-lab investigation documented for SOC Analyst learning and portfolio development.
