# Ransomware-Related Activity Investigation with Splunk

**Project type:** Guided hands-on security investigation in a TryHackMe lab  
**Primary SIEM:** Splunk  
**Telemetry reviewed:** Windows event logs, Sysmon Operational events, and IIS web-server logs  
**Portfolio status:** Report and selected screenshots documented. Some raw event details and exact timestamps remain unverified.

## Executive summary

This case study documents a hands-on investigation of ransomware-related activity in a controlled TryHackMe environment using Splunk. The available lab evidence includes Sysmon file-creation events, file-hash fields, Windows account-management command lines, remote-thread events, and IIS requests involving Exchange-related paths.

The work demonstrates how an entry-level SOC analyst can review event sources, pivot between process and file telemetry, identify suspicious account activity, and develop detection hypotheses. The evidence is not sufficient to independently confirm a complete ransomware infection chain, attribute activity to a threat actor, or establish successful Exchange exploitation.

## 1. Investigation scope

The investigation was performed against pre-collected telemetry in a training environment. The visible sources included:

- Sysmon Operational events.
- Windows Security and System event sources.
- IIS web-server logs.
- Process, file, command-line, hash, and remote-thread event fields.

The report describes only the activity visible in the screenshots. No production system was accessed. No malware sample was independently executed or reverse-engineered for this case study.

## 2. Investigation approach

1. Review the available Splunk data sources and event types.
2. Search Windows and Sysmon telemetry for process and file activity.
3. Pivot from a process-related event to available hash fields.
4. Review command lines for local account and group-membership changes.
5. Inspect Sysmon remote-thread events and their source/target processes.
6. Review IIS records for unusual Exchange-related request paths.
7. Separate direct observations from hypotheses and identify useful detection opportunities.

## 3. Findings and evidence

### Finding 1 — File creation activity

A Sysmon **Event ID 11 (FileCreate)** record is visible. The event includes creation of a `readme.txt` file under a user-profile path. The screenshots also show multiple file-creation results.

**Why an analyst would investigate it:** Ransomware incidents can involve creation or modification of many files, including ransom notes. A file-creation event alone does not prove encryption or ransomware. Review the creating process, user, target path, file extensions, event frequency, and nearby file/process events.

### Finding 2 — File-hash pivot

A Splunk search was used to inspect a process-related event and hash fields. The returned event displayed MD5, SHA-256, and IMPHASH values.

**Why an analyst would investigate it:** Hashes can support correlation across endpoint telemetry and reputable threat-intelligence sources. The hash must be tied to the correct file or process before it is treated as an indicator of compromise (IOC). This report does not publish unverified hash values as confirmed malicious IOCs.

### Finding 3 — Local account and administrator-group activity

The screenshots show Windows `net.exe` command-line activity associated with creating a local account and adding an account to the local Administrators group. The lab account name visible in the evidence is `securityninja`.

**Why an analyst would investigate it:** Unexpected account creation and privileged-group changes can indicate persistence or privilege escalation. Validate the activity against Windows Security events, the initiating user, parent process, host baseline, and approved change records. A password shown in one original screenshot is intentionally not reproduced or published.

### Finding 4 — Sysmon remote-thread events

The screenshots show Sysmon **Event ID 8 (CreateRemoteThread)** records. One visible event lists PowerShell as the source process and `unsecapp.exe` as the target. Another lists `unsecapp.exe` as the source and `lsass.exe` as the target.

**Why an analyst would investigate it:** Remote-thread creation can be relevant to process-injection investigations. Event ID 8 by itself does not prove malicious injection. Validate process lineage, command lines, signatures, user context, target process, and surrounding events before assigning intent.

### Finding 5 — IIS requests involving Exchange paths

The IIS screenshots include requests involving Outlook Web Access (OWA) and Exchange Control Panel (ECP) paths, including an unusual `.aspx` path under an OWA-related directory and ECP DDI service requests.

**Why an analyst would investigate it:** Unexpected script paths or unusual request patterns may justify web-server and endpoint correlation. The available screenshots do not prove successful exploitation, web-shell execution, or attacker access.

## 4. Evidence gallery

The following selected screenshots support the observations above. They document activity in a training lab and should be interpreted with the limitations described in this report.

### File and hash activity

![Sysmon file-creation event](evidence/01-sysmon-file-creation-event.png)

*Caption: Sysmon Event ID 11 showing file-creation telemetry and the target filename field.*

![File-hash investigation in Splunk](evidence/02-file-hash-investigation.png)

*Caption: Splunk event details used to inspect available file-hash fields.*

### Process and remote-thread activity

![Sysmon remote-thread event with PowerShell as source](evidence/03-sysmon-remote-thread-powershell.png)

*Caption: Sysmon Event ID 8 showing a remote-thread event with PowerShell listed as the source process.*

![Sysmon remote-thread event targeting LSASS](evidence/04-sysmon-remote-thread-lsass.png)

*Caption: Sysmon Event ID 8 showing LSASS as the target process; further context is required to determine whether the activity is malicious.*

### Web and telemetry-source review

![IIS Exchange request analysis](evidence/05-iis-exchange-request-analysis.png)

*Caption: IIS records containing Exchange-related request paths selected for further review.*

![Process activity overview](evidence/06-process-activity-overview.png)

*Caption: Process-image activity overview used to orient the endpoint investigation.*

![Splunk Windows telemetry sources](evidence/07-splunk-windows-telemetry-sources.png)

*Caption: Splunk source overview showing Windows and Sysmon telemetry available for investigation.*

## 5. Preliminary event sequence

The screenshots contain events dated **8 September 2021** in the lab dataset. The available evidence does not provide a verified, complete sequence with exact timestamps for every activity. The table below is therefore an investigation summary, not a confirmed attack timeline.

| Activity observed | Evidence source | Next validation step |
|---|---|---|
| Process execution and command-line activity | Sysmon process telemetry | Review parent process, user, and full command line |
| Local account creation and group change | Sysmon process command line | Correlate with Security Event IDs 4720 and 4732 |
| File creation | Sysmon Event ID 11 | Review process GUID, target path, and event frequency |
| Remote-thread creation | Sysmon Event ID 8 | Validate source/target process relationship and surrounding events |
| Exchange-related web requests | IIS logs | Correlate request time, client, status, authentication, and endpoint process activity |

## 6. Candidate MITRE ATT&CK mapping

These mappings are investigative hypotheses based on the visible behaviours. They are not proof that a particular threat actor or malware family performed the actions.

| Observed behaviour | Candidate technique | Reason and confidence |
|---|---|---|
| Local account creation | [T1136.001 — Create Account: Local Account](https://attack.mitre.org/techniques/T1136/001/) | The visible command line is consistent with local account creation. Validate with Security logs. |
| Adding an account to Administrators | [T1098 — Account Manipulation](https://attack.mitre.org/techniques/T1098/) | Group membership is modified. Confirm the resulting membership and initiating identity. |
| Remote-thread creation | [T1055 — Process Injection](https://attack.mitre.org/techniques/T1055/) | Event ID 8 is a lead for process-injection analysis, not sufficient confirmation on its own. |
| Unusual Exchange-related script path | [T1505.003 — Web Shell](https://attack.mitre.org/techniques/T1505/003/) | Investigative lead only. A suspicious path does not prove a web shell was installed or executed. |

## 7. Detection opportunities

### Detect local account creation

Monitor Windows Security Event ID **4720**. Investigate unexpected accounts, unusual creator identities, and account creation outside approved change windows.

### Detect privileged-group membership changes

Monitor Windows Security Event ID **4732** for additions to security-enabled local groups. Prioritise unexpected additions to local Administrators and correlate with the initiating account and process.

### Investigate remote-thread creation

Review Sysmon Event ID **8**. Correlate source and target images, process GUIDs, user context, signatures, parent processes, and nearby process-creation events. Avoid treating every Event ID 8 as malicious.

### Identify unusual file-creation patterns

Use Sysmon Event ID **11** to look for bursts of file creation, repeated ransom-note-like filenames, unusual directories, and unexpected creating processes. Establish a normal baseline to reduce false positives. Pair with file-modification and file-deletion telemetry where available.

### Review suspicious IIS activity

Monitor unusual `.aspx` requests, unexpected scripts in web-accessible directories, abnormal request patterns, and web-server child processes. Correlate IIS logs with authentication, endpoint, and file-integrity telemetry.

## 8. Defensive recommendations

- Restrict local administrator privileges and regularly review privileged-group membership.
- Alert on unexpected local account creation and group-membership changes.
- Collect and retain useful Sysmon process, file, and network telemetry.
- Correlate endpoint events with IIS and authentication records.
- Investigate remote-thread events using process lineage and environment baselines.
- Monitor web-server directories for unexpected scripts and integrity changes.
- Maintain offline or immutable backups and regularly test recovery procedures.
- Preserve original logs, timestamps, and evidence during incident response.

## 9. Indicators and evidence handling

The screenshots show behavioural indicators, including a local account-management command, file-creation activity, remote-thread events, and unusual Exchange-related request paths. Exact IP addresses, full hashes, and credentials are not listed as confirmed IOCs because the available screenshots do not establish their complete context or maliciousness.

For a production case, an analyst should record each indicator with its source event, timestamp, host, user, relevant field, validation status, and confidence. Avoid labelling an indicator malicious solely because it appears in a training exercise.

## 10. Limitations

- This is a controlled TryHackMe training-lab exercise, not a production incident-response engagement.
- The report is based on the available screenshots; the complete raw event dataset and original search history have not been independently revalidated.
- Exact timestamps and a full chronological attack chain have not been established.
- A file-creation event does not by itself prove file encryption.
- A remote-thread event does not by itself prove malicious process injection.
- Exchange-related IIS requests do not by themselves prove successful exploitation or web-shell execution.
- The hash values have not been independently validated against threat intelligence.
- The screenshot containing a plaintext password and screenshots exposing task-answer content are not included in the public evidence set.

## 11. Skills and learning outcomes

This exercise provided practice in:

- Navigating Splunk search results and reviewing event fields.
- Identifying Windows and Sysmon event sources.
- Interpreting Sysmon Event IDs 8 and 11.
- Pivoting from process telemetry to hash fields.
- Recognising account-management commands for further investigation.
- Reviewing IIS records for unusual Exchange-related paths.
- Separating observed facts from hypotheses.
- Developing detection ideas and documenting evidence for SOC triage.

## 12. Conclusion

This case study demonstrates a structured approach to reviewing Windows endpoint and IIS telemetry in Splunk. The strongest investigation leads are file-creation activity, account and group changes, remote-thread events, and unusual Exchange-related web requests. Additional raw-event validation would be required to confirm a complete ransomware attack chain or determine whether each behaviour was malicious.

**Project context:** Hands-on TryHackMe training-lab investigation documented as part of an aspiring SOC Analyst portfolio.
