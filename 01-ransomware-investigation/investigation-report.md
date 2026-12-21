# Ransomware-Related Activity Investigation with Splunk

**Project type:** Guided hands-on security investigation in a TryHackMe lab  
**Primary SIEM:** Splunk  
**Telemetry reviewed:** Windows event logs, Sysmon Operational events, and IIS web-server logs  
**Portfolio status:** Report and selected screenshots documented. Some raw event details and exact timestamps remain unverified.

## Executive summary

This case study documents a hands-on investigation of ransomware-related activity in a controlled TryHackMe environment using Splunk. The available lab evidence includes Sysmon file-creation events, file-hash fields, Windows account-management command lines, remote-thread events, and IIS requests involving Exchange-related paths.

The work demonstrates how an entry-level SOC analyst can review event sources, pivot between process and file telemetry, identify suspicious account activity, and develop detection hypotheses. The evidence is not sufficient to independently confirm a complete ransomware infection chain, attribute activity to a threat actor, or establish successful Exchange exploitation.

## Preliminary verdict

**Verdict:** Suspicious activity is present in the training-lab telemetry. A confirmed ransomware infection or successful Exchange compromise is **not established** by the available screenshots.

**Confidence:** Moderate that the combined events warrant investigation; low confidence in any specific attack-chain or malware attribution. The strongest correlation is the matching unusual Exchange OWA ASPX path in the `attrib.exe` command and IIS requests. The command only removes the read-only attribute; it does not prove that the file was created, executed, or used as a web shell.

**Why the Documents-path `cmd.exe` is suspicious:** `cmd.exe` is normally expected in a Windows system directory such as `C:\\Windows\\System32`, not under a user's Documents folder. A copy in Documents could be a copied utility or an attempt to make a program look ordinary. The path alone does not prove malware. Validate its digital signature, hash, file origin, parent process, command line, user context and surrounding events.

**Next steps:** Confirm the local account changes with Security Event IDs 4720 and 4732; validate the `cmd.exe` file and its hash; inspect the created `readme.txt`; establish the origin and contents of the Exchange ASPX file; and correlate IIS, process and authentication events using the raw logs.

## 1. Investigation scope

The investigation was performed against pre-collected telemetry in a training environment. The visible sources included:

- Sysmon Operational events.
- Windows Security and System event sources.
- IIS web-server logs.
- Process, file, command-line, hash, and remote-thread event fields.

I describe only activity visible in the screenshots. This was a training exercise; I did not access a production system or independently execute or reverse-engineer a malware sample.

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

A Sysmon **Event ID 11 (FileCreate)** record is visible. The expanded event shows `cmd.exe` at `C:\\Users\\Administrator\\Documents\\cmd.exe` creating `C:\\Users\\Default\\AppData\\Roaming\\readme.txt`. The event's UTC timestamp is **8 September 2021, 20:08:34.900**. A separate field summary shows multiple `readme.txt` target paths in the dataset, so this single event should not be treated as a complete file-creation count.

**Why an analyst would investigate it:** Ransomware incidents can involve creation or modification of many files, including ransom notes. A file-creation event alone does not prove encryption or ransomware. Review the creating process, user, target path, file extensions, event frequency, and nearby file/process events.

### Finding 2 — File-hash pivot

The Splunk search shown in the screenshot returned one Sysmon process event for the image path queried as `C:\\Users\\Administrator\\Documents\\cmd.exe`. The event's `Hashes` field displayed:

- **MD5:** `290C7DFB01E50CEA9E19DA81A781AF2C`
- **SHA-256:** `53B1C1B2F41A7FC300E97D036E57539453FF82001DD3F6ABF07F4896B1F9CA22`
- **IMPHASH:** `23F815785DB238377F4513BE54DBA574`

These are copied from the visible lab event and are retained as observations only. They have not been checked against threat-intelligence sources or independently tied to a known malicious sample.

**Why an analyst would investigate it:** Hashes can support correlation across endpoint telemetry and reputable threat-intelligence sources. Confirm the exact file and event relationship before treating a hash as an indicator of compromise (IOC). A hash value alone does not establish that a file is malicious.

### Finding 3 — Local account and administrator-group activity

The Sysmon process events show two related commands:

- `net user /add securityninja [REDACTED]` — creates the local account. The original screenshot includes a plaintext password, which is not reproduced here.
- `net localgroup administrators securityninja /add` — adds that account to the local Administrators group.

The event view also shows `net.exe` process ancestry between the commands. This is consistent with account creation followed by a privileged-group change in the training dataset. The screenshots do not independently show whether the account was later used to sign in.

**Why an analyst would investigate it:** Unexpected account creation and privileged-group changes can indicate persistence or privilege escalation. Correlate with Windows Security Event IDs 4720 and 4732, identify the initiating user and parent process, and check whether the change was approved. The password from the original screenshot must remain redacted.

### Finding 4 — Sysmon remote-thread events

The screenshots show Sysmon **Event ID 8 (CreateRemoteThread)** records. One visible event lists PowerShell as the source process and `unsecapp.exe` as the target. Another lists `unsecapp.exe` as the source and `lsass.exe` as the target.

**Why an analyst would investigate it:** Remote-thread creation can be relevant to process-injection investigations. Event ID 8 by itself does not prove malicious injection. Validate process lineage, command lines, signatures, user context, target process, and surrounding events before assigning intent.

### Finding 5 — IIS requests to Exchange OWA and ECP paths

The IIS field summary in Splunk showed six distinct request paths in the selected result set. The most frequent was `/ecp/DDI/DDIService.svc/GetList` (171 events, about 91.4% of the displayed results). Other visible paths included `/owa/auth.owa` (8), `/owa/auth/i3gfPctK1c2x.aspx` (4), `/ecp/DDI/DDIService.svc/NewObject` (2), `/ecp/DDI/DDIService.svc/GetObject` (1), and `/owa/lang.owa` (1).

The unusual OWA path is worth investigating because it is a non-standard-looking ASPX filename beneath the Exchange OWA authentication directory. The screenshot also shows ECP DDI service requests. The displayed IIS records include HTTP status 200, but a successful HTTP response alone does not establish that a request was malicious or that exploitation succeeded.

**Why an analyst would investigate it:** Review the client address, request method, status/substatus, user agent, authentication context, request frequency and surrounding IIS events. Compare the unusual path with the Exchange server's actual files and deployment baseline, then correlate it with endpoint file and process telemetry.

### Finding 6 — Command-line activity affecting an Exchange OWA file

A separate Sysmon Event ID 1 screenshot shows `attrib.exe` running under `NT AUTHORITY\\SYSTEM`. The visible command line, with the remote host redacted, was:

```text
attrib.exe -r \\<REDACTED-EXCHANGE-HOST>\C$\Program Files\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy\owa\auth\i3gfPctK1c2x.aspx
```

The recorded parent process was `C:\\Windows\\System32\\cmd.exe`, with parent command line `C:\\Windows\\system32\\cmd.exe`. The event timestamp was **8 September 2021, 19:52:09.748 UTC**.

The event also displayed these hashes for `attrib.exe`:

- **MD5:** `3A536CC896D9C6CA2C2EE4C21CCA1DFA`
- **SHA-256:** `B101350BCEEB773B7E77759613BB33C28FBF1D79A13C2CB783575A9D893D52E6`
- **IMPHASH:** `2CB38FE7D8F223D9DA50B7CBA9B95A6D`

The filename in that command matches the unusual OWA request path described in Finding 5. The `-r` option removes the read-only attribute; it does not, by itself, show that the file was created, executed, or successfully used as a web shell. This is a stronger investigative lead because endpoint process telemetry and IIS request telemetry refer to the same path. The hashes are event values, not confirmed malicious indicators.

**Next checks:** retrieve the complete process event and adjacent events; establish which account or process initiated the command; verify the file's creation/modification time, hash, signature and contents; inspect the Exchange web directory and file-integrity history; and correlate the IIS requests by time and client. The available screenshots do not establish the file's origin or prove successful compromise.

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
| 19:52:09.748 UTC — `attrib.exe` changes the read-only attribute on an Exchange OWA ASPX path; parent shown as `cmd.exe` | Sysmon Event ID 1 | Verify file origin, hash, contents and initiating activity |
| 19:54:12.665 UTC — PowerShell is the source of a remote-thread event targeting `unsecapp.exe` | Sysmon Event ID 8 | Review process lineage and nearby PowerShell activity |
| 19:55:30.770 UTC — `unsecapp.exe` is the source of a remote-thread event targeting `lsass.exe` | Sysmon Event ID 8 | Validate process context and investigate LSASS access |
| 20:08:34.900 UTC — `cmd.exe` creates `readme.txt` under a user-profile AppData path | Sysmon Event ID 11 | Review process ancestry, file contents and related activity |
| Exchange OWA/ECP requests, including the ASPX path noted above | IIS logs | Correlate client, request, status, authentication and endpoint activity |
| Local account and Administrators-group command activity | Sysmon process telemetry | Correlate with Security Event IDs 4720 and 4732 |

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
- I based this report on the available screenshots. I have not independently revalidated the complete raw event dataset or original search history.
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
