# Splunk SPL Query Notes

This file separates the search that is visible in the current screenshot set from additional analyst-written query templates. Templates are provided as learning and detection examples; they are **not claims that the exact searches were run in the lab**.

> Replace `index=*` and field names with the values confirmed in your Splunk environment. Apply a suitable time range before running searches.

## 1. Hash-field pivot — visible in the screenshot set

```spl
index=* Image="c:\\Users\\Administrator\\Documents\\cmd.exe" "*MD5*"
```

**Purpose:** Searches for events matching the process-image value and an MD5-related string. The visible result contains MD5, SHA-256, and IMPHASH fields.

**Caution:** Confirm which object each hash describes. A hash appearing in an event is not automatically a malicious IOC.

## 2. Review Sysmon file-creation events

```spl
index=* EventCode=11
```

**Purpose:** Finds Sysmon FileCreate events. Narrow by host, time, target filename, or process image after checking the actual extracted field names.

## 3. Review Sysmon remote-thread events

```spl
index=* EventCode=8
```

**Purpose:** Finds Sysmon CreateRemoteThread events. Review `SourceImage`, `TargetImage`, process GUIDs, user context, and surrounding activity.

## 4. Find process events involving account-management utilities

```spl
index=* EventCode=1 (Image="*\\net.exe" OR Image="*\\net1.exe")
```

**Purpose:** Searches Sysmon ProcessCreate events for Windows account-management utilities. Inspect `CommandLine`, `ParentImage`, and user fields to understand the command's purpose.

## 5. Review Sysmon process creation

```spl
index=* EventCode=1
| table _time host User Image ParentImage CommandLine ProcessGuid ParentProcessGuid
| sort 0 _time
```

**Purpose:** Displays common process-creation fields to support process-tree and command-line analysis. Some fields may not be extracted in every environment.

## 6. Review IIS web requests

```spl
index=* sourcetype=iis
| table _time host c_ip cs_method cs_uri_stem sc_status
| sort 0 _time
```

**Purpose:** Example IIS review query. The sourcetype and field names vary by ingestion configuration; verify them in the Splunk field sidebar before relying on the output.

## 7. Correlate the Exchange OWA file path across process and IIS logs

The following searches are templates based on the path visible in the screenshots. Confirm the actual field names and time range in your Splunk environment before using them.

**Sysmon process activity affecting the OWA ASPX file:**

```spl
index=* sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational"
EventCode=1 "i3gfPctK1c2x.aspx"
| table _time host User Image ParentImage CommandLine Hashes
| sort 0 _time
```

**IIS requests to the same OWA path:**

```spl
index=* sourcetype=iis "/owa/auth/i3gfPctK1c2x.aspx"
| table _time host c_ip cs_method cs_uri_stem sc_status cs_User_Agent
| sort 0 _time
```

**Purpose:** Compare endpoint process telemetry with web-server requests for the same filename. A match helps build an investigation timeline, but does not prove the file was malicious or successfully executed.

## 8. Build a focused Sysmon event timeline

```spl
index=* (EventCode=1 OR EventCode=8 OR EventCode=11)
| sort 0 _time
| table _time host EventCode User Image CommandLine TargetFilename SourceImage TargetImage
```

**Purpose:** Places selected process, remote-thread, and file-creation events in chronological order. Missing fields are expected where they do not apply to an event type.

## 9. Search Windows Security account events

```spl
index=* (EventCode=4720 OR EventCode=4732)
| table _time host EventCode SubjectUserName TargetUserName MemberName
| sort 0 _time
```

**Purpose:** Example query for local account creation and security-enabled group membership changes. Validate the field names and event coverage in the data source.

## SPL concepts used

- `index=*`: searches across accessible indexes; use a specific index in a real environment when known.
- `EventCode`: commonly extracted event identifier; confirm the field name in your dataset.
- `OR`: matches either of the listed conditions.
- `table`: displays selected fields.
- `sort 0 _time`: sorts all returned results by event time.
- `| `: passes the results from one SPL command to the next.

## Evidence and validation

Only the hash-field pivot in section 1 is directly represented in the current screenshot set as an executed search. The remaining searches are analyst-created templates for further validation and detection development. Results must be reviewed in context; a matching event is not automatically proof of compromise.
