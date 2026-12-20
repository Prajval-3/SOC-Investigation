# Splunk SPL Query Notes

These notes distinguish a query visible in the available screenshot from additional analyst query patterns. The latter are templates and must be adjusted to the actual index, field names, and time range in the lab.

## 1. Query visible in the screenshot — MD5 pivot

~~~spl
index=* Image="c:\\Users\\Administrator\\Documents\\cmd.exe" "*MD5*"
~~~

**Purpose:** Searches events for the specified process image and an MD5-related value. The screenshot shows a matching event with MD5, SHA-256, and IMPHASH fields.

**Analyst note:** Confirm whether the hash belongs to the process image or another referenced file before treating it as a malware IOC.

## 2. Review Sysmon file-creation events

~~~spl
index=* EventCode=11
~~~

**Purpose:** Finds Sysmon FileCreate events. Narrow the search using the actual host, time range, process image, or target filename after confirming field names.

## 3. Review Sysmon remote-thread events

~~~spl
index=* EventCode=8
~~~

**Purpose:** Finds Sysmon CreateRemoteThread events. Review SourceImage, TargetImage, process GUIDs, user context, and surrounding events.

## 4. Search process command lines for account-management utilities

~~~spl
index=* (Image="*\\net.exe" OR Image="*\\net1.exe")
~~~

**Purpose:** Finds process events involving Windows account-management utilities. Inspect CommandLine and parent-process fields to identify account creation or group-membership changes.

## 5. Review process creation events

~~~spl
index=* EventCode=1
~~~

**Purpose:** Finds Sysmon ProcessCreate events. Use this to reconstruct process lineage and correlate commands with later file or remote-thread activity.

## 6. Review IIS events

~~~spl
index=* sourcetype=iis
~~~

**Purpose:** Starting point for reviewing IIS records. The actual sourcetype in the lab may differ; confirm it from the Splunk source list before relying on this query.

## 7. Build an event timeline

~~~spl
index=* (EventCode=1 OR EventCode=8 OR EventCode=11)
| sort 0 _time
| table _time host EventCode Image CommandLine TargetFilename SourceImage TargetImage
~~~

**Purpose:** Puts selected Sysmon event types into chronological order. Fields absent from an event type may be blank. Adjust fields to match the data.

## SPL learning notes

- index=* searches across indexes the user can access; in real environments, prefer a known index to reduce noise.
- EventCode filters on the event identifier when that field is extracted.
- OR allows either condition to match.
- sort 0 _time sorts all returned events by time.
- table displays selected fields in a readable format.
- Always set an appropriate time range and validate field extraction before drawing conclusions.

**Evidence status:** Only the MD5 pivot above is directly visible in the current screenshot set. Other queries are analyst-created investigation templates, not claims that each exact query was executed in the lab.
