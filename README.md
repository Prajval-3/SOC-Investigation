# SOC Investigation Portfolio

A growing portfolio of security investigations and threat-analysis case studies completed in controlled cybersecurity lab environments.

> **Scope and integrity:** These are training-lab exercises, not production incident-response engagements. Each report distinguishes observed evidence from investigative hypotheses. No room flags, task answers, passwords, tokens, or other secrets are published.

## Case studies

### 01 — Ransomware-Related Activity Investigation with Splunk

A hands-on TryHackMe lab investigation using Splunk and Windows telemetry. The report records Sysmon file creation, process hashes, account creation and administrator-group changes, two remote-thread events, and IIS requests to Exchange OWA/ECP paths. A process-creation event also shows `attrib.exe -r` applied to the same unusual OWA ASPX path later seen in IIS requests. The report treats this as an investigation lead, not proof of a web shell or successful exploitation.

- [Investigation report and evidence gallery](01-ransomware-investigation/investigation-report.md)
- [Splunk SPL query notes](01-ransomware-investigation/queries/splunk-queries.md)
- [Evidence index](01-ransomware-investigation/evidence/README.md)
- [References](01-ransomware-investigation/references.md)

**Status:** Report, SPL notes, and seven selected screenshots documented. Key event timestamps and process details have been transcribed from visible Sysmon fields; the complete raw dataset and a full chronological attack chain have not been independently validated.

### 02 — Volt Typhoon APT Investigation

Planned next case study: a Splunk-based investigation in the TryHackMe Volt Typhoon room. It will be documented after the hands-on investigation and evidence collection are complete.

## Related home lab

For Wazuh, Suricata and Nmap lab work, see the [SOC Analyst Home Lab](https://github.com/Prajval-3/SOC-Analyst-Home-Lab).

## Skills practised

- SIEM navigation and event searching in Splunk
- Splunk Search Processing Language (SPL)
- Windows and Sysmon event interpretation
- Process and file activity investigation
- Account-management and privilege-change analysis
- IIS web-server log review
- Evidence handling and investigation reporting
- MITRE ATT&CK research and candidate technique mapping
- Detection hypotheses and defensive recommendations

## Repository structure

```text
SOC-Investigation/
├── README.md
├── 01-ransomware-investigation/
│   ├── investigation-report.md
│   ├── queries/
│   │   └── splunk-queries.md
│   ├── evidence/
│   │   ├── README.md
│   │   └── 7 selected screenshots
│   └── references.md
└── 02-volt-typhoon-apt-investigation/  (planned)
```

## About

Aspiring SOC Analyst / Junior Threat Hunter developing practical skills through structured labs, SIEM investigations, and evidence-based technical documentation.
