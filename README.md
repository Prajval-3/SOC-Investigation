# SOC Investigation Portfolio

A growing portfolio of security investigations and threat-analysis case studies completed in controlled cybersecurity lab environments.

> **Scope and integrity:** These are training-lab exercises, not production incident-response engagements. Each report distinguishes observed evidence from investigative hypotheses. No room flags, task answers, passwords, tokens, or other secrets are published.

## Case studies

### 01 — Ransomware-Related Activity Investigation with Splunk

A hands-on TryHackMe lab investigation using Splunk and Windows telemetry. The case study documents Sysmon file-creation and remote-thread events, a file-hash pivot, Windows account-management command activity, and IIS requests involving Exchange-related paths.

- [Investigation report and evidence gallery](01-ransomware-investigation/investigation-report.md)
- [Splunk SPL query notes](01-ransomware-investigation/queries/splunk-queries.md)
- [Evidence index](01-ransomware-investigation/evidence/README.md)
- [References](01-ransomware-investigation/references.md)

**Status:** Report, query notes, and seven selected screenshots documented. Some raw event details and exact timestamps still require validation.

### 02 — Volt Typhoon APT Investigation

Planned next case study: a Splunk-based investigation in the TryHackMe Volt Typhoon room. It will be documented after the hands-on investigation and evidence collection are complete.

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
