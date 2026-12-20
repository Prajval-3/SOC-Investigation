# SOC Investigation Portfolio

Hands-on security investigations and threat-analysis case studies developed in controlled cybersecurity lab environments.

> **Scope:** These are training-lab investigations, not production incident-response engagements. Findings are limited to evidence observed in the lab. Flags, room answers, passwords, tokens, and other secrets are not published.

## Case studies

### 01 — Ransomware Activity Investigation with Splunk

A hands-on TryHackMe lab investigation using Splunk and Windows telemetry. The available evidence includes Sysmon and Windows event data, file-creation activity, process execution, account-related commands, and IIS/Exchange-related web requests.

- [Investigation report](01-ransomware-investigation/investigation-report.md)
- [SPL query notes](01-ransomware-investigation/queries/splunk-queries.md)
- [Evidence guide](01-ransomware-investigation/evidence/README.md)
- [References](01-ransomware-investigation/references.md)

**Status:** Written report, SPL notes, and seven selected investigation screenshots published. The password-bearing screenshot and TryHackMe question/answer page are excluded.

### 02 — Volt Typhoon APT Investigation

Planned hands-on Splunk investigation based on the TryHackMe Volt Typhoon room. This case study will be added after the room investigation is completed and evidence is collected.

## Skills demonstrated

- SIEM navigation and event search
- Splunk Search Processing Language (SPL)
- Windows and Sysmon log interpretation
- Process and file activity investigation
- Account and privilege-change analysis
- IIS log review
- Evidence-based incident documentation
- MITRE ATT&CK research and mapping
- Detection ideas and defensive recommendations

## Repository structure

~~~text
SOC-Investigation/
├── README.md
├── 01-ransomware-investigation/
│   ├── investigation-report.md
│   ├── queries/splunk-queries.md
│   ├── evidence/README.md
│   └── references.md
└── 02-volt-typhoon-apt-investigation/  (planned)
~~~

## About

Aspiring SOC Analyst / Junior Threat Hunter building practical skills through structured labs, SIEM investigations, and documented security-monitoring projects.
