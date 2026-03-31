# BreachSim — Breach and Attack Simulation Platform

```
  ____                      _     ____  _
 | __ ) _ __ ___  __ _  ___| |__ / ___|(_)_ __ ___
 |  _ \| '__/ _ \/ _` |/ __| '_ \\___ \| | '_ ` _ \
 | |_) | | |  __/ (_| | (__| | | |___) | | | | | | |
 |____/|_|  \___|\__,_|\___|_| |_|____/|_|_| |_| |_|

  Breach and Attack Simulation Platform  v1.0.0
  Author: Edward Marez  |  License: MIT
```

An open-source Breach and Attack Simulation (BAS) platform that continuously validates your security controls against real-world attack techniques, maps coverage to the MITRE ATT&CK framework, scores your security posture, and provides vendor-specific remediation guidance.

Inspired by and modeled after **[Picus Security Control Validation](https://www.picussecurity.com/)** — a commercial BAS leader with 25,000+ TTPs and 5,700+ threat actors. BreachSim demonstrates the same concepts in an open-source, portfolio-grade implementation.

---

## Table of Contents

- [What is Breach and Attack Simulation?](#what-is-breach-and-attack-simulation)
- [Relationship to CTEM](#relationship-to-ctem)
- [Security Validation Concepts](#security-validation-concepts)
- [Features](#features)
- [Threat Library](#threat-library)
- [Attack Scenarios (Kill Chains)](#attack-scenarios-kill-chains)
- [Security Scoring Methodology](#security-scoring-methodology)
- [Security Control Profiles](#security-control-profiles)
- [Quick Start](#quick-start)
- [CLI Usage](#cli-usage)
- [Sample Output](#sample-output)
- [Basic vs Advanced Profile Comparison](#basic-vs-advanced-profile-comparison)
- [MITRE ATT&CK Coverage Matrix](#mitre-attck-coverage-matrix)
- [Remediation Engine](#remediation-engine)
- [File Structure](#file-structure)
- [Running Tests](#running-tests)
- [How It Relates to Picus SCV](#how-it-relates-to-picus-scv)
- [Contributing](#contributing)
- [License](#license)

---

## What is Breach and Attack Simulation?

**Breach and Attack Simulation (BAS)** is a proactive cybersecurity approach that continuously tests whether your deployed security controls — firewalls, EDRs, SIEMs, email gateways, WAFs — would actually *prevent* or *detect* real-world attacks.

Unlike traditional penetration testing (which is periodic and human-driven), BAS:

- **Runs continuously or on-demand** — test your controls any time, not just annually
- **Is safe and non-destructive** — simulates attack *behaviors*, not actual exploits
- **Is comprehensive** — covers hundreds to thousands of attack techniques automatically
- **Is measurable** — produces a quantified security posture score over time
- **Maps to MITRE ATT&CK** — gives precise gaps in framework coverage

### The Core Question BAS Answers

> *"If an adversary executed technique T1566.001 (Spearphishing Attachment) against our environment right now, would our email gateway prevent it? Would our SIEM detect it? Or would it silently succeed?"*

BAS answers this for every technique in the ATT&CK framework — continuously.

---

## Relationship to CTEM

**Continuous Threat Exposure Management (CTEM)** is a strategic security program introduced by Gartner that consists of five stages:

```
Scoping → Discovery → Prioritization → Validation → Mobilization
                                            ↑
                                   BAS lives here
```

BAS is the **Validation** pillar of CTEM. It takes the attack surface discovered in earlier stages and validates which exposures are *actually exploitable and reachable* given your current security controls. BreachSim operationalizes this validation step by:

1. Defining your attack surface as a **control profile** (your security stack)
2. Simulating the full **threat library** against it
3. Identifying **validated gaps** — not just theoretical vulnerabilities, but ones where controls fail
4. **Prioritizing** those gaps by severity, business impact, and exploitability
5. Producing **actionable remediation** for the security team to mobilize on

Without validation, vulnerability scanners produce thousands of findings — most of which are mitigated by existing controls. BAS identifies *which* findings actually bypass your controls and represent real risk.

---

## Security Validation Concepts

### BAS vs Vulnerability Scanning
| | Vulnerability Scanning | BAS (BreachSim) |
|---|---|---|
| **What it finds** | Unpatched CVEs and misconfigurations | Gaps in security *control* coverage |
| **Frequency** | Periodic (weekly/monthly) | Continuous or on-demand |
| **Safe?** | Yes | Yes |
| **Mapped to ATT&CK?** | Partially | Fully |
| **Tests detection?** | No | Yes (SIEM/EDR) |
| **Actionable remediation?** | Patch the CVE | Enable this Splunk rule, turn on this EDR policy |

### BAS vs Purple Teaming
Purple teaming is a collaborative red/blue team exercise where red teamers execute attacks while blue teamers tune detection. It's highly valuable but expensive, slow, and human-bottlenecked.

BAS **automates the red team** — it runs every ATT&CK technique at machine speed. Purple teaming is where teams *validate and tune* based on BAS findings. BAS and purple teaming are complementary, not competitive.

### Control Validation
The goal isn't just to find vulnerabilities — it's to validate that your *controls* (the money you've already spent on security tools) are actually working as expected. "We have CrowdStrike deployed" is different from "CrowdStrike is *configured* to block credential dumping." BreachSim validates the latter.

---

## Features

| Feature | Description |
|---|---|
| **Threat Library** | 77 attack simulations across all 12 MITRE ATT&CK tactics |
| **Simulation Engine** | Probability-based prevention/detection evaluation against control profiles |
| **Scenario Runner** | Kill chain logic — blocked early stages stop the chain realistically |
| **Control Profiles** | 4 built-in profiles (SMB Minimal → Federal Hardened) + custom JSON |
| **Gap Analysis** | Prioritized list of uncovered attack techniques sorted by risk score |
| **MITRE Mapper** | Full ATT&CK matrix text visualization with coverage percentages |
| **Score Engine** | Severity-weighted Overall, Prevention, and Detection scores (0-100) |
| **Trend Tracker** | Historical score storage and drift detection between runs |
| **Remediation Engine** | Vendor-specific recommendations filtered to your deployed stack |
| **HTML Reports** | Full technical report + executive summary with Jinja2 templates |
| **6 Attack Scenarios** | Complete kill chains: Ransomware, APT, Insider, Phishing, Supply Chain, Cloud |
| **CLI** | Full-featured `python -m breachsim` interface |
| **53 Unit Tests** | Full test coverage — all passing |

---

## Threat Library

77 attack simulations organized by MITRE ATT&CK tactic. Every attack includes:
- Full MITRE technique mapping (T####.###)
- Attack indicators (process, network, registry, file, event IDs)
- Prevention control mappings with effectiveness scores by capability
- Detection control mappings with SIEM/EDR rule descriptions
- Immediate remediation actions
- Vendor-specific recommendations (Splunk, CrowdStrike, Palo Alto, Microsoft Defender, etc.)

### Library Statistics

| Tactic | ID | Attacks |
|---|---|---|
| Initial Access | TA0001 | 8 |
| Execution | TA0002 | 7 |
| Persistence | TA0003 | 7 |
| Privilege Escalation | TA0004 | 6 |
| Defense Evasion | TA0005 | 7 |
| Credential Access | TA0006 | 6 |
| Discovery | TA0007 | 6 |
| Lateral Movement | TA0008 | 6 |
| Collection | TA0009 | 6 |
| Exfiltration | TA0010 | 6 |
| Command and Control | TA0011 | 6 |
| Impact | TA0040 | 6 |
| **Total** | | **77** |

**By Severity:** Critical: 14 | High: 42 | Medium: 19 | Low: 2

### Sample Attack Definition

```json
{
  "id": "BSIM-IA-001",
  "name": "Spearphishing with Malicious Attachment (DOCM)",
  "mitre_technique": "T1566.001",
  "severity": "high",
  "attack_vector": "email",
  "indicators": {
    "process": ["WINWORD.EXE spawning powershell.exe"],
    "event_ids": [4688, 1, 11]
  },
  "prevention_controls": {
    "email_gateway": {"capability": "attachment_sandbox", "effectiveness": 85}
  },
  "detection_controls": {
    "edr": {"rule": "Suspicious Office child process", "effectiveness": 90}
  },
  "remediation": {
    "immediate": ["Block macro-enabled attachments at email gateway"],
    "vendor_specific": {
      "Splunk": "Add alert: `sourcetype=WinEventLog:Sysmon EventCode=1 ParentImage=*WINWORD.EXE Image=*powershell.exe`",
      "CrowdStrike": "Enable 'Suspicious Office Application Behavior' prevention policy"
    }
  }
}
```

---

## Attack Scenarios (Kill Chains)

Six complete multi-stage attack scenarios with realistic kill chain logic. If an early stage is blocked, the kill chain stops — just like in a real incident.

### 1. Ransomware Campaign

```
[Stage 1] Phishing Delivery (T1566.001)
     ↓ [email_gateway blocks?]
[Stage 2] Macro → PowerShell Execution (T1059.001)
     ↓ [EDR/AV blocks?]
[Stage 3] Disable AV / Clear Logs (T1562.001)
     ↓ [Tamper Protection?]
[Stage 4] Internal Network Recon (T1046)
     ↓ [NDR/IDS detects?]
[Stage 5] Privilege Escalation — UAC Bypass (T1548.002)
     ↓
[Stage 6] Credential Dump via Mimikatz (T1003.001)
     ↓ [Credential Guard / EDR?]
[Stage 7] Lateral Movement via PsExec (T1021.002)
     ↓ [Network segmentation?]
[Stage 8] Delete Shadow Copies (T1490)
     ↓ [ASR rule / EDR prevention?]
[Stage 9] File Encryption (T1486)  ← RANSOMWARE DEPLOYED
```

**Business Impact:** $5M+ ransom + $2-10M recovery costs

### 2. APT Lateral Movement

```
[Stage 1] Log4Shell Exploit (T1190)
[Stage 2] WMI Persistence (T1047)
[Stage 3] Process Injection → Beacon (T1055.001)
[Stage 4] C2 via Domain Fronting (T1071.001)
[Stage 5] BloodHound AD Enumeration (T1087.002)
[Stage 6] Kerberoasting (T1558.003)
[Stage 7] DCSync — Extract All Hashes (T1003.006)
[Stage 8] Golden Ticket (T1558.001) ← DOMAIN COMPROMISE
[Stage 9] Database Exfiltration (T1213)
[Stage 10] DNS Tunneling Exfil (T1048.003)
```

**Threat Actor:** APT29 / Cozy Bear style | **Dwell time:** 30+ days

### 3. Insider Threat

```
[Stage 1] Valid Account Abuse (T1078.003)
[Stage 2] Sensitive File Discovery (T1083)
[Stage 3] Network Share Collection (T1039)
[Stage 4] Database Export (T1213)
[Stage 5] Data Compression (T1560.001)
[Stage 6] USB Exfiltration (T1052.001)
[Stage 7] Log Tampering (T1070.001)
```

**Impact:** IP theft, GDPR/CCPA fines, competitive damage

### 4. Phishing Campaign (BEC)

```
[Stage 1] Credential Harvesting Phish (T1566.002)
[Stage 2] M365 Account Compromise (T1078.003)
[Stage 3] Email/Document Recon (T1083)
[Stage 4] Email Collection (T1114.002)
[Stage 5] Auto-Forwarding Rule (T1098.004)
[Stage 6] Ongoing Email Exfiltration (T1114.003)
```

**Impact:** $500K–$5M+ BEC wire transfer fraud

### 5. Supply Chain Attack

```
[Stage 1] Compromised Software Update (T1195.002)
[Stage 2] Signed Malware Masquerading (T1036.005)
[Stage 3] C2 via Cloud Service API (T1102.002)
[Stage 4] AD Enumeration (T1087.002)
[Stage 5] DCSync (T1003.006)
[Stage 6] Security Tool Data Collection (T1114.002)
[Stage 7] DNS Tunneling Exfil (T1048.003)
```

**Threat Actor:** SolarWinds-style | **Dwell time:** 14+ months average

### 6. Cloud Breach

```
[Stage 1] Stolen API Key — GitHub Exposure (T1078.003)
[Stage 2] Cloud Resource Enumeration (T1619)
[Stage 3] IAM Privilege Escalation (T1068)
[Stage 4] Disable CloudTrail Logging (T1070.001)
[Stage 5] S3 Data Collection (T1213)
[Stage 6] Lambda Backdoor Persistence (T1543.003)
[Stage 7] Cross-Account S3 Exfiltration (T1567.002)
```

**Impact:** Full AWS account compromise, $5–20M remediation

---

## Security Scoring Methodology

BreachSim uses a **severity-weighted scoring model** that ensures critical attack gaps have proportionally more impact on the score than low-severity gaps.

### Score Components

```
Overall Score = (Prevention Score × 0.55) + (Detection Score × 0.45)

Prevention Score = Σ(prevented_weight) / Σ(total_weight) × 100
Detection Score  = Σ(detected_weight) / Σ(non_prevented_weight) × 100

Severity Weights: critical=4, high=3, medium=2, low=1
```

**Why weight it?** A gap in Ransomware Encryption (critical) should matter 4× more to the score than a gap in a low-severity discovery technique. Unweighted scores over-represent low-severity attacks.

### Score Grades

| Score | Grade | Posture Label |
|---|---|---|
| 90-100 | A | Strong |
| 80-89 | B | Strong |
| 70-79 | C | Moderate |
| 60-69 | D | Weak |
| Below 60 | F | Critical Risk |

### Benchmark Context

| Percentile | Score Range |
|---|---|
| Top 10% | 85+ |
| Top 25% | 75+ |
| Industry Average | ~54 |
| Bottom 25% | < 35 |

---

## Security Control Profiles

### Built-in Profiles

| Profile | Controls | Score (demo) |
|---|---|---|
| `federal_hardened` | PA NGFW + CS Falcon Complete + Elastic SIEM + Proofpoint + F5 AWAF + Cisco NDR | ~69 |
| `enterprise_advanced` | PA NGFW + CS Falcon + Splunk ES + Proofpoint + Imperva WAF + Darktrace | ~65 |
| `enterprise_basic` | Fortinet + MDE + IBM QRadar + Cisco IronPort | ~49 |
| `smb_minimal` | SonicWall + Legacy AV + EOP Basic | ~3 |

### Custom Profile

Create your own `myorg.json`:

```json
{
  "profile_name": "My Organization",
  "profile_id": "MYORG",
  "description": "Custom security stack",
  "controls": {
    "firewall": {
      "vendor": "Check Point",
      "capabilities": ["stateful_inspection", "ips", "url_filtering"],
      "enabled_features": ["stateful_inspection", "ips"],
      "effectiveness_modifier": 0.80
    },
    "edr": {
      "vendor": "SentinelOne",
      "product": "Singularity",
      "capabilities": ["process_monitoring", "behavioral_detection", "ransomware_protection"],
      "prevention_mode": true,
      "effectiveness_modifier": 0.90
    },
    "siem": null,
    "email_gateway": null,
    "waf": null,
    "ndr": null,
    "endpoint_av": null
  }
}
```

---

## Quick Start

### Prerequisites

- Python 3.8+
- `pip install -r requirements.txt`

### Install

```bash
git clone https://github.com/edwardmarez/breachsim.git
cd breachsim
pip install -r requirements.txt

# Or install as package:
pip install -e .
```

### Run Demo

```bash
python -m breachsim demo
```

---

## CLI Usage

```bash
# Run full simulation against a built-in profile
python -m breachsim simulate --profile enterprise_advanced --output ./results/

# Run a specific attack scenario (kill chain)
python -m breachsim scenario --name ransomware_campaign --profile enterprise_advanced

# Show top 20 security gaps
python -m breachsim gaps --results ./results/simulation_ent-adv.json --top 20

# Display MITRE ATT&CK coverage matrix
python -m breachsim coverage --results ./results/simulation_ent-adv.json

# Show security posture score
python -m breachsim score --results ./results/simulation_ent-adv.json

# Compare two runs (track improvement over time)
python -m breachsim compare \
  --baseline ./results/simulation_ent-basic.json \
  --current ./results/simulation_ent-adv.json

# Get vendor-specific remediation (focused on Splunk + CrowdStrike)
python -m breachsim remediate \
  --results ./results/simulation_ent-adv.json \
  --vendor-focus "Splunk,CrowdStrike"

# Generate HTML technical report
python -m breachsim report \
  --results ./results/simulation_ent-adv.json \
  --format html --type full --output ./report/

# Generate executive summary
python -m breachsim report \
  --results ./results/simulation_ent-adv.json \
  --format html --type executive --output ./report/
```

---

## Sample Output

### Simulation Summary

```
──────────────────────────────────────────────────────────
  SIMULATION COMPLETE — Enterprise Advanced
──────────────────────────────────────────────────────────
  Total Attacks Simulated: 77
  Prevented:  28 (36.4%)
  Detected:   49 (100.0% of remaining)
  MISSED:     0 (GAPS)
──────────────────────────────────────────────────────────

[*] Security Posture Score:
  Overall Score:      65.1 / 100  [D]  Weak
  Prevention Score:   36.5 / 100
  Detection Score:   100.0 / 100
  Attacks:  Total=77  Prevented=28  Detected=49  Missed=0
```

### Scenario Kill Chain

```
══════════════════════════════════════════════════════════════════════
  SCENARIO: Ransomware Campaign
  THREAT ACTOR: LockBit-3.0 (Simulated)
  OUTCOME: BLOCKED
══════════════════════════════════════════════════════════════════════
  ●  Stage  1: Phishing Delivery                  [BSIM-IA-001] PREVENTED
  ○  Stage  2: Macro → PowerShell Execution       [BSIM-EX-001] SKIPPED
  ○  Stage  3: Disable AV / Clear Logs            [BSIM-DE-001] SKIPPED
  ...
```

### Profile Comparison

```
══════════════════════════════════════════════════════════════════════
  COMPARISON REPORT
══════════════════════════════════════════════════════════════════════
  Metric                    Baseline        Current         Delta
  ───────────────────────── ─────────────── ─────────────── ──────────
  Overall Score             49.5            65.1            +15.6
  Prevention Score          27.5            36.5            +9.0
  Detection Score           76.4            100.0           +23.6

  Profile A: Enterprise Basic (Grade: F)
  Profile B: Enterprise Advanced (Grade: D)
```

---

## Basic vs Advanced Profile Comparison

This comparison demonstrates the *value* of investing in a mature security stack.

| Metric | SMB Minimal | Enterprise Basic | Enterprise Advanced | Federal Hardened |
|---|---|---|---|---|
| **Overall Score** | 2.8 | 49.5 | 65.1 | 69.3 |
| **Grade** | F | F | D | D |
| **Missed Attacks** | 73/77 | 13/77 | 0/77 | 0/77 |
| **Posture** | Critical Risk | Critical Risk | Weak | Weak |

**Key observations:**
- The SMB Minimal profile misses **73 of 77** attack techniques — essentially undetected
- Moving from Basic to Advanced gains **+15.6 score points** and eliminates **13 gaps**
- Even the Advanced profile scores in the "Weak" range — demonstrating why security is a continuous journey
- The low scores reflect that *detection alone is not enough* — prevention is weighted at 55% of the overall score

---

## MITRE ATT&CK Coverage Matrix

```
╔══════════════════════════════════════════════════════════════════════════╗
║           BREACHSIM — MITRE ATT&CK COVERAGE MATRIX                      ║
╠══════════════════════════════════════════════════════════════════════════╣
║  ● = Prevented + Detected  ◐ = Detected Only  ○ = Prevented Only  ✗ = Gap ║
╚══════════════════════════════════════════════════════════════════════════╝

  [TA0001] Initial Access       Coverage: ████████████████████ 100.0%
      ●  T1566.001  Phishing: Spearphishing Attachment         [H]
      ●  T1566.002  Phishing: Spearphishing Link               [H]
      ◐  T1078.003  Valid Accounts: Local Accounts             [H]
      ●  T1190      Exploit Public-Facing Application          [C]
      ...

  [TA0010] Exfiltration         Coverage: ░░░░░░░░░░░░░░░░░░░░  0.0%
      ✗  T1048.003  Exfiltration Over Alternative Protocol     [H]
      ✗  T1041      Exfiltration Over C2 Channel               [H]
      ...

  OVERALL COVERAGE: 65.1%  |  ● Prevented: 28  ◐ Detected: 49  ✗ Missed: 0  |  Total: 77
```

---

## Remediation Engine

For each security gap, BreachSim generates:

1. **Generic immediate actions** — what to do right now regardless of vendor
2. **Vendor-specific recommendations** — exact rules, policies, and settings for *your* stack
3. **MITRE ATT&CK mitigation links** — link to official ATT&CK mitigation guidance
4. **Implementation effort estimate** — low/medium/high to help with prioritization

### Sample Remediation Output

```
#1. [CRITICAL] LSASS Memory Dump via Mimikatz
     Technique: T1003.001 | Tactic: Credential Access | Effort: medium
     ↳ Enable Windows Credential Guard to protect NTLM hashes
     ↳ Enable Protected Process Light (PPL) for lsass.exe
     ↳ Alert on Sysmon EventID 10 with TargetImage=lsass.exe

     [Splunk] Alert: sourcetype=Sysmon EventCode=10 TargetImage=*lsass.exe...
     [CrowdStrike] Enable 'Credential Dumping' prevention — highest priority detection
     [Microsoft Defender] Enable ASR rule 'Block credential stealing from Windows LSASS'
```

---

## File Structure

```
BreachSim/
├── breachsim/
│   ├── __init__.py
│   ├── __main__.py                        # python -m breachsim entry
│   ├── main.py                            # CLI commands
│   ├── utils.py                           # Shared helpers
│   ├── engine/
│   │   ├── simulation_engine.py           # Orchestrates full simulations
│   │   ├── control_evaluator.py           # Prevention/detection probability engine
│   │   └── scenario_runner.py             # Kill chain scenario runner
│   ├── library/
│   │   ├── threat_library.py              # Loads and queries attack library
│   │   ├── threats/                       # 12 tactic JSON files, 77 attacks total
│   │   └── scenarios/                     # 6 kill chain scenario JSON files
│   ├── controls/
│   │   ├── control_profile.py             # Parses control stack configurations
│   │   ├── profiles/                      # 4 built-in profile JSONs
│   │   └── vendors/                       # Vendor capability ratings
│   ├── analysis/
│   │   ├── gap_analyzer.py                # Gap identification and prioritization
│   │   ├── mitre_mapper.py                # ATT&CK matrix visualization
│   │   ├── score_engine.py                # Security posture scoring
│   │   ├── trend_tracker.py               # Historical score tracking
│   │   └── remediation_engine.py          # Vendor-specific recommendations
│   └── reporting/
│       ├── report_generator.py            # HTML/JSON report generation
│       ├── executive_report.py            # Executive summary builder
│       └── templates/                     # Jinja2 HTML templates
├── tests/
│   ├── test_simulation_engine.py          # 12 tests — all passing
│   ├── test_control_evaluator.py          # 10 tests — all passing
│   ├── test_gap_analyzer.py               # 11 tests — all passing
│   ├── test_score_engine.py               # 12 tests — all passing
│   └── test_remediation_engine.py         # 10 tests — all passing
├── results/                               # Generated simulation outputs
├── report/                                # Generated HTML reports
├── requirements.txt
├── setup.py
├── LICENSE
└── README.md
```

---

## Running Tests

```bash
# Run all 53 tests
python -m pytest tests/ -v

# Run specific test module
python -m pytest tests/test_simulation_engine.py -v

# Run with coverage
pip install pytest-cov
python -m pytest tests/ --cov=breachsim --cov-report=term-missing
```

**Test results:**
```
53 passed in 0.18s
```

All tests validate:
- Prevention/detection probability calculations
- Kill chain stage logic and scenario stopping conditions
- Gap analysis accuracy and priority ordering
- Score weighting and grade assignment
- Remediation recommendation filtering and vendor matching

---

## How It Relates to Picus SCV

[Picus Security Control Validation](https://www.picussecurity.com/) is a commercial BAS platform used by enterprise security teams globally. Key parallels between Picus SCV and BreachSim:

| Picus SCV | BreachSim Equivalent |
|---|---|
| 25,000+ TTPs in threat library | 77 fully-documented attacks across 12 tactics |
| 5,700+ threat actors | 6 threat actor-mapped attack scenarios |
| Security posture score | Severity-weighted 0-100 score with prevention/detection breakdown |
| MITRE ATT&CK matrix coverage | `coverage` command with full text matrix |
| Mitigation recommendations | Vendor-specific remediation engine |
| SIEM/EDR integration | Control profiles with vendor capability modeling |
| Continuous simulation | Re-run on any schedule; trend tracking across runs |
| Executive reporting | HTML executive summary and full technical report |
| Kill chain simulation | Scenario runner with realistic kill chain stop logic |

BreachSim demonstrates deep understanding of BAS concepts, MITRE ATT&CK methodology, security control evaluation, and enterprise security architecture — the same knowledge required to work with and around commercial BAS tools.

---

## Portfolio Context

BreachSim is the **capstone project** of a 16-project cybersecurity portfolio. It integrates concepts from:

- **SplunkForge / SigmaShield** — SIEM detection rules referenced throughout the remediation engine
- **NetProbe** — Network-level indicators (NDR, firewall) used in attack evaluations
- **YARAForge / MalwareLab** — Malware behavior patterns in the threat library
- **PhishHook** — Email gateway controls and phishing attack modeling
- **SOARPlaybook / IncidentCommander** — Incident response trigger conditions from scenario outcomes
- **ChainOfCustody / DiskForensics** — Forensic indicators in attack definitions (event IDs, registry, file paths)

---

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/add-cloud-attacks`)
3. Add attack definitions to the appropriate `threats/*.json` file following the schema
4. Add tests in `tests/`
5. Run `python -m pytest tests/ -v` — all must pass
6. Submit a pull request

### Adding New Attacks

Copy the attack definition schema from any existing `threats/*.json` file. All attacks require:
- `id`, `name`, `description`, `mitre_technique`, `severity`
- `prevention_controls` with `capability` and `effectiveness` (0-100)
- `detection_controls` with `rule` description and `effectiveness`
- `remediation.immediate` (list) and `remediation.vendor_specific` (dict)

---

## License

MIT License — see [LICENSE](LICENSE) for full text.

Copyright (c) 2024 Edward Marez

---

*BreachSim is designed for educational, research, and portfolio demonstration purposes. All attack simulations are safe, non-destructive behavioral simulations — no actual exploit code is included or executed.*
