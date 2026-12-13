# Windows Security Event Log Triage Tool

> **Educational SOC Analyst Workbench • 100% Client-Side Browser Analysis**
> 
> A beginner-friendly, privacy-preserving cybersecurity project designed to teach students and aspiring Security Operations Center (SOC) analysts how to investigate, correlate, and triage Windows Security Event Logs.

---

## 🛡️ Privacy Guarantee

> **Your Windows security logs are analysed locally in your browser. Files are not uploaded or transmitted anywhere.**

- **Zero Remote Uploads:** The application does not contact any server, database, external API, or cloud provider.
- **Zero Tracking:** No analytics, cookies, telemetry, advertising, or external dependencies are included.
- **Offline Capable:** You can disconnect your computer from the internet completely, and the tool will continue to function.

---

## 📌 Project Purpose

In enterprise environments, Windows workstations and Active Directory domain controllers generate millions of event logs every day. Junior SOC analysts face a critical challenge: **distinguishing routine administrative and employee activity from genuine security anomalies without drowning in alert fatigue.**

Commercial SIEM (Security Information & Event Management) tools like Splunk, Microsoft Sentinel, and Elastic can be complex, expensive, and intimidating for beginners. 

**This tool bridges that gap** by providing an intuitive, transparent desktop workbench where students can:
1. Export logs from their own Windows laptop or lab environment.
2. Upload the CSV into the browser.
3. Observe how a SOC correlation engine connects individual log events into multi-step attack narratives.
4. Understand **why** an activity matters, **what benign explanations exist**, and **what concrete investigation steps** an analyst must take next.

---

## 🔍 Core Philosophy: Triage vs. Proof of Compromise

> [!IMPORTANT]
> **A detection is a reason to investigate, not proof that an attacker is present.**
> One security event rarely tells the entire story. Analysts build context by correlating multiple events across identities, systems, and time.

This tool **never claims** that an event proves a computer was compromised, nor does it produce misleading "AI probability percentages" (e.g. *92% malicious*). Instead, it assigns an **explainable investigative score** based on transparent operational signals to help analysts prioritize their work queue.

---

## 🚀 Quick Start: Running Locally (Zero Installation)

**Nothing needs to be installed.** No Node.js, Python, npm, or browser extensions are required.

### Method 1: Direct Browser Launch (Simplest)
1. Download or clone this repository to your computer.
2. Open the folder `d:\windows event viewer\` (or wherever you extracted it).
3. **Double-click `index.html`** to launch it in any modern browser (Microsoft Edge, Google Chrome, Mozilla Firefox, or Brave).

### Method 2: Local Static Web Server (Optional)
If you prefer running via a local web server:
```powershell
# Using Python (built into many developer machines)
cd "d:\windows event viewer"
python -m http.server 8000
# Then visit http://localhost:8000 in your browser
```

---

## 📂 Exporting Events from Windows Event Viewer

To triage real events from your own Windows system:

### Graphical Interface (GUI) Method
1. Press <kbd>Win</kbd> + <kbd>R</kbd>, type `eventvwr.msc`, and press **Enter** to open Windows Event Viewer.
2. In the left navigation tree, expand **Windows Logs** and select **Security**.
3. *(Recommended to limit file size)* In the right **Actions** pane, click **Filter Current Log...**. In the `<All Event IDs>` box, specify relevant IDs:
   ```text
   4624, 4625, 4720, 4726, 4728, 4732, 1102, 4688
   ```
4. Click **OK**, then in the right pane click **Save Filtered Log File As...**.
5. In the file save dialog, select **CSV (Comma Delimited) (*.csv)** from the *Save as type* dropdown.
6. Drag and drop the saved CSV into this triage tool!

### Fast PowerShell One-Liner (Run as Administrator)
```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4720,4726,4728,4732,1102} -MaxEvents 500 | 
  Select-Object TimeCreated, Id, LevelDisplayName, Message | 
  Export-Csv -Path "$HOME\Desktop\SecurityEvents.csv" -NoTypeInformation
```

---

## 🎯 Supported Event IDs

| Event ID | Standard Name | Default Priority | Plain-English Explanation |
| :---: | :--- | :---: | :--- |
| **4624** | Successful Logon | `Informational` | An account authenticated successfully. Key context: Logon Type (e.g. Type 2 = Console, Type 3 = Network share, Type 10 = RDP). |
| **4625** | Failed Logon | `Informational` | An authentication attempt failed. Sub-status codes identify bad passwords (`0xC000006A`) or unknown users (`0xC0000064`). |
| **4720** | User Account Created | `Medium` | A new Windows user was provisioned. Analysts verify whether an approved IT change ticket exists. |
| **4726** | User Account Deleted | `Low` | A user account was deleted from the system (routine de-provisioning or defense evasion). |
| **4728** | Added to Global Group | `Medium` | A user was added to a global security group (e.g. Domain Admins on Active Directory). |
| **4732** | Added to Local Group | `Medium` | A user was added to a local security group (e.g. local Administrators or Remote Desktop Users). |
| **1102** | Security Audit Log Cleared | `High` | The Security event log was cleared (e.g. via `wevtutil cl Security`). Strongly associated with defense evasion. |
| **4688** | Process Created | `Informational` | A program was launched. If command-line auditing is enabled, displays full command execution parameters. |
| **4104** | PowerShell Script Block | `Low` | Captured script block code. Highlighted when encoded or obfuscated strings (`FromBase64String`, `-enc`) are detected. |
| **7045** | New Service Installed | `Medium` | A new Windows service was registered. Attackers frequently create services for elevated persistent access. |

---

## 🧠 Correlation Rules & SOC Logic

Instead of treating each log entry as an isolated event, this tool applies multi-event correlation logic:

### Rule 1: Repeated Failed Logons (Spike Detection)
- **Condition:** Multiple Event ID 4625 events occur for the same account, exceeding the configured threshold (default: 5).
- **Why this matters:** Indicates automated password guessing, dictionary attacks, or misconfigured service credentials.
- **Benign explanation:** An employee forgot their password or an automated backup script continues using an expired token.

### Rule 2: Password Guessing Followed by Success
- **Condition:** A cluster of failed logons (4625) for an account is followed chronologically by a successful logon (4624) for that same account.
- **Why this matters:** Suggests an attacker may have brute-forced credentials until finding the valid password.
- **Benign explanation:** The legitimate employee simply mistyped their password a few times before remembering it.

### Rule 3: Account Created Then Privileges Added
- **Condition:** An account is created (4720) and subsequently added to a security group (4728 or 4732), especially privileged groups like `Administrators`.
- **Why this matters:** Creating a new account and immediately elevating its rights is a hallmark persistence and privilege escalation technique.
- **Benign explanation:** Routine IT onboarding of a new system administrator or engineer.

### Rule 4: Security Audit Log Cleared
- **Condition:** Event ID 1102 appears in the log.
- **Why this matters:** High-priority defense evasion indicator. Attackers wipe logs to blind security monitoring.
- **Benign explanation:** Lab cleanup, testing scripts, or system image preparation.

### Rule 5: Administrative & Privilege Activity Timeline
- **Condition:** Collates all sensitive operations (4720, 4726, 4728, 4732, 7045, 1102) into a dedicated chronological timeline for rapid review.

---

## 📊 Explainable Investigative Scoring

Rather than displaying a "black-box" percentage, the tool calculates an educational prioritisation score (0 to 100+):

| Signal Detected | Points Contributed |
| :--- | :---: |
| **Security Audit Log Cleared (1102)** | `+30` |
| **Password Guessing Followed by Success** | `+25` |
| **New Account Elevated to Privileged Group** | `+25` |
| **Repeated Failed Logons (Threshold met)** | `+15` |
| **Obfuscated PowerShell Execution** | `+15` |
| **Sensitive Group Modification (Uncorrelated)** | `+15` |
| **New Service Installed (7045)** | `+10` |
| **Standard User Account Created (4720)** | `+5` |

**Priority Bands:**
- **0 – 15:** Low Investigative Priority
- **16 – 44:** Medium Investigative Priority
- **45+:** High Investigative Priority

---

## 🎬 Recruiter & Interview Demo Guide

To demonstrate this project in an interview or video walkthrough, follow this 5-step narrative to highlight how context transforms raw data into actionable intelligence:

1. **Step 1: Click "Normal Activity"**
   - *Observation:* The dashboard shows mostly Informational events (4624 logons and 4688 process creations).
   - *Talking point:* "A well-tuned triage tool doesn't cry wolf on routine daily computing. Notice the score remains Low and no high-severity alerts fire."
2. **Step 2: Click "Password Guessing"**
   - *Observation:* Multiple failed logins (4625) followed by a successful login (4624) trigger a High Priority alert.
   - *Talking point:* "An analyst wouldn't necessarily panic over a single failed login. But when we correlate six consecutive failures from `192.168.1.45` followed immediately by a successful logon for `jsmith`, we now have a compelling reason to investigate."
3. **Step 3: Click "Privilege Escalation"**
   - *Observation:* Account `temp-admin` is created (4720) and added to `Administrators` (4732).
   - *Talking point:* "Here the tool correlates identity across event types. Event 4720 alone is routine. Event 4732 alone is routine. But when a brand new account is instantly granted local administrator rights, investigative priority rises."
4. **Step 4: Click "Mixed SOC Incident"**
   - *Observation:* Multi-stage incident with brute force, privilege escalation, suspicious service creation, encoded PowerShell, and audit log clearing (1102).
   - *Talking point:* "Here we observe an end-to-end incident. The attacker brute-forced `svc-backup`, established backdoor account `sys-updater`, installed a persistence service, executed encoded PowerShell, and attempted to hide their tracks by clearing the audit log."
5. **Step 5: Adjust the Failed Logon Threshold Slider**
   - *Observation:* Drag the slider from 5 to 3 and watch findings recalculate instantly in real-time.
   - *Talking point:* "Real SOC environments tune their detection thresholds according to asset criticality and noise baselines. The tool allows analysts to customize these parameters on the fly."

---

## ⚠️ Known Technical Limitations

1. **Audit Policy Dependency:** If advanced auditing is disabled in Windows Group Policy (`auditpol /get /category:*`), certain events (like command line auditing in 4688) will not be recorded by Windows.
2. **CSV Locale Formatting:** Windows Event Viewer exports dates based on the host OS regional settings (e.g. US `MM/DD/YYYY` vs UK/EU `DD/MM/YYYY`). The parser handles both standard ISO and common locale formats, but degrades gracefully to sequential order if non-standard date formats are encountered.
3. **Browser Memory Bounds:** Extremely large CSV files ($>50\text{ MB}$ or $>100,000$ rows) can stress browser memory. Filtering events prior to export in Event Viewer is recommended.

---

## 🔮 Roadmap & Future Improvements (Post-V1)

- [ ] Native raw binary `.evtx` parser support in JavaScript (WebAssembly / Web Workers).
- [ ] Sysmon (System Monitor) event integration (Event IDs 1, 3, 7, 8, 10, 11).
- [ ] Direct mapping of findings to the MITRE ATT&CK® Enterprise Framework.
- [ ] Interactive Process Tree visualizer for parent-child process relationships.
- [ ] Sigma rule translation and detection engine.
- [ ] One-click exportable PDF incident triage summary report for senior analysts.

---

## 📜 Educational Disclaimer & License

This project is built solely for educational, academic, and training purposes. The findings produced by this tool represent initial triage indicators and should not be used as the sole basis for disciplinary or legal decisions.

Released under the **MIT License**.
