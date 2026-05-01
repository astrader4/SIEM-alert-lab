# SIEM Alert Lab – Excessive Failed Login Detection

A hands-on SIEM lab built in Splunk Cloud that ingests Windows failed login data, queries it using SPL (Splunk Processing Language), and implements a threshold-based alert rule to detect excessive failed login activity on a single host.

This project is the third in a series of security-focused labs building toward a SOC analyst skill set:
- Project 1: [Windows Failed Login Analyzer](https://github.com/astrader4/windows-failed-login-analyzer) – parsed and normalized Event ID 4625 logs using Python
- Project 2: [SOC-Style Detection](https://github.com/astrader4/SOC-style-detection) – applied detection logic and assessment tagging to classified login events
- **Project 3 (this repo):** Ingested the normalized output into a real SIEM and built a live alert rule

---

## What It Detects

This alert fires when a single computer generates **5 or more failed login events** within the search window.

In a real environment, this pattern can indicate:
- A brute force attack against a local or domain account
- A misconfigured service repeatedly failing authentication
- A compromised credential being tested against a system

The alert is threshold-based — a common and foundational detection pattern used in SOC environments.

---

## Why This Matters

Excessive failed logins are one of the most reliable early indicators of an attack in progress. In a SOC context, this type of alert would be triaged by an analyst who would:
1. Confirm whether the source is internal or external
2. Review the associated usernames and failure reasons
3. Escalate or close based on context (e.g., known service account vs. unknown user)

Building this in a real SIEM — not just a script — demonstrates the full pipeline from raw log data to actionable alert.

---

## Data Source

The input data is `failed_logins_normalized.csv`, the normalized output from Project 1. It contains parsed Windows Event ID 4625 (failed logon) records with the following fields:

| Field | Description |
|---|---|
| `computer` | Hostname where the failed login occurred |
| `event_origin` | LOCAL or REMOTE classification |
| `subject_username` | Account that attempted authentication |
| `failure_reason` | Human-readable failure code |
| `logon_type` | Logon type (e.g., Interactive, Network) |
| `ip_address` | Source IP address |
| `assessment` | LIKELY_BENIGN or REVIEW tag from Project 2 |
| `timestamp_utc` | Event timestamp |

---

## SIEM Environment

- **Platform:** Splunk Cloud (Free Trial)
- **Index:** default (main)
- **Source type:** csv
- **Data ingested via:** Splunk Cloud Upload (Add Data → Upload)

---

## SPL Query

The following Splunk Processing Language query powers the alert:

```spl
source="failed_logins_normalized.csv" | stats count by computer | where count >= 5
```

**What it does:**
1. Filters events to only those from the normalized failed login dataset
2. Groups events by computer (hostname)
3. Counts the number of failed login events per computer
4. Returns only computers that exceed the threshold of 5 failures

---

## Alert Configuration

| Setting | Value |
|---|---|
| **Alert Name** | Excessive Failed Logins - Threshold Alert |
| **Alert Type** | Scheduled |
| **Schedule** | Hourly, at 0 minutes past the hour |
| **Trigger Condition** | Number of Results is greater than 0 |
| **Trigger** | Once |
| **Action** | Log Event |
| **Description** | Fires when a single computer generates 5 or more failed login events. Indicates potential brute force or misconfigured service. |

The query itself enforces the threshold (`where count >= 5`), so any result returned means the condition has been met. The trigger condition "greater than 0 results" is intentional — if the query returns anything, the alert should fire.

---

## Results

Running the query against the dataset returned:

| computer | count |
|---|---|
| AkanesPC | 13 |

AkanesPC generated 13 failed login events — all classified as LOCAL origin, consistent with system process authentication noise identified in Projects 1 and 2. In a production environment, an analyst would review this result and likely close it as a known benign pattern after confirming the source processes (svchost.exe) and failure reason (Account policy / authentication restriction).

---

## How This Would Be Used in a SOC Context

1. **Alert fires** → Splunk logs the event and notifies the on-call analyst
2. **Analyst opens the alert** → Reviews the triggering query results (which computer, how many failures, what timeframe)
3. **Analyst pivots** → Searches for associated fields: username, failure reason, logon type, process name
4. **Analyst assesses** → Is this a known service account? Is the IP internal or external? Has this host triggered before?
5. **Analyst closes or escalates** → Documents the finding in the ticketing system

This lab simulates steps 1 and 2 of that workflow using real SIEM tooling.

---

## Project Series

| Project | Focus | Status |
|---|---|---|
| Project 1 | Python log parser – Event ID 4625 | ✅ Complete |
| Project 2 | SOC-style detection and assessment tagging | ✅ Complete |
| Project 3 | SIEM ingestion and threshold alert rule | ✅ Complete |
| Project 4 | Automation script for log processing | 🔜 July 2026 |
| Project 5 | AI-assisted log classification demo | 🔜 September 2026 |
| Project 6 | Capstone portfolio cleanup | 🔜 November 2026 |