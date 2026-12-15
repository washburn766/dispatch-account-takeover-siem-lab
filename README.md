# SIEM Lab: Detecting a Dispatch Account Takeover in Splunk

**Scenario:** Lone Star Freight Lines (fictional) · **Tool:** Splunk Enterprise · **Focus:** detection, investigation, alerting

> This is a hands-on lab built on a synthetic log. The company, users and events are made up, and every outside IP address comes from ranges reserved for documentation (RFC 5737), so nothing here points at a real network.

---

## The problem

Lone Star Freight Lines is a 150-truck carrier that runs dispatch 24/7 through a web app called **LSFL-Dispatch**. Dispatchers use it to view and assign loads, message drivers and manage the carrier list. Whoever controls a dispatch account can redirect freight.

The question for this lab: **using one week of sign-in and activity logs, can a SIEM catch an account takeover, show exactly what the attacker did, and alert on it next time?**

## Tools and data

| Item | Detail |
|---|---|
| SIEM | Splunk Enterprise (60-day trial), installed locally |
| Log | [`lsfl_dispatch_auth.csv`](lsfl_dispatch_auth.csv), 1,382 events, Nov 30 to Dec 6, 2026 |
| Fields | timestamp, user, src_ip, src_country, event, status, reason, user_agent, session_id, detail |
| Users | 11 dispatch and operations accounts, office network 10.20.1.x |
| Searches | [`searches.spl`](searches.spl), six SPL searches with notes |

## What I did

1. Installed Splunk Enterprise and loaded the CSV through Add Data, using the `csv` source type, the file's timestamp column as event time, and the `main` index.
2. Ran six searches, moving from a broad overview to a single attacker session.
3. Saved the brute-force search as a scheduled alert and confirmed it fired.
4. Built a one-page dashboard of the three views that matter most.
5. Built a timeline of the attack and mapped it to MITRE ATT&CK.

### The six searches

| # | Search | What it showed |
|---|---|---|
| 1 | Overview of every event type | 1,382 events: 87 failed logins, 69 successful, plus two load reassignments, one roster export and one password change |
| 2 | Failed logins by source and user | One outside address, **203.0.113.45**, had 49 failures on `jdispatch` and 3 on each of the other 10 users. Office addresses had one failure each at most. |
| 3 | 10+ failures from one address in 5 minutes | **One hit:** Dec 3, 2:10 AM, 203.0.113.45, 79 failures against 11 users. No office address came close. |
| 4 | Accounts where failures turned into a success | **jdispatch:** 50 failures, 7 successes, from 3 addresses, one of them never seen failing (198.51.100.77) |
| 5 | Successful logins from outside the US | One: jdispatch from **198.51.100.77 (Romania)**, user agent `python-requests/2.31`, session **S1069** |
| 6 | Everything in session S1069 | The attacker's full 16-minute visit (timeline below) |

![Overview](screenshots/01-overview.png)
![Failed logins by source](screenshots/02-failed-logins-by-ip.png)
![Brute-force detection](screenshots/03-brute-force-detection.png)
![Failures then success](screenshots/04-failures-then-success.png)
![Foreign login](screenshots/05-foreign-login.png)
![Attacker session](screenshots/06-attacker-session.png)

### The alert

Search 3 is saved as **LSFL Brute Force - Failed Logins by Source IP**. It runs hourly, fires when it returns any result, and records the hit in Triggered Alerts at High severity. It fired on the Dec 3 attack on its first run. Because this lab replays a past week of data, I disabled the alert after the test so it would not refire on the same event every hour.

![Triggered alert](screenshots/07-triggered-alert.png)

### The dashboard

I built a one-page Splunk dashboard, **LSFL Dispatch Logins**, so the week can be read at a glance. Its source is in [`dashboard.xml`](dashboard.xml).

| Panel | What it shows |
|---|---|
| Failed logins over time (per hour) | A flat line of ordinary office typos, then one spike of 79 failures at 2 AM on Dec 3 |
| Top 5 source addresses | 203.0.113.45 alone accounts for 90.8% of the week's failed logins |
| Successful logins from outside the US | The single takeover login: jdispatch from 198.51.100.77 (RO) with a `python-requests` user agent |

![Dashboard](screenshots/08-dashboard.png)

## Findings

### Attack timeline, Thursday Dec 3, 2026 (Central time)

| Time | Source | What happened |
|---|---|---|
| 2:10 to 2:14 AM | 203.0.113.45 | Password spray (3 wrong passwords against all 11 accounts), then brute force (46 more against `jdispatch`): 79 failures in under 5 minutes, all from a Python script |
| 2:18:51 | 198.51.100.77 (RO) | Successful login as `jdispatch`, 4 minutes after the last failure, from a new address |
| 2:20 to 2:24 | 198.51.100.77 | Viewed loads LSFL-44120, 44121 and 44188 |
| 2:26 | 198.51.100.77 | **Exported the driver roster (212 rows)** |
| 2:27 and 2:29 | 198.51.100.77 | **Reassigned loads LSFL-44188 and 44190 to UNKNOWN-CARRIER-77** |
| 2:31 | 198.51.100.77 | **Changed the jdispatch password**, locking out the real dispatcher |
| 2:34 | 198.51.100.77 | Logged out |

### What it means

- **The attacker guessed the jdispatch password, then switched addresses to use it.** The guessing came from one IP and the login from another, which can defeat a rule that only watches failures followed by success from the same address.
- **A script, not a person, logged in.** Every legitimate login in the week used Chrome on Windows. `python-requests` in the user agent is a strong signal on its own.
- **This is a freight-fraud pattern.** Reassigning loads to an unknown carrier is how double-brokering and cargo theft start, and a driver roster typically holds names and contact details that can be used for further fraud. The password change bought the attacker time.
- **The detection was clean.** Over the full week, the 10-in-5-minutes threshold caught the attack and produced no false positives. The office's 8 ordinary failed logins never came close.

### MITRE ATT&CK mapping

| Technique | ID | Evidence |
|---|---|---|
| Brute Force | T1110 | 46 failures against jdispatch in under 5 minutes |
| Password Spraying | T1110.003 | 3 attempts against each of 11 accounts from one address |
| Valid Accounts | T1078 | Successful login with the guessed jdispatch password |
| Account Access Removal | T1531 | Password changed to lock the real dispatcher out |

## Remediation

| Priority | Control | Why |
|---|---|---|
| 1 | **MFA on all LSFL-Dispatch logins** | A guessed password alone would not have been enough |
| 2 | **Account lockout** after repeated failures (for example 10 in 15 minutes) | Stops brute force before it succeeds |
| 3 | **Block logins from outside the US** unless approved in advance | The takeover login came from Romania |
| 4 | **Second approval to reassign a load to a new carrier** | Directly stops the fraud step, even with a stolen account |
| 5 | **Alert on driver roster exports** and on script user agents | The week's only roster export and only script logins all came from the attacker |
| 6 | Reset `jdispatch`, review loads 44188 and 44190, notify affected drivers | Incident cleanup for this event |

## Files

```
project-3-siem-lab/
├── README.md
├── dashboard.xml
├── searches.spl
├── lsfl_dispatch_auth.csv
└── screenshots/
    ├── 01-overview.png
    ├── 02-failed-logins-by-ip.png
    ├── 03-brute-force-detection.png
    ├── 04-failures-then-success.png
    ├── 05-foreign-login.png
    ├── 06-attacker-session.png
    ├── 07-triggered-alert.png
    └── 08-dashboard.png
```

## Next steps

- Add a second log source (Windows sign-in events) and a search that spans both
- Repeat searches 2 and 4 in SQL (SQLite) to show the same analysis outside a SIEM
