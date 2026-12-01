# Mission 02: Linux Authentication Log Analysis

SOC L1 training exercise: investigate an alert for **multiple failed SSH logins followed by a successful login** on a production web server (`web-srv-01`).

> **Note:** `auth.log` is a **synthetic log** created for training. It does not come from a real incident.

## Scenario

An alert shows many failed SSH logins from one IP, followed by a successful login. The goal is to find out what happened, whether the server was compromised, and what to do next.

## What I did

- Analyzed a 733-line Linux `auth.log` using only the terminal (`grep`, `awk`, `sort`, `uniq`, `wc`).
- Identified the attacking IP, the usernames it tried, and the attack rate (118 failed attempts in 3 min 41 s, about 32 per minute).
- Confirmed the compromise of the `deploy` account and reconstructed the post-exploitation timeline (privilege checks, `/etc/shadow` read, script download, new `sudo` account, modified root crontab).
- Found a later login with the attacker-created account from a new IP.
- Separated noise from the incident: one internet scanner and one legitimate user with a typing error.
- Mapped each stage to MITRE ATT&CK and defined the containment steps (identify, verify, contain, escalate).

## Files

| File | Description |
|---|---|
| [`INC-0002-ticket.md`](INC-0002-ticket.md) | Incident ticket: summary, severity, timeline, evidence, MITRE ATT&CK, impact, actions, recommendations |
| [`mission-02-brief.md`](mission-02-brief.md) | The exercise brief |
| [`auth.log`](auth.log) | Synthetic log used in the investigation |

## Skills practiced

Log analysis, brute-force detection, incident timeline, MITRE ATT&CK mapping, false-positive triage, containment planning, incident reporting.

## Tools

Linux terminal: `grep`, `awk`, `sort`, `uniq`, `wc`, `less`.
