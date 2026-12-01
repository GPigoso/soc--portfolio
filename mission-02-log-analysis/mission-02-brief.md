# Mission 02: Linux Authentication Log Analysis

**Role:** SOC Analyst L1
**Alert received:** "Multiple failed SSH logins followed by a successful login" on `web-srv-01` (production web server).
**Evidence:** `auth.log` (Linux authentication log, 16 Nov 2026)
**Tools:** only the terminal (`grep`, `awk`, `sort`, `uniq`, `cut`, `wc`, `less`). No Splunk needed. Real SOC analysts do this on servers every week.

## Rules
- Answer in your own words, in English, as short as possible.
- For every answer, **paste the command you used**. An answer without a command is not evidence.
- No guessing. If the log does not prove it, write "probable".

## Warm-up (read the format first)
Open the file with `less auth.log` and read 20 lines. Identify: date, host, process, message. What do `sshd`, `sudo`, `CRON`, `useradd` mean?

## Tasks

1. **Scope.** How many lines does the file have? What is the time range (first and last event)?
2. **Noise vs. signal.** List the unique source IPs that appear in failed logins, with the count of attempts per IP, sorted from highest to lowest.
3. **Attacker identification.** Which IP is the main suspect? Why? Give 2 pieces of evidence (not only "many attempts").
4. **Users targeted.** Which usernames did the attacker try? Which ones were valid users and which were `invalid user`? What does this tell you about the attacker (targeted or automated)?
5. **Timeline of the brute force.** When did the first attempt from the attacker happen? When did the last failure happen? How long did it last? What was the attempts-per-minute rate?
6. **The compromise.** Did the attacker log in successfully? Which account, at what time, from which port? How many failures came before success?
7. **Post-exploitation.** What did the attacker do after logging in? List every command and action in order, with the time. For each one, explain in one line why it is dangerous.
8. **Persistence.** Find at least two ways the attacker is trying to stay in the system. Is there a later login that proves it worked? From which IP?
9. **False positives.** Two other IPs appear with failed logins. Are they part of the attack? Justify.
10. **MITRE ATT&CK.** Map each stage (brute force, valid account, command execution, account creation, scheduled task, credential access, ingress tool transfer) to a technique ID.
11. **Decision.** Write what you would do as L1, in order: identify, verify, contain, escalate. Remember: **account first**, because the login succeeded. Which severity (Low/Medium/High/Critical) and why?
12. **Ticket.** Write `INC-0002-ticket.md` with: summary, timeline, evidence (commands), impact, actions, recommendations. Use "probable" where the log does not prove it, and mask any password-like data.

## Bonus
- Which single `grep` command shows only attacker events, in order?
- Why is `Accepted password` after many failures more dangerous than only failures?
- What control would have prevented this (think: SSH config, MFA, fail2ban, firewall)?

## Delivery
Send me your answers task by task, or all at once. I will correct you like a senior analyst: I will not give you the answers.
