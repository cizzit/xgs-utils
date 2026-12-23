# Sophos WAF log scripts

Two read-only shell scripts for reading Sophos Firewall WAF logs. They run directly on the firewall (SFOS) and need nothing installed.

| Script | Question it answers |
|---|---|
| `wafcheck.sh` | What is the WAF blocking, and which rules are behind it? |
| `wafaccess.sh` | Who got in, and what did a particular IP do? |

Most of this page covers `wafcheck.sh`. See [wafaccess.sh](#wafaccesssh) for the other.

> Unofficial. Not affiliated with, endorsed by or supported by Sophos.

## Why it exists

When the Sophos WAF breaks a published application, the answer is in `/log/reverseproxy.log`, but it's hard to read there:

- **One blocked request creates several log lines.** Rules add to an anomaly score, and a separate rule (`949110` or `959100`) does the blocking. The rule that blocked the request isn't the one you need to look at.
- **Several rules can sit behind one block.** Skipping only one of them may not fix it.
- **Not every 403 comes from a filter rule.** Skipping rule IDs won't fix the others.
- **The raw log is sensitive.** It can contain client IPs, hostnames, cookies, tokens and submitted data, so it needs redacting before you can share it.

`wafcheck.sh` groups the log lines by request, lists the rule IDs behind each block, and leaves most of the sensitive data out of the summary.

The aim is to skip as few rules as possible, rather than turning off whole categories of protection.

## Requirements

- Sophos Firewall with at least one WAF rule
- SSH access and the advanced shell

It has been run on SFOS v22 and v23. Other versions may work if the log format is the same.

## Installation

1. SSH to the firewall. In an HA pair, use the node currently handling traffic.
2. Open the advanced shell: option **5** (Device Management), then **3** (Advanced Shell).
3. Start a new file:

   ```sh
   cat > /tmp/wafcheck.sh
   ```

4. Paste in the full contents of `wafcheck.sh`.
5. Press **Enter** if the cursor isn't on a new line, then **Ctrl+D**.
6. Check that it pasted cleanly. No output means it's fine:

   ```sh
   sh -n /tmp/wafcheck.sh
   ```

`/tmp` may be cleared by a reboot or firmware update, so keep a copy elsewhere.

To remove it, run `rm /tmp/wafcheck.sh`. The same steps work for `wafaccess.sh`.

## Usage

```sh
# List sites with filter rule hits
sh /tmp/wafcheck.sh

# Summarise one site
sh /tmp/wafcheck.sh app.example.com

# Only count activity after a given log time
sh /tmp/wafcheck.sh app.example.com "2026-03-03 01:30:00"

# Show the last 20 matches for one rule (SENSITIVE)
sh /tmp/wafcheck.sh app.example.com -d 920370

# Read a different log file, such as an extracted older log
LOG=/path/to/reverseproxy.log sh /tmp/wafcheck.sh app.example.com
```

Times use the log's own clock, which may be UTC rather than local time. Each summary ends with the latest log time, ready to use in your next check.

## Example output

This was generated from made-up log lines:

```text
=== WAF filter check ===
Log covers:       2026-03-03 01:10:00 to 2026-03-03 03:08:00 (log time)
Blocked requests: 8

--- Rules that fired
ID       BLOCKED    HITS   IPS  TYPE      MESSAGE
920370         8       8     3  PROTOCOL  Argument value too long
942100         2       2     1  ATTACK    SQL Injection Attack Detected via libinjection

--- Rules behind each block (all IDs on a line | score | URL)
      6  920370 | score 5 | /api/reports/save
      2  920370 + 942100 | score 10 | /api/search

--- WAF blocks with no rule to show (why | URL) - check the raw log for these

--- Where each rule matched (ID | URL | parameter)
      6  920370 | /api/reports/save | ARGS:body
      2  942100 | /api/search | ARGS:query
      2  920370 | /api/search | ARGS:query

--- Rules that gave up on a large request (NOT matches, do not skip)

--- Blocked proxy page requests (blocked by | destination path)

--- 403s NOT caused by filter rules (reason | URL)
      9  - | /.env
```

Here, `920370` alone blocked six saves. The two searches also matched `942100`, an attack rule, so check those with `-d 942100` before changing anything.

## Reading the results

| Section | What it tells you |
|---|---|
| **Blocked requests** | Requests the WAF filter rules denied |
| **Over the limit but not blocked** | Requests that reached the blocking score but were let through, usually because the policy is in Monitor mode. Only shown when there are some. |
| **Rules that fired** | Each rule's blocked requests, total requests hit and number of client IPs |
| **Rules behind each block** | The rule IDs involved in each block, with the anomaly score. Start here. |
| **WAF blocks with no rule to show** | Requests the WAF refused where the script can't name the rule. See below. |
| **Where each rule matched** | The URL and parameter name, never the submitted value |
| **Rules that gave up on a large request** | Checks that ran out of processing limits. These aren't matches, so don't skip them. |
| **Blocked proxy page requests** | Where blocked `proxy.ashx`, `.jsp` or `.php` requests were going, for applications that use a proxy page |
| **403s NOT caused by filter rules** | Refusals that skipping rule IDs won't fix, such as blocked countries or an application's own 403s |

### WAF blocks with no rule to show

These are blocks you can't explain from the rest of the summary, so check the raw log. When there are any, a count also appears near the top.

| Reason shown | Meaning |
|---|---|
| `no matching rule line` | The log has a 403 marked `WAF Anomaly`, but no blocking entry for that client and URL |
| `blocked, but no rule ID logged` | The request was blocked, but no matching rule was logged for it |

Search the raw log for the URL. This output is **sensitive**:

```sh
grep -F '/the/url' /log/reverseproxy.log
```

### Rule types

| Type | What to do |
|---|---|
| `PROTOCOL` | Often a false positive if the URL and users are yours |
| `ATTACK` | Check the matches with `-d` first |
| `RESPONSE` | Check the server for a real error first |
| `SCANNER` | Normally leave on |
| `OTHER` | Look it up before skipping |

The script leaves `949110`, `959100`, `980130` and `980140` out of the rule lists. They handle scoring and reporting, so skipping them would undermine the WAF rather than fix a false positive.

## wafaccess.sh

`wafcheck.sh` covers blocks. This covers the rest: who was let in, and whether scanners got anything other than a refusal. Install it the same way, as `/tmp/wafaccess.sh`.

```sh
# Who got in to one site
sh /tmp/wafaccess.sh app.example.com

# Everything one IP did, across all sites
sh /tmp/wafaccess.sh -i 198.51.100.7

# The same for a range (end it with a dot)
sh /tmp/wafaccess.sh -i 198.51.100.

# Only after a given log time (works with either mode)
sh /tmp/wafaccess.sh app.example.com "2026-03-03 01:30:00"

# Read an older, compressed log without extracting it
zcat /path/to/log.gz | LOG=- sh /tmp/wafaccess.sh app.example.com
```

| Section | What it tells you |
|---|---|
| **Responses** | Requests by status code and reason |
| **Scanner-style requests NOT refused** | Paths such as `/.env` or `/.git` that got something other than a 4xx. Look at any 200. |
| **IPs that were let in** | Clients with a 1xx, 2xx or 3xx response, with first and last seen |
| **Failed logins** | 401 responses by IP |
| **Requests, WAF rules matched, User agents** | Shown with `-i` only |

- **The output is sensitive.** It always shows client IPs, and `-i` also shows your hostnames. Query strings and cookies are never shown.
- **A 200 isn't proof of a leak.** Some applications return their home page for any unknown path, so check what was actually sent.
- **The scanner list is a short set of common paths**, not a complete one. Sites that really use WordPress will show normal admin pages here.
- **Being let in isn't the same as logging in.** Loading a login page counts.

## Suggested workflow

1. Reproduce the problem and note the time.
2. Run the summary and find the affected URL under **Rules behind each block**.
3. Check the matches with `-d RULEID`. Look for known users and normal application data.
4. If it's a false positive, add the rule ID to the skip list in **that site's** protection policy.
5. Rerun with the time from the last summary to confirm the fix.

For a new site, start the policy in Monitor mode, use the application normally for a few days, fix any false positives, then switch to Reject.

**The script shows what is blocking, not whether it's safe to skip.** That decision is yours.

## Privacy

| Output | What it contains |
|---|---|
| **Site summary** | Leaves out client IPs, hostnames, cookies, query strings and submitted values. Masks email addresses in URLs and usernames in `/users/` paths. |
| **`-d` output** | Client IPs, full URLs and matched request data |
| **Site list** (no arguments) | Your real hostnames |

URL paths can still reveal names or internal details, so read through any output before sharing it.

## Limitations of wafcheck.sh

- **It's a snapshot.** It reads one log file each time and doesn't watch for new entries.
- **Older logs aren't included** unless you extract them and point `LOG` at each one.
- **Unexplained blocks are matched by client IP and URL**, not by a request ID. A block can be listed by mistake if its log lines fall either side of a log rotation or the time you entered, or if the two lines record the URL differently.
- **No blocks doesn't mean no attacks.** Some rules only log a warning. Check the `HITS` column as well.
- **Long lists are cut short** without a message. Each section shows its top 15 to 40 rows.
- **Uninspected paths won't show rule hits**, such as WebSocket paths set to Passthrough in v23.
- **It relies on the log format**, which Sophos could change in any release.

## Safety

Both scripts only read the log file. They don't change the firewall's configuration, write files or make network connections. Read them before running them, as you should with anything you paste into a firewall's shell.

## Credits

Written with the help of Claude (Anthropic).
