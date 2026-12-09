# web-log-analyzer

A Python command-line tool that scans a web server access log (Apache/Nginx combined format) and flags signs of reconnaissance and attack. It is meant for a blue-team or SOC analyst who wants a quick first pass over a log before digging in by hand.

## What it detects

- **404 floods:** IPs with at least `<threshold>` "Not Found" responses. A pattern of 404s from one IP is a sign of directory enumeration, where an attacker guesses at hidden pages like `/admin` or `/backup.zip`.
- **Suspicious paths:** requests whose URL contains a known-bad pattern (`/.env`, `/wp-admin`, `../`). These target secret files, admin panels, or path traversal.
- **Scanner tools:** requests whose user-agent names a known attack tool (`sqlmap`, `nikto`), matched without regard to upper/lower case.
- **404 bursts:** IPs with at least `<burst limit>` 404s inside any `<window>`-second span. Speed is the giveaway: a real user might hit a few broken links over a day, but not 5 missing pages in 10 seconds. Automated tools like gobuster and dirb do exactly that.

## How to run

```
python3 analyzer.py <log file> <threshold> <burst limit> <window>
```

- `<log file>`: path to the access log to scan.
- `<threshold>`: total 404s across the whole log an IP needs before it is flagged as a flood (a whole number).
- `<burst limit>`: the number of 404s an IP needs inside the window to be flagged as a burst (a whole number).
- `<window>`: the length of that window, in seconds (a whole number).

Example (flag 3+ total 404s, or 3+ 404s within 10 seconds):

```
python3 analyzer.py sample_access.log 3 3 10
```

The tool prints a usage message if arguments are missing, and a clear error if the threshold, burst limit, or window is not a number, or the file does not exist.

## Example output

```
python3 analyzer.py sample_access.log 3 3 10
404 FLOODS ( 3 +):
203.0.113.50
SUSPICIOUS PATHS:
192.0.2.44 /wp-admin/
192.0.2.44 /.env
192.0.2.44 /../../etc/passwd
SCANNERS:
198.51.100.23 sqlmap/1.7.2#stable (https://sqlmap.org)
198.51.100.23 sqlmap/1.7.2#stable (https://sqlmap.org)
203.0.113.99 Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000001)
404 BURSTS:
203.0.113.50
```

## Running the tests

```
python3 -m pytest -vv
```

## Limitations

- **The user controls what their user-agent is.** Any attacker can change it (sqlmap even has a `--random-agent` option), so scanner detection only catches attackers who don't bother to hide.
- **Patterns and scanner lists are hardcoded.** The code must be edited to change them, and anything not on the short lists goes undetected.
- **Slow scans slip past burst detection.** An attacker who spaces requests out (for example, one guess every 30 seconds) never fills the window. Floods may still catch them over a long log, but only if the threshold is low enough.
- **Malformed lines are not handled.** A blank line or a line in a different log format will crash `parse_line`.

## Future work

- Read patterns and scanner names from a file.
