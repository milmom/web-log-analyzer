# web-log-analyzer

A Python command-line tool that scans a web server access log (Apache/Nginx combined format) and flags signs of reconnaissance and attack. It is meant for a blue-team or SOC analyst who wants a quick first pass over a log before digging in by hand.

## What it detects

- **404 floods:** IPs with at least `<threshold>` "Not Found" responses. A pattern of 404s from one IP is a sign of directory enumeration, where an attacker guesses at hidden pages like `/admin` or `/backup.zip`.
- **Suspicious paths:** requests whose URL contains a known-bad pattern (`/.env`, `/wp-admin`, `../`). These target secret files, admin panels, or path traversal.
- **Scanner tools:** requests whose user-agent names a known attack tool (`sqlmap`, `nikto`), matched without regard to upper/lower case.

## How to run

```
python3 analyzer.py <log file> <threshold>
```

- `<log file>`: path to the access log to scan.
- `<threshold>`: the number of 404s an IP needs before it is flagged (a whole number).

Example:

```
python3 analyzer.py sample_access.log 3
```

The tool prints a usage message if arguments are missing, and a clear error if the threshold is not a number or the file does not exist.

## Example output

```
python3 analyzer.py sample_access.log 3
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
```

## Running the tests

```
python3 -m pytest -vv
```

## Limitations

- **The user controls what their user-agent is.** Any attacker can change it (sqlmap even has a `--random-agent` option), so scanner detection only catches attackers who don't bother to hide.
- **404s are counted across the whole log, with no time window.** Six 404s in five seconds and six 404s spread over a week are treated the same, which can cause false positives on busy sites and miss slow scans.
- **Patterns and scanner lists are hardcoded.** The code must be edited to change them, and anything not on the short lists goes undetected.
- **Malformed lines are not handled.** A blank line or a line in a different log format will crash `parse_line`.

## Future work

- Read patterns and scanner names from a file.
- Add a time window to the 404 check (flag N 404s within T seconds), as in the brute-force login detector.
