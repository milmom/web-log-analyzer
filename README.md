# web-log-analyzer
<!-- 1-2 sentences: what is this tool and who would use it? -->

## What it detects

<!-- The 3 things it flags, one bullet each, with WHY each is suspicious -->
- Flags 404 statuses in logs, as a pattern of 404s can be a sign of malice/intrusion
- Flags any IPs that appear on the log <threshold> amount of times
- It gets the user-agent and matches it with the IP used to correlate data

## How to run

```
python3 analyzer.py <log file> <threshold>
```

You must run it on a log file and define the threshold(number) of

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

<!-- At least 3. For each: what the gap is + why it matters -->
- The user controls what their user-agent is
- 404s are counted across the whole log, no time window
- Patterns & scanner lists are hardcoded, code must be edited to change them

## Future work

-Read patterns from a file
-Time window on 404s
