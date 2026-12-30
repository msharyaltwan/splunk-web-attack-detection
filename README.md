# Web Attack Detection with Splunk Cloud

Detection lab using SPL on a **simulated** web server access log.

## Results
- Analyzed 841 events from 54 IP addresses
- Identified 3 malicious sources

| Source IP | Tool | Requests | Attack | Status codes |
|---|---|---|---|---|
| 203.0.113.45 | gobuster | 120 | Directory scanning | 403 / 404 |
| 198.51.100.23 | sqlmap | 40 | SQL injection | 200 / 500 |
| 203.0.113.99 | python-requests | 81 | Brute force | 80x 401, 1x 200 |

The successful login after 80 failures points to a compromised account.

## Queries
Profile the suspects:
```
index=web_lab clientip IN (203.0.113.45, 203.0.113.99, 198.51.100.23)
| stats count values(useragent) as tool values(method) as method values(status) as status dc(uri) as unique_pages by clientip
```

Brute force alert (scheduled hourly, triggers when results > 0):
```
index=web_lab method=POST uri="/login"
| bin _time span=5m
| stats count(eval(status=401)) as failed count(eval(status=200)) as success by _time clientip
| where failed>20
```

## Dashboard
**Web Attack Detection**: attacks over time.
```
index=web_lab clientip IN (203.0.113.45, 203.0.113.99, 198.51.100.23)
| timechart span=10m count by clientip
```

## Recommended response
- Block the three source IPs
- Reset the compromised account, end its sessions and enable MFA
- Review SQL injection requests that returned 200
- Add rate limiting on /login, parameterized queries and a WAF

## Tools
Splunk Cloud (trial), SPL

## Files
- Web_Attack_Detection_Walkthrough.pdf: step-by-step walkthrough
- web_access.log: simulated practice data
