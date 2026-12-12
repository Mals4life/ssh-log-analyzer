# ssh-log-analyzer

A command-line tool that reads Linux authentication logs and detects **SSH attacks**: brute force, password spraying and, most importantly, **successful logins that follow an attack**, which usually mean a compromised server.

Any server with SSH exposed to the internet receives thousands of login attempts a day. Most are noise, but buried among them there may be the one that succeeded. During incident response, `auth.log` is one of the first places an investigator looks. This tool turns thousands of lines into a short list of what matters.

## What it detects

| Alert | Severity | Logic |
|-------|----------|-------|
| `success_after_failures` | **critical** if the IP was brute forcing, otherwise high | An `Accepted` login from an IP that had failed before |
| `brute_force` | high | ≥ N failed logins from one IP inside a sliding time window |
| `password_spraying` | medium | One IP trying ≥ N different usernames |

It also lists the **top attacking IPs** and the **most targeted usernames**.

## Usage

```bash
# Analyse a log file
python3 ssh_log_analyzer.py samples/auth.log --year 2026

# Your own machine (Debian / Ubuntu / Kali)
sudo python3 ssh_log_analyzer.py /var/log/auth.log

# Systems that only use journald
sudo journalctl -u ssh --no-pager -o short-iso | python3 ssh_log_analyzer.py -

# Tune the detection and export JSON
python3 ssh_log_analyzer.py auth.log --threshold 10 --window 2 --spray-users 8 --format json
```

| Option | Default | Meaning |
|--------|---------|---------|
| `--threshold` | 5 | Failed logins inside the window that count as brute force |
| `--window` | 5 | Window size in minutes |
| `--spray-users` | 5 | Distinct usernames from one IP that count as spraying |
| `--year` | current | Year for classic syslog lines, which do not include it |

### Example

Input: [`samples/auth.log`](samples/auth.log), a synthetic log with a legitimate admin, background noise, a password spraying campaign and a brute force attack that ends in a successful root login.

```
SSH log analysis
==================================================
SSH events parsed:   55
Failed logins:       53
Successful logins:   2
IPs with failures:   3

Top source IPs (failed logins):
  203.0.113.50       38
  198.51.100.23      12
  192.0.2.44         3

Alerts (3):
  [CRITICAL] success_after_failures   203.0.113.50
             Login ACCEPTED for 'root' (password) after 38 failures from this IP
             2026-12-11T03:55:01 -> 2026-12-11T03:57:35
  [HIGH    ] brute_force              203.0.113.50
             38 failed logins within 5 min (38 in total)
             2026-12-11T03:55:01 -> 2026-12-11T03:57:30
  [MEDIUM  ] password_spraying        198.51.100.23
             12 different usernames tried: admin, backup, deploy, ftpuser, git, guest, jenkins, pi...
             2026-12-11T03:20:30 -> 2026-12-11T03:42:18
```

Reading the result like an investigator: `203.0.113.50` guessed the root password after about 2.5 minutes of attempts. The next step would be to check what that session did. In the sample log, the attacker ran `wget` to download a script, a typical first step to install malware.

> The sample log is synthetic. It uses IP ranges reserved for documentation (RFC 5737).

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```

## Roadmap

- [ ] GeoIP / ASN enrichment of attacking IPs
- [ ] Check IPs against AbuseIPDB
- [ ] Timeline export (CSV) for reports
- [ ] Generate `fail2ban` / firewall rules from the results

## License

MIT
