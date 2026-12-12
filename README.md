# SSH Brute-Force Detection and Response

Alerts on repeated failed SSH logins from one IP, records incidents in CSV and writes firewall rules for manual review. Nothing is blocked automatically.

## Usage

```bash
python3 detector.py sample_auth.log
sudo python3 detector.py /var/log/auth.log --follow --allow YOUR_IP
```

## Tests

```bash
python3 -m unittest -v
```

## Limitations

Reads OpenSSH log files (not journald directly). Log rotation needs a restart, and a restart can record an incident again.





