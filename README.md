<h1 align="center">iocx</h1>
<p align="center"><b>Extract → clean → share → hunt.</b><br>Pull indicators of compromise out of any text and turn them into defanged lists, JSON, CSV or ready-to-run KQL for Microsoft Defender XDR and Sentinel.</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white">
  <img src="https://img.shields.io/badge/dependencies-zero-2EE6A8?style=for-the-badge">
  <img src="https://img.shields.io/badge/output-KQL%20%7C%20JSON%20%7C%20CSV-22A6F2?style=for-the-badge">
  <img src="https://img.shields.io/badge/license-MIT-F2B84B?style=for-the-badge">
</p>

---

## Why

Every analyst has done this by hand: a threat report lands, and you copy IPs, domains and hashes one by one, fix the `hxxp` and `[.]`, drop the internal addresses, then write the same hunting query again. `iocx` does all of that in one command.

## What it finds

| Type | Notes |
|---|---|
| URLs | `http`, `https`, `ftp`, including defanged `hxxp[://]` forms |
| Domains | checked against a TLD allowlist so `invoice.pdf.exe` and `config.json` are **not** reported |
| IPv4 / IPv6 | private, loopback, link-local, CGNAT, multicast and reserved ranges dropped by default |
| Emails | including `name[at]domain[.]com` |
| Hashes | MD5, SHA1, SHA256, without cross-matching substrings |
| CVEs | normalised to upper case |
| MITRE ATT&CK | technique and sub-technique IDs such as `T1566.001` |

It refangs input first (`hxxp`, `[.]`, `(dot)`, `[at]`, `[://]`), deduplicates and keeps the order of first appearance.

## Install

```bash
pip install git+https://github.com/pulkit99dev/iocx
# or just copy iocx.py: it has no dependencies
```

## Use

```bash
iocx report.txt                       # readable table
iocx report.txt -f json               # grouped JSON for scripts and SOAR
iocx report.txt -f csv                # type, value, defanged
cat email.txt | iocx -f defang        # safe to paste into Teams or a ticket
iocx report.txt -t ipv4 -t sha256     # only the types you need
iocx report.txt --kql --lookback 14d  # hunting queries for Defender XDR
```

### Example

```text
$ iocx examples/threat-report.txt -f defang
hxxps[://]cdn[.]evil-updates[.]net/payload/stage2.ps1
hxxp[://]203[.]0[.]113[.]10/drop.exe
contoso-invoices[.]com
cdn[.]evil-updates[.]net
203[.]0[.]113[.]10
198[.]51[.]100[.]23
billing[@]contoso-invoices[.]com
2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae
CVE-2024-3400
T1566.001
T1059.001
T1105
```

### `--kql` hunting queries

`--kql` writes one query per indicator family, using documented Defender XDR advanced hunting tables:

| Indicators | Table(s) queried |
|---|---|
| IPs | `DeviceNetworkEvents` |
| Domains / URLs | `DeviceNetworkEvents`, `EmailUrlInfo` + `EmailEvents` |
| Hashes | `DeviceFileEvents`, `DeviceProcessEvents` |
| Email addresses | `EmailEvents` |
| CVEs | `DeviceTvmSoftwareVulnerabilities` |

Run each query on its own in Advanced Hunting, or in Sentinel if the Defender XDR connector streams those tables. In Sentinel the time column is `TimeGenerated`, so swap `Timestamp` if you query the Sentinel copies. Review the results before you act on them.

## Python API

```python
import iocx

iocs = iocx.extract(open("report.txt").read())
print(iocs["sha256"])
print(iocx.to_kql(iocs, lookback="7d"))
print(iocx.defang("https://evil.com/x", "url"))   # hxxps[://]evil[.]com/x
```

## Tests

```bash
python -m unittest -v
```

All sample indicators in this repo use documentation IP ranges (RFC 5737 / RFC 3849) and fictional domains.

## License

MIT
