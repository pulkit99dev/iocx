#!/usr/bin/env python3
"""iocx - extract, refang, defang and hunt indicators of compromise.

Pull IOCs out of any text (threat intel reports, emails, tickets, logs), clean
them up, drop the noise, and turn them into JSON, CSV, a defanged list for
sharing, or ready-to-run KQL hunting queries for Microsoft Defender XDR and
Microsoft Sentinel.

Standard library only. Python 3.8+.

    iocx report.txt                     # table of everything found
    iocx report.txt -f json             # JSON grouped by type
    cat alert.txt | iocx -f defang      # safe-to-share list
    iocx report.pdf.txt --kql           # KQL hunts for Defender XDR
    iocx intel.txt -t ipv4 -t sha256    # only some types
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
import sys
from collections import OrderedDict

__version__ = "1.0.0"

# --------------------------------------------------------------------------- refang
_REFANG = [
    (re.compile(r"\[://\]"), "://"),
    (re.compile(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)|\{dot\}", re.I), "."),
    (re.compile(r"\[\s*:\s*\]|\[colon\]", re.I), ":"),
    (re.compile(r"\[\s*@\s*\]|\(\s*@\s*\)|\[at\]|\(at\)|\{at\}", re.I), "@"),
    (re.compile(r"\bhxxp(s?)", re.I), r"http\1"),
    (re.compile(r"\bh\*\*p(s?)", re.I), r"http\1"),
    (re.compile(r"\bfxp\b", re.I), "ftp"),
    (re.compile(r"\[/\]"), "/"),
    (re.compile(r":\[//\]"), "://"),
]


def refang(text: str) -> str:
    """Turn defanged indicators (hxxp, [.], [at]) back into their real form."""
    for pattern, repl in _REFANG:
        text = pattern.sub(repl, text)
    return text


def defang(value: str, kind: str) -> str:
    """Make an indicator safe to paste into chat, email or a ticket."""
    if kind in ("url",):
        value = re.sub(r"^http", "hxxp", value, flags=re.I)
        value = re.sub(r"^ftp", "fxp", value, flags=re.I)
        scheme, sep, rest = value.partition("://")
        if sep:
            host, slash, path = rest.partition("/")
            return f"{scheme}[://]{host.replace('.', '[.]')}{slash}{path}"
        return value.replace(".", "[.]")
    if kind in ("domain", "ipv4"):
        return value.replace(".", "[.]")
    if kind == "ipv6":
        return value.replace(":", "[:]")
    if kind == "email":
        user, _, host = value.partition("@")
        return f"{user}[@]{host.replace('.', '[.]')}"
    return value


# --------------------------------------------------------------------------- patterns
# A pragmatic TLD allowlist keeps "file.exe", "config.json" and "Microsoft.Windows"
# from being reported as domains. Extend with --extra-tld.
COMMON_TLDS = set("""
com net org info biz io co ai app dev xyz top site online store tech cloud live
me us uk ca au de fr nl ru cn jp in br it es pl se ch at be dk fi no cz pt gr tr
ir kp ua kr tw hk sg my id th vn ph pk bd ng za ke eg sa ae il mx ar cl co pe ve
gov edu mil int eu asia tv cc ws su to ly gl gg im is la nu sh st vc fm ms
club shop work click link buzz rest bar fit lol mom quest icu cyou cfd sbs bond
monster pw tk ml ga cf gq ooo zip mov
""".split())

HASH_RE = {
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
}
URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`{}|\\^\[\]]+", re.I)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}\b")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
IPV6_RE = re.compile(r"(?<![\w:])(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{0,4}(?![\w:])|(?<![\w:])::(?:[A-Fa-f0-9]{1,4}:){0,6}[A-Fa-f0-9]{1,4}(?![\w:])")
DOMAIN_RE = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
MITRE_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")

TYPES = ["url", "domain", "ipv4", "ipv6", "email", "md5", "sha1", "sha256", "cve", "mitre"]


_NOISE_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
)]


def _ip_is_public(value: str) -> bool:
    """False for private, loopback, link-local, CGNAT, multicast and reserved space.

    Documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32)
    are kept on purpose so training material and samples still extract.
    """
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not any(ip in net for net in _NOISE_NETS if net.version == ip.version)


def extract(text: str, *, include_private: bool = False, extra_tlds=(), do_refang: bool = True) -> "OrderedDict[str, list]":
    """Return {type: [unique indicators in order of first appearance]}."""
    if do_refang:
        text = refang(text)
    tlds = COMMON_TLDS | {t.lower().lstrip(".") for t in extra_tlds}
    found: "OrderedDict[str, OrderedDict]" = OrderedDict((t, OrderedDict()) for t in TYPES)

    def add(kind, value):
        found[kind].setdefault(value, None)

    urls = [u.rstrip(".,;:)]}>'\"") for u in URL_RE.findall(text)]
    for u in urls:
        add("url", u)
    url_hosts = set()
    for u in urls:
        host = u.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0].split("@")[-1].lower()
        url_hosts.add(host)

    for e in EMAIL_RE.findall(text):
        add("email", e.lower())
    email_hosts = {e.split("@", 1)[1] for e in found["email"]}

    for kind in ("sha256", "sha1", "md5"):
        for h in HASH_RE[kind].findall(text):
            add(kind, h.lower())

    for ip in IPV4_RE.findall(text):
        if include_private or _ip_is_public(ip):
            add("ipv4", ip)
    for ip in IPV6_RE.findall(text):
        try:
            norm = str(ipaddress.IPv6Address(ip))
        except ValueError:
            continue
        if include_private or _ip_is_public(norm):
            add("ipv6", norm)

    for d in DOMAIN_RE.findall(text):
        d = d.lower().rstrip(".")
        if d.rsplit(".", 1)[-1] not in tlds:
            continue
        if IPV4_RE.fullmatch(d):
            continue
        add("domain", d)
    # hosts that only appeared inside URLs or emails still count as domains
    for h in sorted(url_hosts | email_hosts):
        if DOMAIN_RE.fullmatch(h) and h.rsplit(".", 1)[-1] in tlds:
            add("domain", h)

    for c in CVE_RE.findall(text):
        add("cve", c.upper())
    for t in MITRE_RE.findall(text):
        add("mitre", t)

    return OrderedDict((k, list(v)) for k, v in found.items())


# --------------------------------------------------------------------------- KQL
def _kql_list(values):
    return ", ".join(f'"{v}"' for v in values)


def to_kql(iocs: dict, lookback: str = "30d") -> str:
    """Generate hunting queries for Microsoft Defender XDR advanced hunting.

    Table and column names follow the documented Defender XDR schema. Run them in
    Advanced Hunting, or in Sentinel when the Defender XDR connector streams these
    tables. Always review results before acting on them.
    """
    out = [f"// Generated by iocx {__version__}. Review before running. Lookback: {lookback}"]
    if iocs.get("ipv4") or iocs.get("ipv6"):
        ips = iocs.get("ipv4", []) + iocs.get("ipv6", [])
        out.append(f"""
// Network connections to suspicious IPs
let iocIPs = dynamic([{_kql_list(ips)}]);
DeviceNetworkEvents
| where Timestamp > ago({lookback})
| where RemoteIP in (iocIPs)
| summarize Connections = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp),
            Processes = make_set(InitiatingProcessFileName, 20)
            by DeviceName, RemoteIP, RemotePort
| order by Connections desc""")
    if iocs.get("domain") or iocs.get("url"):
        doms = list(dict.fromkeys(iocs.get("domain", [])))
        urls = iocs.get("url", [])
        out.append(f"""
// Network activity to suspicious domains or URLs
let iocDomains = dynamic([{_kql_list(doms)}]);
let iocUrls = dynamic([{_kql_list(urls)}]);
DeviceNetworkEvents
| where Timestamp > ago({lookback})
| where isnotempty(RemoteUrl)
| where RemoteUrl has_any (iocDomains) or RemoteUrl in (iocUrls)
| project Timestamp, DeviceName, RemoteUrl, RemoteIP, InitiatingProcessFileName,
          InitiatingProcessCommandLine, InitiatingProcessAccountName""")
        out.append(f"""
// Emails carrying the suspicious URLs or domains
let iocDomains = dynamic([{_kql_list(doms)}]);
EmailUrlInfo
| where Timestamp > ago({lookback})
| where UrlDomain in~ (iocDomains)
| join kind=inner (EmailEvents | where Timestamp > ago({lookback})) on NetworkMessageId
| project Timestamp, RecipientEmailAddress, SenderFromAddress, Subject, Url, DeliveryAction, DeliveryLocation""")
    hashes = {k: iocs.get(k, []) for k in ("sha256", "sha1", "md5") if iocs.get(k)}
    if hashes:
        cols = {"sha256": "SHA256", "sha1": "SHA1", "md5": "MD5"}
        conds = " or ".join(f"{cols[k]} in (ioc_{k})" for k in hashes)
        lets = "\n".join(f"let ioc_{k} = dynamic([{_kql_list(v)}]);" for k, v in hashes.items())
        out.append(f"""
// Files and processes matching suspicious hashes
{lets}
union
  (DeviceFileEvents | where Timestamp > ago({lookback}) | where {conds} | extend Source = "FileEvent"),
  (DeviceProcessEvents | where Timestamp > ago({lookback}) | where {conds} | extend Source = "ProcessEvent")
| project Timestamp, Source, DeviceName, FileName, FolderPath, SHA256, ActionType,
          InitiatingProcessFileName, InitiatingProcessCommandLine""")
    if iocs.get("email"):
        out.append(f"""
// Email from or to suspicious addresses
let iocEmails = dynamic([{_kql_list(iocs['email'])}]);
EmailEvents
| where Timestamp > ago({lookback})
| where SenderFromAddress in~ (iocEmails) or SenderMailFromAddress in~ (iocEmails) or RecipientEmailAddress in~ (iocEmails)
| project Timestamp, SenderFromAddress, SenderMailFromAddress, RecipientEmailAddress, Subject,
          DeliveryAction, ThreatTypes, AuthenticationDetails""")
    if iocs.get("cve"):
        out.append(f"""
// Devices exposed to the referenced CVEs (Defender Vulnerability Management)
DeviceTvmSoftwareVulnerabilities
| where CveId in ({_kql_list(iocs['cve'])})
| summarize Devices = dcount(DeviceId), DeviceNames = make_set(DeviceName, 50) by CveId, SoftwareName, SoftwareVersion, VulnerabilitySeverityLevel""")
    if len(out) == 1:
        out.append("// No indicators that map to a hunting query were found.")
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- output
def _rows(iocs):
    for kind, values in iocs.items():
        for v in values:
            yield kind, v


def render(iocs, fmt, out=sys.stdout):
    total = sum(len(v) for v in iocs.values())
    if fmt == "json":
        json.dump({k: v for k, v in iocs.items() if v}, out, indent=2)
        out.write("\n")
    elif fmt == "csv":
        w = csv.writer(out)
        w.writerow(["type", "value", "defanged"])
        for kind, v in _rows(iocs):
            w.writerow([kind, v, defang(v, kind)])
    elif fmt == "defang":
        for kind, v in _rows(iocs):
            out.write(defang(v, kind) + "\n")
    elif fmt == "plain":
        for _, v in _rows(iocs):
            out.write(v + "\n")
    else:  # table
        if not total:
            out.write("No indicators found.\n")
            return
        width = max(len(k) for k, v in iocs.items() if v)
        for kind, values in iocs.items():
            if not values:
                continue
            out.write(f"\n{kind.upper()} ({len(values)})\n")
            for v in values:
                out.write(f"  {v}\n")
        out.write(f"\n{total} unique indicators\n")


def main(argv=None):
    p = argparse.ArgumentParser(prog="iocx", description="Extract, refang, defang and hunt IOCs.")
    p.add_argument("files", nargs="*", help="input files (default: stdin)")
    p.add_argument("-f", "--format", choices=["table", "json", "csv", "defang", "plain"], default="table")
    p.add_argument("-t", "--type", action="append", choices=TYPES, help="only these types (repeatable)")
    p.add_argument("--kql", action="store_true", help="print Defender XDR / Sentinel hunting queries")
    p.add_argument("--lookback", default="30d", help="KQL lookback window (default 30d)")
    p.add_argument("--include-private", action="store_true", help="keep private, loopback and reserved IPs")
    p.add_argument("--extra-tld", action="append", default=[], help="treat an extra TLD as valid (repeatable)")
    p.add_argument("--no-refang", action="store_true", help="do not refang the input first")
    p.add_argument("--version", action="version", version=f"iocx {__version__}")
    a = p.parse_args(argv)

    if a.files:
        chunks = []
        for f in a.files:
            with open(f, encoding="utf-8", errors="replace") as fh:
                chunks.append(fh.read())
        text = "\n".join(chunks)
    else:
        text = sys.stdin.read()

    iocs = extract(text, include_private=a.include_private, extra_tlds=a.extra_tld, do_refang=not a.no_refang)
    if a.type:
        iocs = OrderedDict((k, v if k in a.type else []) for k, v in iocs.items())
    if a.kql:
        sys.stdout.write(to_kql(iocs, a.lookback))
    else:
        render(iocs, a.format)
    return 0


if __name__ == "__main__":
    sys.exit(main())
