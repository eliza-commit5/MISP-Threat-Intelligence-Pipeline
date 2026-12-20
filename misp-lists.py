#!/usr/bin/env python3
"""misp-lists: copy recent MISP indicators into Wazuh lists, then reload the rules (no restart).

Run inside the manager container with Wazuh's Python. Reads the MISP URL and key from the
custom-misp block in ossec.conf. First run, before that block exists: set MISP_URL and MISP_KEY.
Add --no-reload to write the lists only. Log: /var/ossec/logs/integrations.log
"""
import ipaddress, json, os, re, shutil, ssl, sys, time, urllib.request

WAZUH = os.environ.get("WAZUH_PATH", "/var/ossec")
OUT = f"{WAZUH}/etc/lists/misp"
LOG = f"{WAZUH}/logs/integrations.log"
CERT = os.environ.get("MISP_CERT", f"{WAZUH}/etc/misp-cert.pem")
DAYS = {"misp-ip": "30d", "misp-domain": "90d"}   # IPs change hands faster than domains
TYPES = {"misp-ip": ["ip-dst", "ip-dst|port"], "misp-domain": ["domain", "hostname", "domain|ip"]}
PAGE = 5000
# Example skip lists: adjust to your own environment.
# Shared services malware abuses but normal use hits too. Exact names only.
SKIP = {"github.com", "raw.githubusercontent.com", "gist.githubusercontent.com", "objects.githubusercontent.com",
        "cdn.discordapp.com", "discord.com", "api.telegram.org", "t.me", "telegram.me", "pastebin.com",
        "drive.google.com", "docs.google.com", "www.google.com", "google.com", "dropbox.com", "www.dropbox.com",
        "onedrive.live.com", "1drv.ms", "bitbucket.org", "steamcommunity.com", "api.ipify.org", "ip-api.com",
        "ipinfo.io", "checkip.amazonaws.com", "www.microsoft.com", "microsoft.com", "ngrok.io", "youtube.com"}
# Vendor domains: skipped with all their subdomains.
SKIP_UNDER = ("microsoft.com", "windows.com", "windowsupdate.com", "office.com", "live.com", "apple.com", "icloud.com",
              "google.com", "googleapis.com", "gstatic.com", "mozilla.org", "ubuntu.com")
SKIP_IPS = {"9.9.9.9", "149.112.112.112", "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"}   # public DNS
DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}$")


def log(msg):
    line = f"{time.strftime('%Y/%m/%d %H:%M:%S')} misp-lists: {msg}"
    print(line)
    with open(LOG, "a") as f:
        f.write(line + "\n")


def settings():
    if os.environ.get("MISP_KEY"):
        return os.environ["MISP_URL"].rstrip("/"), os.environ["MISP_KEY"].strip()
    with open(f"{WAZUH}/etc/ossec.conf") as f:
        conf = re.sub(r"<!--.*?-->", "", f.read(), flags=re.S)
    for block in re.findall(r"<integration>(.*?)</integration>", conf, re.S):
        if re.search(r"<name>\s*custom-misp\s*</name>", block):
            get = lambda t: re.search(rf"<{t}>\s*(.*?)\s*</{t}>", block, re.S).group(1)
            return get("hook_url").rstrip("/"), get("api_key")
    raise SystemExit("no custom-misp block in ossec.conf and MISP_KEY not set")


def tls():
    """Trust only the MISP server's own certificate if a copy is saved at CERT.
    Without it the connection is encrypted, but the server's identity isn't checked."""
    if os.path.exists(CERT):
        ctx = ssl.create_default_context(cafile=CERT)
        ctx.check_hostname = False  # the certificate itself is pinned
        return ctx
    return ssl._create_unverified_context()


def fetch(url, key, name):
    ctx, page, empty = tls(), 1, 0
    while True:
        body = json.dumps({"returnFormat": "json", "type": TYPES[name], "to_ids": 1, "timestamp": DAYS[name],
                           "enforceWarninglist": 1, "limit": PAGE, "page": page}).encode()
        req = urllib.request.Request(f"{url}/attributes/restSearch", data=body, headers={
            "Authorization": key, "Accept": "application/json", "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=300, context=ctx) as r:
            rows = json.load(r)["response"]["Attribute"]
        yield from rows
        # A short page isn't the last one: MISP drops warninglist hits after it cuts the page.
        empty = 0 if rows else empty + 1
        if empty == 2:
            return
        page += 1


def clean(name, value):
    value = value.split("|")[0].strip().lower().rstrip(".")
    if name == "misp-ip":
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return None
        return value if value not in SKIP_IPS and ip.version == 4 and ip.is_global and not ip.is_multicast else None
    if not DOMAIN.match(value) or value in SKIP or any(value == s or value.endswith("." + s) for s in SKIP_UNDER):
        return None
    return value


def write(name, values):
    os.makedirs(OUT, exist_ok=True)
    path, tmp = f"{OUT}/{name}", f"{OUT}/.{name}.new"
    with open(tmp, "w") as f:
        f.writelines(f"{v}:\n" for v in sorted(values))
    os.chmod(tmp, 0o660)
    if os.geteuid() == 0:
        ref = os.stat(f"{WAZUH}/etc/lists")
        os.chown(OUT, ref.st_uid, ref.st_gid)
        os.chown(tmp, ref.st_uid, ref.st_gid)
    os.chmod(OUT, 0o770)
    os.replace(tmp, path)


def reload_rules():
    import asyncio
    from wazuh.core.analysis import send_reload_ruleset_msg
    res = asyncio.run(send_reload_ruleset_msg(origin={"module": "api"}))
    if not res.is_ok():
        raise RuntimeError(f"reload refused: {res.errors}")
    return f"rules reloaded{' with warnings: ' + '; '.join(map(str, res.warnings)) if res.has_warnings() else ''}"


def main():
    url, key = settings()
    new = {n: {v for a in fetch(url, key, n) if (v := clean(n, a["value"]))} for n in TYPES}
    for name, values in new.items():
        if not values:   # an empty answer is more likely a fault than a clean internet
            log(f"{name}: MISP returned nothing usable, keeping the old list")
            continue
        write(name, values)
        log(f"{name}: {len(values)} indicators")
    if "--no-reload" not in sys.argv:
        log(reload_rules())


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        log(f"ERROR {type(e).__name__}: {e} (old lists kept)")
        sys.exit(1)
