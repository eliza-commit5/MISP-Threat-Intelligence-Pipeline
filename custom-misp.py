#!/usr/bin/env python3
"""custom-misp: look up a Wazuh list match in MISP and send one enriched event back into Wazuh.

Wazuh's integrator runs this for rules 100900 (IP) and 100901 (domain).
Args: <alert file> <api key> <MISP URL>. Log: /var/ossec/logs/integrations.log
If MISP can't be reached, the event is still sent (misp.status = lookup_failed).
"""
import json, os, ssl, sys, time, urllib.request
from socket import AF_UNIX, SOCK_DGRAM, socket

WAZUH = os.environ.get("WAZUH_PATH", "/var/ossec")
LOG = f"{WAZUH}/logs/integrations.log"
QUEUE = f"{WAZUH}/queue/sockets/queue"
SEEN = os.environ.get("MISP_SEEN", "/tmp/custom-misp-seen.json")
CERT = os.environ.get("MISP_CERT", f"{WAZUH}/etc/misp-cert.pem")
REPEAT_SECONDS = 3600  # one enriched alert per PC + indicator per hour


def log(msg):
    with open(LOG, "a") as f:
        f.write(f"{time.strftime('%Y/%m/%d %H:%M:%S')} custom-misp: {msg}\n")


def seen_recently(key):
    now = time.time()
    try:
        with open(SEEN) as f:
            seen = {k: t for k, t in json.load(f).items() if now - t < REPEAT_SECONDS}
    except (OSError, ValueError, AttributeError, TypeError):
        seen = {}
    hit = key in seen
    if not hit:
        seen[key] = now
        try:
            with open(SEEN, "w") as f:
                json.dump(seen, f)
        except OSError as e:
            log(f"could not save repeat file: {e}")
    return hit


def tls():
    """Trust only the MISP server's own certificate if a copy is saved at CERT.
    Without it the connection is encrypted, but the server's identity isn't checked."""
    if os.path.exists(CERT):
        ctx = ssl.create_default_context(cafile=CERT)
        ctx.check_hostname = False  # the certificate itself is pinned
        return ctx
    return ssl._create_unverified_context()


def ask_misp(url, key, value):
    body = json.dumps({"returnFormat": "json", "value": value, "to_ids": 1,
                       "limit": 10, "includeEventTags": 1}).encode()
    req = urllib.request.Request(f"{url}/attributes/restSearch", data=body, headers={
        "Authorization": key, "Accept": "application/json", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15, context=tls()) as r:
        return json.load(r)["response"]["Attribute"]


def send(event, agent):
    body = json.dumps(event)
    if agent.get("id", "000") == "000":
        msg = f"1:custom-misp:{body}"
    else:
        loc = f"[{agent['id']}] ({agent.get('name', '?')}) {agent.get('ip', 'any')}"
        loc = loc.replace("|", "||").replace(":", "|:")
        msg = f"1:{loc}->custom-misp:{body}"
    s = socket(AF_UNIX, SOCK_DGRAM)
    s.connect(QUEUE)
    s.send(msg.encode())
    s.close()


def main():
    path, key, url = sys.argv[1], sys.argv[2], sys.argv[3].rstrip("/")
    with open(path) as f:
        alert = json.load(f)
    agent = alert.get("agent", {})
    d = alert.get("data", {}).get("win", {}).get("eventdata", {})
    ip = d.get("destinationIp")
    value = ip or d.get("queryName")
    if not value:
        log(f"no IP or domain in alert {alert.get('id')}")
        return
    if seen_recently(f"{agent.get('id')}|{value}"):
        return

    clean = lambda s: (s or "").replace("\\\\", "\\")
    misp = {"type": "ip" if ip else "domain", "value": value,
            "pc": agent.get("name", "unknown"), "user": clean(d.get("user")),
            "image": clean(d.get("image")), "port": d.get("destinationPort", ""),
            "matched_rule": str(alert.get("rule", {}).get("id", ""))}
    try:
        hits = ask_misp(url, key, value)
        if hits:
            ev = hits[0].get("Event", {})
            tags = {t.get("name", "") for h in hits for t in h.get("Tag", [])}
            misp.update(status="found", matches=str(len(hits)),
                        event_info=ev.get("info", "unknown event")[:300],
                        event_id=str(ev.get("id", "")),
                        link=f"{url}/events/view/{ev.get('id', '')}",
                        comment=(hits[0].get("comment") or "")[:300],
                        tags=", ".join(sorted(tags))[:500])
        else:
            misp.update(status="not_found", event_info="no longer listed in MISP")
    except Exception as e:  # never lose the alert because the lookup failed
        misp.update(status="lookup_failed", event_info="MISP lookup failed, check by hand")
        log(f"lookup failed for {value}: {type(e).__name__}: {e}")
    send({"integration": "custom-misp", "misp": misp}, agent)
    log(f"sent {misp['status']} {value} from {misp['pc']}")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        log(f"ERROR {type(e).__name__}: {e}")
        sys.exit(1)
