# MISP Threat Intelligence Pipeline

Public threat feeds, matched against live endpoint activity in my home SOC lab, with the context added before the alert reaches my phone.

This is part of my home SOC lab series. Addresses, hostnames, accounts and keys have been removed, and the rule IDs, thresholds and skip lists are examples.

## The goal

A raw threat feed is a long list of bad IPs and domains. On its own it doesn't tell you whether anything on your network has touched one, and an alert that only says "bad IP" leaves the analyst to look everything up.

I wanted two things:

- **One place to correlate.** Wazuh does the matching, and only finished alerts leave it. Discord and DFIR-IRIS get the result, not the raw data.
- **Context in the alert.** Which PC, which program, which indicator, and which threat report it came from.

## From a bad domain to an alert on my phone

```mermaid
%%{init: {"theme": "base", "themeVariables": {"primaryColor": "#1f4e79", "primaryTextColor": "#ffffff", "primaryBorderColor": "#6cb6ff", "lineColor": "#4a90d9", "clusterBkg": "#13263a", "clusterBorder": "#3b6ea5", "titleColor": "#cfe6ff", "edgeLabelBackground": "#13263a", "textColor": "#cfe6ff"}, "flowchart": {"curve": "step"}}}%%
flowchart LR
    FEEDS["Public threat feeds"] -->|daily| MISP["MISP"]
    MISP -->|4x a day| LISTS["Wazuh lists<br/>bad IPs + domains"]
    PC["Windows PC<br/>Sysmon"] -->|logs| MATCH["Wazuh rule<br/>list match, level 3"]
    LISTS --> MATCH
    MATCH --> LOOKUP["custom-misp<br/>asks MISP for context"]
    LOOKUP --> ALERT["Wazuh rule<br/>enriched, level 12"]
    ALERT --> PHONE["Discord<br/>phone alert"]
    ALERT --> IRIS["DFIR-IRIS<br/>triage and case"]
```

1. **Collect.** MISP pulls public feeds every day: CIRCL OSINT, Botvrij, and Feodo Tracker and ThreatFox from abuse.ch.
2. **Filter and load.** Four times a day, `misp-lists.py` copies recent indicators into Wazuh lists and reloads the rules without restarting the manager.
3. **Record.** A PC looks up a domain or opens a connection. Sysmon logs it (event 22 or event 3) and the Wazuh agent sends it in.
4. **Match.** A rule compares the domain or IP with the list. A match is recorded at level 3 and doesn't alert yet.
5. **Enrich.** `custom-misp.py` asks MISP about the indicator and sends one new event back into Wazuh.
6. **Alert.** A level 12 rule fires on the enriched event. It goes to Discord, which pushes it to my phone, and to DFIR-IRIS for triage.

## Design choices

| Choice | Why |
|---|---|
| Match locally, look up only on a hit | Most events never match, so MISP isn't queried for every connection on the network |
| IPs expire after 30 days, domains after 90 | IP addresses change hands faster than domains, and old ones cause false positives |
| Known-good services are filtered out | MISP warninglists plus a skip list, because feeds do contain legitimate services |
| An empty answer keeps the old list | An empty answer is more likely a fault than a clean internet |
| If MISP is down, the alert still goes out | A missing lookup should cost context, not the detection |
| One enriched alert per PC and indicator per hour | A beacon shouldn't send hundreds of phone notifications |
| A separate API user for each tool | Read-only, and each key only works from that tool's server |

## Testing

I created a made-up domain in MISP, refreshed the lists, and looked the domain up on a Windows PC.

| Time | Step |
|---|---|
| 0 s | DNS lookup on the PC |
| 4 s | Match found and MISP context added |
| 5 s | Alert sent to Discord and DFIR-IRIS |

I got the alert, then deleted the test event and confirmed the domain was gone from the list. The first complete load held 1,493 IPs and 10,016 domains.

The IP rule uses the same path, but I haven't live-tested it yet.

## What testing caught

**Half the indicators were missing.** The script stopped at the first page that came back less than full, which normally means the last page. MISP removes known-good entries *after* cutting each page, so every page can come back short. The script now stops only after two empty pages. The domain list went from about 5,400 to just over 10,000.

**The IP rule would have missed PowerShell.** Wazuh's built-in rules already claim network connections made by PowerShell, scripts and RDP. My rule sat next to them instead of below them, so it never saw those events, which are the ones that matter most. I added the built-in rules as parents.

**A Microsoft update domain was in the intel.** Without filtering, normal Windows updates would have set off high-severity alerts.

**Two feeds had stopped working.** abuse.ch now needs a free key for its exports. A feed that fails quietly looks the same as a feed with no matches, so feed health needs checking too.

## Known limits

- Exact names only. A subdomain of a listed domain doesn't match.
- The vendor skip list is a trade-off: something malicious hosted under a skipped domain won't match here.
- IPv4 only, and no file hashes yet.
- Lookups that Windows answers from its cache aren't logged again, and a browser using its own encrypted DNS can bypass the DNS check.
- It depends on Sysmon data, so it only covers Windows.

## What I'd take into a production SOC

- **Treat a match as a lead, not a verdict.** Public feeds contain mistakes, so the alert has to carry enough context to judge it.
- **Test detections with a safe, made-up indicator.** Two of the problems above gave no error at all.
- **Monitor the feeds and the list refresh,** not just the alerts.
- **Measure feeds by useful matches,** and drop the ones that only add noise.
- **Keep internal details out of chat.** My alerts name the PC and user. At work, the chat message would only link to the case.

## Next

- Correlation: a MISP match plus discovery commands on the same PC, or the same indicator on two PCs
- File hash matching
- A live test of the IP rule

## Files

| File | What it does |
|---|---|
| `misp-lists.py` | Copies recent indicators from MISP into Wazuh lists and reloads the rules |
| `custom-misp.py` | Looks up a match in MISP and sends the enriched event back to Wazuh |
| `misp_rules.xml` | The four example rules: IP match, domain match, repeated connections, enriched alert |

<details>
<summary>Setup notes</summary>

Built on Wazuh 4.x in Docker and MISP 3.x. The rule reload uses a Wazuh internal function, so check it after an upgrade.

1. In MISP, create a read-only user and an API key limited to the Wazuh server's address.
2. Put both scripts in `/var/ossec/integrations/`. Copy the existing `slack` file there to `custom-misp`, which is the launcher Wazuh looks for. Set the owner to `root:wazuh` and the mode to `750`.
3. Optional but recommended for a self-signed MISP certificate: save a copy as `/var/ossec/etc/misp-cert.pem`, and the scripts will trust only that certificate. Without it, traffic is encrypted but the server's identity isn't checked.
4. Run `misp-lists.py --no-reload` once with `MISP_URL` and `MISP_KEY` set, so the lists exist before the rules need them.
5. Add the lists inside the `<ruleset>` section of `ossec.conf`, and the integration block on its own:

```xml
<list>etc/lists/misp/misp-ip</list>
<list>etc/lists/misp/misp-domain</list>
```

```xml
<integration>
  <name>custom-misp</name>
  <hook_url>https://misp.example.com</hook_url>
  <api_key>YOUR_READ_ONLY_KEY</api_key>
  <rule_id>100900,100901</rule_id>
  <alert_format>json</alert_format>
</integration>
```

6. Add the rules, restart the manager, and schedule `misp-lists.py` with cron.

Never commit the real `ossec.conf`. It holds the API key.

</details>
