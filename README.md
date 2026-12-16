[README.md](https://github.com/user-attachments/files/36442530/README.md)
# SOC Home Lab: Splunk + Snort + OpenVAS

A small Security Operations Centre built from three virtual machines. Attacks are launched from Kali, Snort detects them with custom rules, a Splunk Universal Forwarder ships the alerts to Splunk Enterprise for analysis, and OpenVAS scans the victim for vulnerabilities.

Built by Jack Bray as part of my BSc (Hons) Cyber Security and Networks at Glasgow Caledonian University.

**Tools:** Splunk Enterprise · Splunk Universal Forwarder · Snort 2 · OpenVAS / Greenbone Community Edition · Kali Linux · Hydra · TestMyNIDS · Docker · Ubuntu

---

## Lab architecture

```mermaid
flowchart LR
    A["Attacker<br/>Kali Linux<br/>192.168.1.100"] -- "ping flood · HTTP · SSH brute force" --> V
    V["Victim<br/>Ubuntu<br/>192.168.1.107<br/>Snort IDS · Universal Forwarder<br/>SSH · Docker (Apache 2.4.49)"]
    V -- "syslog + Snort alerts<br/>TCP 9997" --> M["Monitoring server<br/>Ubuntu<br/>192.168.1.106<br/>Splunk Enterprise · OpenVAS"]
    M -- "vulnerability scan" --> V
```

All three VMs sit on an isolated `192.168.1.0/24` lab network.

## Detections at a glance

| # | Attack simulated | Tool | Snort SID | MITRE ATT&CK | Trigger |
|---|---|---|---|---|---|
| 1 | ICMP ping sweep | `ping` | 100001 | T1018 Remote System Discovery | 15 echo requests in 60 s to one host |
| 2 | Credentials sent in HTTP Basic Auth | TestMyNIDS | 100002 | T1040 Network Sniffing | `Authorization: Basic` in an HTTP header |
| 3 | C2 beaconing over HTTP | TestMyNIDS | 100003 | T1071.001 Web Protocols | 5 outbound HTTP connections in 30 s from one source |
| 4 | SSH brute force | Hydra | 100004 | T1110 Brute Force | 10 new SSH connections in 60 s from one source |

All four detections fired, were ingested by Splunk and could be searched and shown on a dashboard.

---

## 1. Log forwarding: Universal Forwarder → Splunk

Splunk Enterprise runs on the monitoring server. A Universal Forwarder on the victim sends `/var/log/syslog` (and later the Snort alert log) to it on port 9997, into a dedicated index:

```bash
./splunk add monitor /var/log/syslog -index splunkforwarder
./splunk add forward-server 192.168.1.106:9997
```

To check the pipeline worked from end to end, I wrote a test event on the victim with `logger "Manual_Log_Entry_Forwarder"` and found it in Splunk with `index="splunkforwarder"`.

![Test event in Splunk](screenshots/03-splunk-forwarder-test-event.png)

## 2. Detection 1: ICMP ping sweep

`HOME_NET` was set to `192.168.1.0/24`, and a threshold rule raises one alert for every 15 echo requests that reach a single destination within 60 seconds. Without the threshold, a single ping would produce an alert per packet.

```
alert icmp any any -> $HOME_NET any (msg:"Ping Scan Detected"; icode:0; itype:8; threshold: type threshold, track by_dst, count 15, seconds 60; sid:100001; rev:1;)
```

| Attack from Kali | Snort alert |
|---|---|
| ![Ping from Kali](screenshots/06-kali-ping.png) | ![Snort console alert](screenshots/07-snort-ping-alert.png) |

## 3. Getting Snort alerts into Splunk

I installed the *Snort Alert for Splunk* app and set Splunk to monitor `/var/log/snort/snort.alert.fast`, giving it its own sourcetype so the alerts are easy to search:

```ini
[monitor:///var/log/snort/snort.alert.fast]
disabled = false
index = splunkforwarder
sourcetype = snort_alert
source = snort
```

![Snort dashboard in Splunk](screenshots/09-snort-splunk-dashboard.png)

The dashboard also showed 18 `BAD-TRAFFIC same SRC/DST` events from `0.0.0.0` to `255.255.255.255`. That's DHCP traffic tripping one of Snort's default rules, which makes it a **false positive**. It's a good reminder that alerts need triage before anyone acts on them.

## 4. Detections 2 and 3: TestMyNIDS scenarios

**HTTP Basic Authentication exposure (T1040).** Basic Auth only base64-encodes credentials, so anyone sniffing the network can read them. The rule looks for the header in client-to-server traffic on established sessions:

```
alert tcp any any -> any 80 (msg:"HTTP Basic Authentication Detected"; flow:to_server,established; content:"Authorization|3a 20| Basic"; http_header; sid:100002; rev:2;)
```

![HTTP Basic Auth alert in Splunk](screenshots/11-http-basic-auth-splunk.png)

**C2 beaconing (T1071.001).** Malware often "checks in" with its command server at regular intervals. This rule flags a host inside the network that opens repeated HTTP connections in a short window:

```
alert tcp $HOME_NET any -> any 80 (msg:"Possible C2 Beacon - Repeated HTTP"; flow:to_server,established; detection_filter:track by_src, count 5, seconds 30; sid:100003; rev:1;)
```

![C2 beacon alerts in Splunk](screenshots/12-c2-beacon-splunk.png)

## 5. Detection 4: SSH brute force (T1110)

I enabled SSH on the victim and created a test account with a weak password. The rule matches the `SSH` protocol banner that the client sends at the start of every new connection, so a burst of connection attempts from one source triggers it:

```
alert tcp any any -> any 22 (msg:"SSH Brute Force Attempt Detected"; flow:to_server,established; content:"SSH"; offset:0; depth:3; detection_filter:track by_src, count 10, seconds 60; sid:100004; rev:4;)
```

The attack itself, from Kali:

```bash
hydra -l user -P /usr/share/wordlists/metasploit/unix_passwords.txt -t 6 ssh://192.168.1.107
```

![SSH brute force alerts in Splunk](screenshots/15-ssh-brute-force-splunk.png)

## 6. Vulnerability management with OpenVAS

To give the scanner something to find, I made the victim deliberately vulnerable:

- an outdated Apache container: `docker run -dit --name vulnerable-apache -p 8080:80 httpd:2.4.49-alpine`
- insecure SSH settings: `PermitRootLogin yes` and `PasswordAuthentication yes`

Then I ran a *Full and fast* scan of `192.168.1.107` from Greenbone.

![OpenVAS results](screenshots/19-openvas-results.png)

| Finding | Severity | Port | Why it matters |
|---|---|---|---|
| HTTP TRACE/TRACK methods enabled | 5.8 Medium | 8080/tcp | Can be abused in cross-site tracing (XST) attacks to steal cookies |
| Weak SSH MAC algorithms supported | 2.6 Low | 22/tcp | Weakens the integrity protection on SSH sessions |
| TCP timestamps disclosure | 2.6 Low | general | Lets an attacker estimate system uptime |
| ICMP timestamp reply | 2.1 Low | general/icmp | Leaks the system clock, which helps fingerprinting |

---

## Repository layout

```
snort/
  local.rules                 # the four custom detection rules
  snort.conf                  # Snort configuration (HOME_NET etc.)
splunk_server/
  inputs.conf                 # Splunk Enterprise inputs
victim/
  inputs.conf                 # Universal Forwarder monitored files
  forwarder-system-inputs.conf
  outputs.conf                # forwarder → 192.168.1.106:9997
  sshd_config-changes.txt     # insecure SSH settings used for the OpenVAS scan
screenshots/                  # evidence for each step
```

## What I learned

- **Rule tuning matters as much as rule logic.** Thresholds and detection filters decide whether a rule is useful or just noise. Without them, the ping rule fires on every packet.
- **Precise rule descriptions.** The SSH rule counts *connection attempts*, not failed logins. Snort can't see inside the encrypted session, so detecting actual failed logins would mean correlating `auth.log` in Splunk.
- **Alerts need triage.** The DHCP false positive showed why an analyst checks context before escalating.
- **Scanners have blind spots.** Apache 2.4.49 is affected by CVE-2021-41773 (path traversal), but it didn't appear in the filtered results at the default quality-of-detection level. Understanding why is a useful next step.

## Next steps

- [ ] Ingest `/var/log/auth.log` and build a Splunk search that correlates failed SSH logins with the Snort alert
- [ ] Add a Splunk alert that emails or logs when any custom SID fires
- [ ] Exploit CVE-2021-41773 from Kali and write a Snort rule for it
- [ ] Map every detection into a single Splunk dashboard with MITRE ATT&CK tags
