# zeek-c2-detection-lab
Network forensic investigation identifying command-and-control (C2) communication from a compromised internal host using Zeek log analysis.
# 🛡 C2 Command-and-Control Detection Lab

## 📌 Project Overview

This lab investigates malicious network traffic to identify signs of command-and-control (C2) communication originating from an internal host. Using Zeek network logs, the analysis uncovered post-infection profiling behavior followed by a long-lived outbound TCP session consistent with encrypted C2 activity.

The investigation was conducted on a provided PCAP file using network metadata analysis.

---

## Executive Summary

Network traffic analysis identified suspicious outbound activity from internal host **172.16.1.66**.

The host performed an external IP lookup using `ip-api.com` before establishing a long-lived TCP session to **141.98.10.79** over non-standard port **12132**.

The session lasted approximately **508 seconds**, transmitted outbound data, and had **no associated TLS Server Name Indication (SNI)**. The behavior pattern profiling followed by persistent encrypted communication is consistent with malware establishing command-and-control infrastructure.

The evidence strongly indicates host compromise and active C2 communication.

---

## Victim Details

| Field | Value |
|--------|--------|
| Infected Host IP | 172.16.1.66 |
| Network Range | 172.16.1.0/24 |
| Domain | wiresharkworkshop[.]online |
| Domain Controller | 172.16.1.4 |
| Suspicious Behavior | External profiling + persistent outbound session |

---

## Behavioral Timeline

1️⃣ Connectivity Check (Normal)

``` bash
cat http.log | zeek-cut id.orig_h host uri | grep 172.16.1.66
```
Observed:

www.msftconnecttest.com/connecttest.txt
This is standard Windows internet connectivity verification.

2️⃣ External IP Profiling (Suspicious)
```bash
cat http.log | zeek-cut id.orig_h host uri | grep 172.16.1.66
```
Observed:
```bash 
ip-api.com/json/
```
Public IP lookup services are frequently used by malware to:

- Determine victim public IP
- Identify geolocation
- Detect sandbox environments

3️⃣ Long-Lived Outbound TCP Session (Malicious)
```bash
cat conn.log | zeek-cut id.orig_h id.resp_h duration | \
grep 172.16.1.66 | sort -k3 -nr | head
```
Observed:
172.16.1.66 → 141.98.10.79 508.669986 seconds

Full connection details:
```yaml
 Source IP: 172.16.1.66
Source IP: 172.16.1.66
 Destination IP: 141.98.10.79
 Destination Port: 12132
Protocol: TCP
Duration: 508.66 seconds
Bytes Sent: 16854
Bytes Received: 0
```
## Why This Is Suspicious

- Non-standard destination port (12132)

- Long-lived session (~8.5 minutes)

- One-directional outbound traffic

- No TLS SNI observed in ssl.log

- Occurred immediately after IP profiling activity

This pattern is consistent with encrypted command-and-control communication.

## Indicators of Compromise (IOCs)

### Malicious Infrastructure
```makefile
141.98.10.79
Port: 12132
Protocol: TCP
```
### Suspicious External Service
``` bash
ip-api.com
URI: /json/
```
### Compromised Host
172.16.1.66

## Technical Evidence

### No TLS SNI Detected
``` bash
cat ssl.log | zeek-cut id.orig_h id.resp_h server_name | grep 141.98.10.79
```
No results returned.

This suggests:

- Direct IP-based connection

- Potential custom encryption

- Non-standard HTTPS implementation

## Assessment

The traffic pattern indicates that host 172.16.1.66 was compromised and engaged in command-and-control communication with external infrastructure.

Sequence of events:

- Normal internet connectivity test

- External IP profiling

- Long-lived encrypted session over non-standard port

This progression aligns with typical malware staging followed by active C2 communication.

## Recommended Remediation

- Isolate host 172.16.1.66 immediately

- Block outbound traffic to 141.98.10.79

- Conduct full endpoint forensic analysis

- Reset associated user credentials

- Investigate potential lateral movement

- Monitor for similar long-lived outbound connections over non-standard ports

## Skills Demonstrated

- Network metadata analysis using Zeek

- Host identification via connection frequency

- Timeline correlation

- False positive elimination (Microsoft CDN traffic)

- Detection of encrypted C2 behavior

- IOC extraction

- Professional incident reporting

## Tools Used

- Zeek 8.x

- Ubuntu 22.04 (VirtualBox)

- TCP metadata analysis

- Command-line log parsing

## Dataset
```yaml
2024-07-30-traffic-analysis-exercise.pcap
```
