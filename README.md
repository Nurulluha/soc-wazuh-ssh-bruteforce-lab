# SOC Lab: SSH Brute-Force Detection & Monitoring with Wazuh 4.14

An end-to-end local Security Operations Center (SOC) detection engineering lab built with **Wazuh 4.14.12 (All-in-One)** on **Ubuntu 26.04 (WSL2)**. This project implements custom correlation rules to detect SSH brute-force attacks mapped to **MITRE ATT&CK `T1110.001` (Password Guessing)**, validates detection logic offline and against live `sshd-session` events, and documents measurable alert telemetry in the Wazuh Dashboard.

> **Safety & Ethics Notice:** All authentication tests in this lab were executed strictly against loopback (`127.0.0.1`) using a non-existent dummy account (`labtest`). Example log entries use the RFC 5737 documentation IP `203.0.113.50`, and hostnames in exported alert JSON were sanitized to `soc-lab-host`.

---

## Lab Architecture

```text
SSH Test Loop (127.0.0.1)
        │
        ▼
OpenSSH (sshd-session)
        │
        ▼
systemd-journald  (single log source — prevents duplicate alerts)
        │
        ▼
Wazuh Manager 4.14.12 (analysisd: 5710/5760 → 100100 → 100101)
        │
        ▼
Filebeat ──► Wazuh Indexer (OpenSearch 2.19.8) ──► Wazuh Dashboard (HTTPS :443)
```

### Environment Summary

| Component | Configuration |
| :--- | :--- |
| **OS / Platform** | Ubuntu 26.04 (WSL2) with `systemd` enabled |
| **SIEM Stack** | Wazuh `4.14.12` All-in-One (`wazuh-manager`, `wazuh-indexer`, `filebeat`, `wazuh-dashboard`) |
| **Search Backend** | OpenSearch `2.19.8` (`wazuh-cluster`, `GREEN`, single-node) |
| **Allocated Resources** | 4 vCPU, 8 GB RAM, 4 GB Swap |
| **Log Ingestion** | `journald` (verified single source in `/var/ossec/etc/ossec.conf`) |
| **Monitored Service** | OpenSSH (`ssh`, `sshd-session`) with `rsyslog` active |

---

## Repository Structure

```text
soc-wazuh-ssh-bruteforce-lab/
├── README.md
├── rules/
│   └── local_rules.xml
├── evidence/
│   └── sample-alerts-100101.json
└── screenshots/
    ├── 01-dashboard-before-attack.png
    ├── 02-wazuh-logtest-100101.png
    ├── 03-dashboard-after-attack.png
    ├── 04-threat-hunting-dashboard.png
    └── 05-mitre-attack-dashboard.png
```

---

## Custom Detection Rules

Custom rules were added to `/var/ossec/etc/rules/local_rules.xml` and copied to [`rules/local_rules.xml`](rules/local_rules.xml):

```xml
<group name="local,syslog,sshd,">

  <rule id="100100" level="5">
    <if_sid>5710,5760</if_sid>
    <description>SOC Lab: SSH failed login or invalid user attempt</description>
    <mitre>
      <id>T1110.001</id>
    </mitre>
    <group>authentication_failed,ssh_bruteforce_lab,</group>
  </rule>

  <rule id="100101" level="12" frequency="5" timeframe="60" ignore="60">
    <if_matched_sid>100100</if_matched_sid>
    <same_srcip />
    <description>SOC Lab: SSH brute-force attack detected (5+ failures in 60s)</description>
    <mitre>
      <id>T1110.001</id>
    </mitre>
    <group>authentication_failures,brute_force,ssh_bruteforce_lab,</group>
  </rule>

</group>
```

* **Rule `100100` (Level 5):** Chains off built-in SSH rules `5710` (invalid user) and `5760` (failed login) so both feed a single counter.
* **Rule `100101` (Level 12):** Fires when the same source IP triggers **5+ failures within 60 seconds**, then suppresses duplicate floods for 60 seconds (`ignore="60"`).
* **MITRE ATT&CK Mapping:** `T1110.001` enriches alerts with Tactic **Credential Access** and Technique **Password Guessing**.

---

## Testing & Validation

### 1. Syntax Verification & Offline Log Testing (`wazuh-logtest`)

```bash
sudo /var/ossec/bin/wazuh-analysisd -t && echo "Rules syntax OK"
sudo systemctl restart wazuh-manager
sudo /var/ossec/bin/wazuh-logtest
```

Feeding the sample line 5 times consecutively:

```text
Dec 24 17:28:00 soc-lab-host sshd[12345]: Failed password for invalid user admin from 203.0.113.50 port 54321 ssh2
```

* **Attempts 1–4:** Matched Rule `100100` (`level: 5`, `firedtimes`: `1` → `4`).
* **Attempt 5:** Escalated to Rule `100101` (`level: 12`, `frequency: 5`, `mail: True`, `mitre.id: ['T1110.001']`).

![wazuh-logtest Rule 100101 Escalation](screenshots/02-wazuh-logtest-100101.png)

### 2. Pre-Flight Checks & Live Simulation

1. Confirmed `ossec.conf` reads only `journald` (no duplicate `/var/log/auth.log` ingestion).
2. Temporarily exempted `127.0.0.1` from OpenSSH `PerSourcePenalties` via `/etc/ssh/sshd_config.d/99-lab-exempt.conf` during testing and removed it immediately afterward.

```bash
for i in {1..6}; do
  ssh -o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=no labtest@127.0.0.1 2>/dev/null || true
  sleep 1
done
```

Across **3 live bursts**, Wazuh recorded:
* **Rule `100100` (Level 5):** `27` individual failed SSH attempt alerts
* **Rule `100101` (Level 12):** `3` correlated brute-force alerts (`18:00:51`, `18:07:27`, and `18:08:43 +0530`)
* **Detection Latency:** ~2 seconds from the 5th `sshd-session` failure (`12:30:49` UTC / `18:00:49+0530`) to alert generation (`18:00:51.435+0530`)

Sanitized multi-line NDJSON output containing all 3 triggered events is saved in [`evidence/sample-alerts-100101.json`](evidence/sample-alerts-100101.json).

---

## Dashboard Results (Before vs. After)

| Alert Severity (Last 24 Hours) | Baseline | Post-Test | Change |
| :--- | :---: | :---: | :---: |
| **Critical (Level 15+)** | `0` | `0` | `0` |
| **High (Level 12–14)** | `0` | `3` | **`+3`** *(3× Rule `100101`)* |
| **Medium (Level 7–11)** | `46` | `66` | `+20` |
| **Low (Level 0–6)** | `14` | `117` | `+103` *(includes 27× Rule `100100`)* |
| **Total Alerts** | **`60`** | **`186`** | **`+126`** |

### Overview — Baseline vs. Post-Attack

| Before Attack (`High: 0`, `Total: 60`) | After Attack (`High: 3`, `Total: 186`) |
| :---: | :---: |
| ![Dashboard Before Attack](screenshots/01-dashboard-before-attack.png) | ![Dashboard After Attack](screenshots/03-dashboard-after-attack.png) |

### Threat Hunting Dashboard
Shows `186` total alerts, **`3` Level 12+ alerts**, `32` authentication failures, and `28` authentication successes.

![Threat Hunting Dashboard](screenshots/04-threat-hunting-dashboard.png)

### MITRE ATT&CK Dashboard
Confirms **`T1110.001` (Password Guessing)** under **Credential Access**.

![MITRE ATT&CK Dashboard](screenshots/05-mitre-attack-dashboard.png)

---

## Post-Lab Cleanup & Security Hardening

* **Restored OpenSSH Defenses:** Removed `/etc/ssh/sshd_config.d/99-lab-exempt.conf`, validated with `sshd -t`, reloaded `ssh`, and confirmed `persourcepenaltyexemptlist none`.
* **Prevented Version Drift:** Commented out the Wazuh APT repository in `/etc/apt/sources.list.d/wazuh.list`.
* **Removed Temporary Artifacts:** Deleted the temporary WSL backup image and test wordlist.
* **Sanitized Public Evidence:** Replaced the local hostname with `soc-lab-host` in `evidence/sample-alerts-100101.json` and excluded installer archives, password files, keys, and raw logs via `.gitignore`.

### Production Hardening Takeaways

* Disable password authentication (`PasswordAuthentication no`) and enforce SSH keys.
* Keep OpenSSH `PerSourcePenalties` enabled or pair Wazuh alerts with Active Response / `fail2ban`.
* Restrict SSH access via firewall rules, VPN, or jump hosts instead of exposing port `22`.
* Enforce least privilege (`PermitRootLogin no`, explicit `AllowUsers` / `AllowGroups`).

---

## Future Improvements

* Enable **Wazuh Active Response** (`firewall-drop`) on Rule `100101`.
* Enroll an additional Linux/Windows endpoint agent beyond manager agent `000`.
* Configure alert notifications for Level `12+` incidents.
