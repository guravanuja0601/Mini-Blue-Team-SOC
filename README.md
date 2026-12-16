# Mini Blue Team SOC – Attack Simulation & Automated Detection Lab

A controlled, isolated virtual SOC project demonstrating Wazuh-based endpoint telemetry collection, custom detection rules, alert investigation, and SSH authentication monitoring. This repository contains sanitized presentation copies; original evidence is retained separately.

## Project overview

An Ubuntu Server virtual machine hosted Wazuh Manager, Indexer, and Dashboard. A Windows 11 endpoint was enrolled as a Wazuh agent. Kali Linux acted as a controlled test host for reachability checks and SSH authentication tests. The lab focused on observing known test events and validating the alert pipeline—not on proving malicious activity.

## Objectives

- Deploy and validate a Wazuh monitoring server.
- Enrol and monitor a Windows 11 endpoint.
- Generate a controlled Windows Application event and verify custom-rule matching.
- Collect Windows process-creation telemetry (Security Event ID 4688).
- Validate SSH authentication success and failure telemetry.
- Review endpoint security-product registration and document limitations.

## Technologies

| Technology | Role |
|---|---|
| Wazuh 4.14.11 | SIEM/XDR-style telemetry collection, rules, alerts and dashboard |
| Ubuntu Server 24.04.5 LTS | Wazuh server host |
| Windows 11 | Monitored endpoint / Wazuh agent |
| Kali Linux | Controlled test host for reachability and SSH validation |
| Oracle VirtualBox | Isolated virtual lab platform |

## SOC architecture

```text
                    +------------------------------+
                    |       Wazuh Dashboard        |
                    |   Alert review / hunting     |
                    +---------------+--------------+
                                    |
                    +---------------v--------------+
                    | Ubuntu Server 24.04.5 LTS    |
                    | Wazuh Manager + Indexer      |
                    +---------------+--------------+
                                    ^
                     Wazuh agent telemetry
                                    |
                    +---------------+--------------+
                    | Windows 11 endpoint          |
                    | Wazuh agent                  |
                    +------------------------------+

       Kali Linux -- controlled connectivity / SSH tests --> Ubuntu
              (VirtualBox isolated lab networking)
```

## Methodology and findings

### Windows endpoint monitoring

The Windows Wazuh agent was enrolled and shown active in the manager. The Windows agent service was reported running with automatic startup. The dashboard snapshot showed one active agent and zero disconnected agents at the time captured.

### Custom Windows Application event – Rule 100100

A controlled warning event was generated using EventCreate in the Application log, with provider `WazuhLab` and Event ID `102`. Local rule `100100` matched parent rule `60601`, provider `WazuhLab`, and event ID `102`, producing a level-5 alert.

```xml
<rule id="100100" level="5">
    <if_sid>60601</if_sid>
    <field name="win.system.providerName">^WazuhLab$</field>
    <field name="win.system.eventID">^102$</field>
    <description>Mini Blue Team - Custom Windows Test Event Detected</description>
    <group>windows,custom_test,blue_team,</group>
</rule>
```

### Windows process-creation detection – Rule 100200

Windows Security Event ID `4688` was collected. Custom rule `100200` was configured as a child of rule `67027`, with level `7`, to alert on process creation. The evidence included Microsoft Edge and PowerShell process-creation events. The rule is intentionally broad and can alert on ordinary process launches. The reviewed PowerShell event did not show a populated command-line field.

```xml
<rule id="100200" level="7">
    <if_sid>67027</if_sid>
    <description>Mini Blue Team - Windows Process Creation Detected</description>
    <group>windows,process_creation,blue_team,</group>
</rule>
```

### SSH authentication monitoring

Kali Linux was used to validate reachability and initiate an SSH session to the Ubuntu host. Wazuh recorded successful authentication under rule `5715` (level `3`) and failed authentication under rule `5760` (level `5`). This demonstrates success/failure telemetry, not a brute-force threshold, account lockout, or malicious intent.

## MITRE ATT&CK mapping – contextual, not proof of adversary activity

| Observed lab activity | Related ATT&CK technique | Interpretation / boundary |
|---|---|---|
| SSH connection to Ubuntu | [T1021.004 – SSH](https://attack.mitre.org/techniques/T1021/004/) | Remote-services protocol observed during a benign lab test; not evidence of lateral movement. |
| PowerShell process creation observed | [T1059.001 – PowerShell](https://attack.mitre.org/techniques/T1059/001/) | A PowerShell process was observed; command-line content was not populated in the reviewed event, so script behavior is not established. |
| Failed SSH authentication | [T1110 – Brute Force](https://attack.mitre.org/techniques/T1110/) | Related detection context only. The test did not demonstrate repeated guessing, a threshold, or a brute-force incident. |

## Results summary

| Test | Wazuh signal | Result |
|---|---|---|
| Windows Application test event | 100100 / level 5 | Matched |
| Windows process creation | 100200 / level 7 | Matched; broad rule |
| SSH success | 5715 / level 3 | Logged |
| SSH failure | 5760 / level 5 | Logged |
| Windows agent | Agent ID 001 | Active in manager |

## Challenges and limitations

- Rule `100200` is broad and needs contextual conditions, allowlisting, and severity tuning before realistic SOC use.
- The reviewed PowerShell event did not expose a populated command-line field; command-line auditing should be validated if arguments are required.
- SSH success/failure visibility does not demonstrate brute-force thresholds or account lockout response.
- McAfee product registration and selected service states were observed, but active antivirus protection was not verified.
- Dashboard counts are point-in-time and depend on the selected environment and time window.

## Learning outcomes

Hands-on practice with Wazuh deployment, agent validation, telemetry generation, custom rule configuration, event correlation, alert review, SSH authentication monitoring, evidence handling, and documenting detection limitations.

## Repository layout

- `Reports/` – sanitized technical report and one-page summary.
- `Evidence/` – redacted screenshot presentation copies.
- `Documentation/` – architecture, methodology, rule definitions, ATT&CK notes, and evidence manifest.

## Safety and evidence handling

Do not upload passwords, private keys, tokens, personal account names, host fingerprints, private IP addresses, or internal host details. The screenshots in `Evidence/` are redacted copies. Original evidence remains unchanged outside this public-ready repository.
