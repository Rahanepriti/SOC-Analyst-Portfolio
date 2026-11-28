# Investigation 01: Windows Failed Login Investigation

## 1. Overview

This investigation focuses on identifying and analyzing failed Windows login attempts using Splunk Enterprise.

The objective was to collect Windows Security logs, identify failed authentication events, and investigate the activity using Splunk Search Processing Language (SPL).

## 2. Objectives

- Monitor Windows authentication events.
- Identify failed login attempts.
- Investigate Windows Security Event ID 4625.
- Analyze account and source IP information.
- Understand how a SOC analyst investigates authentication activity.

## 3. Lab Environment

| Component | Purpose |
|---|---|
| Windows 10 VM | Source of Security logs |
| Splunk Universal Forwarder | Collects and forwards Windows logs |
| Ubuntu Server VM | Hosts Splunk Enterprise |
| Kali Linux VM | Reserved for future attack simulations |

### Lab Architecture

```text
Windows 10 VM
     |
     | Splunk Universal Forwarder
     |
     v
Ubuntu Server VM
(Splunk Enterprise)
     |
     v
Log Search and Investigation
```

**Note:** Kali Linux was not used in this investigation.

## 4. Tools Used

- Splunk Enterprise
- Splunk Universal Forwarder
- Windows 10
- Windows Event Viewer
- Windows Command Prompt
- VMware Workstation

## 5. Investigation Procedure

### Step 1: Start Splunk Enterprise

Started Splunk Enterprise on the Ubuntu Server using its dedicated service account.

```bash
sudo -u splunk -H /opt/splunk/bin/splunk start
```

Verified the service status:

```bash
sudo -u splunk -H /opt/splunk/bin/splunk status
```

### Step 2: Verify Windows Log Collection

Checked whether Windows Security logs were reaching Splunk.

**SPL Query:**

```spl
index=*
| stats count by host source sourcetype index
```

Confirmed that Windows logs were being received by Splunk.

### Step 3: Enable Failed Login Auditing

Enabled failure auditing for Windows logon events using an elevated Command Prompt.

```cmd
auditpol /set /subcategory:"Logon" /failure:enable
```

Verified the audit policy:

```cmd
auditpol /get /subcategory:"Logon"
```

### Step 4: Generate Failed Login Attempts

Created a temporary local Windows account named `SIEM`.

Intentionally entered an incorrect password multiple times to generate failed authentication events.

A total of six failed login attempts were generated during this controlled lab exercise.

### Step 5: Verify Events in Windows Event Viewer

Opened Windows Event Viewer and inspected the Security log.

Identified Event ID **4625**, which represents an account failing to log on.

### Step 6: Search for Failed Login Events in Splunk

Used the following SPL query to identify and display failed login events.

```spl
index=* sourcetype="WinEventLog:Security" EventCode=4625 earliest=-24h
| table _time host EventCode Account_Name Source_Network_Address
| sort -_time
```

Successfully identified six matching events in Splunk.


## 7. Analysis

The investigation identified six failed login events associated with the temporary local account `SIEM`.

The source IP address was `127.0.0.1`, which is a loopback address.

The events were generated intentionally as part of the lab exercise. Therefore, the activity was classified as:

**Classification: Benign / Expected Lab Activity**

## 8. Key Investigation Observations

The following details were identified during the investigation:

| Investigation Parameter | Observed Value |
|---|---|
| Event ID | 4625 |
| Event Description | An account failed to log on |
| Affected Username | SIEM |
| Hostname | DESKTOP-43VJM60 |
| Source IP Address | 127.0.0.1 |
| Total Failed Attempts | 6 |
| Activity Classification | Benign / Expected Lab Activity |



## 9. Investigation Evidence

### Evidence 01: Windows Event ID 4625

This screenshot shows a failed authentication event
recorded in Windows Event Viewer.

![Windows Event 4625](Evidence/03-Windows-4625-Event.png)

### Evidence 02: Splunk SIEM Search Results

This screenshot shows six Windows failed login events
identified using Splunk Enterprise.

![Splunk Results](Evidence/04-Splunk-4625-Events.png)

### Source IP Analysis

The source IP address observed was `127.0.0.1`, which is a loopback address.

The failed login attempts were intentionally generated locally during the controlled lab exercise. Therefore, this activity was expected and not identified as a malicious attack.

### SOC Analyst Assessment

- Six failed authentication events were identified.
- All observed events were associated with Event ID 4625.
- The activity was generated intentionally for testing.
- No evidence from this exercise confirms an external attacker or system compromise.

**Final Classification:** Benign / Expected Lab Activity.


