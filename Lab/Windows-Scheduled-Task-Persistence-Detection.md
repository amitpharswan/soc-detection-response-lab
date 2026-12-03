# Windows Scheduled Task Persistence Detection and Investigation

## 1. Overview

This lab examined how scheduled tasks can be used to maintain persistence on Windows and how a SOC analyst can monitor task creation, registration and execution.

Three harmless scheduled tasks were created for controlled testing. Windows Security and Task Scheduler Operational events were collected in Splunk. Creation detections and scheduled alerts were validated, task execution was reviewed and all temporary tasks and marker files were removed.

| Metadata | Details |
|:---|:---|
| Scenario | Windows scheduled task creation and execution monitoring |
| Endpoint | Windows 11 |
| Hostname | `DESKTOP-PPSKJ22` |
| SIEM | Splunk Enterprise |
| Forwarder | Splunk Universal Forwarder |
| Index | `main` |
| Security source | `WinEventLog:Security` |
| Task Scheduler source | `Microsoft-Windows-TaskScheduler/Operational` |
| Authorized test account | `window` |
| Outcome | Detection, alerting, investigation, dashboard, and cleanup reported complete |


## 2. Lab Environment

| Component | Configuration |
|:---|:---|
| Windows endpoint | Windows 11 |
| Hostname | `DESKTOP-PPSKJ22` |
| SIEM | Splunk Enterprise |
| Log forwarder | Splunk Universal Forwarder |
| Splunk index | `main` |
| Windows Security log | `WinEventLog:Security` |
| Task Scheduler log | `Microsoft-Windows-TaskScheduler/Operational` |
| Account used for testing | `window` |

## 3. Windows Logging and Splunk Configuration

### 3.1 Enable Task Scheduler Operational logging

The Task Scheduler Operational event channel was enabled.

### 3.2 Enable Security auditing

Successful auditing for **Other Object Access Events** was enabled to collect scheduled-task creation evidence in the Windows Security log.

### 3.3 Configure Universal Forwarder collection

The Windows Universal Forwarder was configured to collect:

- Windows Security events.
- `Microsoft-Windows-TaskScheduler/Operational` events.

Both event sources were verified as arriving in Splunk under index `main`.

### 3.4 Confirm event ingestion

Use these searches to confirm that the two sources are available.

They are validation searches. 

they are not represented as the exact saved report or alert SPL from the original lab.

**Windows Security events:**

```spl
index=main host="DESKTOP-PPSKJ22"
source="WinEventLog:Security"
earliest=-24h
| rex field=_raw "<EventID>(?<event_id>\d+)</EventID>"
| search event_id="4698"
| table _time host sourcetype event_id _raw
| sort -_time
```

**Task Scheduler Operational events:**

```spl
index=main host="DESKTOP-PPSKJ22"
source="WinEventLog:Microsoft-Windows-TaskScheduler/Operational"
earliest=-24h
| rex field=_raw "<EventID>(?<event_id>\d+)</EventID>"
| search event_id="106" OR event_id="100" OR event_id="200" OR event_id="201" OR event_id="102"
| table _time host sourcetype event_id _raw
| sort -_time
```

Review the raw XML before building field extractions or alert logic. Event field names and XML content should be based on the actual events received from the endpoint.

## 4. Controlled Lab Simulation

Three harmless scheduled tasks were created:

1. `SOC-LAB-Persistence-Test`
2. `SOC-LAB-Persistence-Alert-Test`
3. `SOC-LAB-4698-Alert-Test`

The tasks used `cmd.exe` to write harmless marker text to temporary files.

The tasks were configured with limited privileges. 

They did not download files, modify security settings or execute malicious commands.

Two successful executions of `SOC-LAB-Persistence-Test` were verified in the Windows event evidence. 

Both executions completed with return code `0`.

## 5. Windows Events Used

The source document listed the following event IDs for task creation, registration, and execution monitoring.

| Event ID | Description recorded in the lab | Use in investigation |
|:---|:---|:---|
| 4698 | Scheduled task created — Security log | Identify task creation and creator details |
| 106 | Scheduled task registered — Task Scheduler Operational | Additional task-registration evidence |
| 140 | Scheduled task updated | Identify task changes |
| 325 | Task instance queued | Task lifecycle context |
| 110 | Task launched | Task lifecycle context |
| 129 | Task action process launched | Action process context |
| 100 | Task started | Execution lifecycle |
| 200 | Task action started | Action execution |
| 201 | Task action completed | Action completion and result |
| 102 | Task finished | Task completion |


## 6. Detection Results and Monitoring

### 6.1 Scheduled task creation — Security Event 4698

- Source: Windows Security log.
- Event ID: `4698`.
- The lab detection identified scheduled task creation.
- The recorded extracted information included the creating account, task name and event timestamp.

### 6.2 Scheduled task registration — Task Scheduler Event 106

- Source: Task Scheduler Operational log.
- Event ID: `106`.
- The lab detection identified task registration.
- The recorded extracted information included task name, user context and event timestamp.

### 6.3 Scheduled task execution lifecycle

The lab monitored these events:

- `100` — Task started.
- `200` — Action started.
- `201` — Action completed.
- `102` — Task finished.

Two successful executions of `SOC-LAB-Persistence-Test` were verified. 

Both executions completed with return code `0` in the Windows event evidence.

A task-start event does not by itself prove that its action completed successfully. 


## 7. Splunk Reports and Alerts

### 7.1 Reports created

*The following reports were recorded as created*

1. `Windows Scheduled Task Creation Detection`
2. `Windows Scheduled Task Creation - Security Event 4698`
3. `Windows Scheduled Task Execution Monitoring`


### 7.2 Alerts created and enabled

The following alerts were recorded as created and enabled:

1. `Windows - Scheduled Task Creation Detection`
2. `Windows - Scheduled Task Creation (4698)`

*Both alerts were successfully triggered during controlled lab testing*

## 8. SOC Investigation and Findings

The controlled tests were performed using the authorized Windows account `window`.

The evidence recorded in the lab confirmed:

- Windows generated Security Event `4698`.
- Windows generated Task Scheduler Operational Event `106`.
- Splunk received both event sources.
- Both scheduled-task creation detections returned the expected results.
- Both scheduled alerts triggered.
- Task execution events `100`, `200`, `201` and `102` were collected and investigated.
- Two executions of `SOC-LAB-Persistence-Test` completed with return code `0`.


### Investigation 

- Task name and task path.
- Creating account and logon context.
- Task registration and creation timestamps.
- Task action, executable path, and arguments.
- Trigger schedule and run frequency.
- Whether the task runs as SYSTEM, an administrator or a standard user.
- Parent process and action process, where available.
- Task execution result and return code.
- Whether the task and its action are approved and expected.
- Related account creation, group changes, process execution and network activity.


## 9. MITRE ATT&CK Mapping

| Technique | ID | Relevance |
|:---|:---:|:---|
| Scheduled Task/Job: Scheduled Task | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Scheduled tasks were created and executed in the controlled lab |

**Scheduled tasks can be used for persistence but task creation is not automatically malicious.**

The analyst must inspect the task's creator, action, execution context, trigger and surrounding activity.

## 10. Dashboard and Reporting

**Dashboard:** `Windows Scheduled Task Persistence Monitoring`

1. Scheduled Task Creation Events (4698).
2. Scheduled Task Registration Events (106).
3. Scheduled Task Execution Lifecycle.
4. Scheduled Task Creation by User.


## 11. Cleanup 

*All three temporary scheduled tasks were removed*

- `SOC-LAB-Persistence-Test`
- `SOC-LAB-Persistence-Alert-Test`
- `SOC-LAB-4698-Alert-Test`

## 12. Lessons Learned 

- Scheduled tasks can be used for persistence on Windows systems.
- Security Event 4698 is useful for identifying scheduled-task creation.
- Task Scheduler Event 106 provides additional task-registration evidence.
- Events 100 and 200 provide execution lifecycle context.
- Events 201 and 102 help establish action and task completion.
- A task creation alert does not automatically mean malicious activity.

---
**Outcome:** 

The controlled scheduled task creation was recorded in Windows Security Event 4698.
The Splunk detection and scheduled alert were validated and the dashboard was created.
