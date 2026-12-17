# Splunk SSH Brute-Force Detection and Investigation

## Project Overview

This project demonstrates how Splunk Enterprise can be used as a Security Information and Event Management (SIEM) platform to identify suspicious SSH authentication activity, investigate potential brute-force attempts, analyze source IP addresses, and review authentication patterns.

The lab uses SPL (Search Processing Language) to investigate Linux SSH authentication logs and identify activity that may indicate automated credential guessing or username enumeration.

## Objectives

- Identify repeated failed SSH login attempts.
- Detect suspicious source IP addresses.
- Identify targeted usernames and username enumeration patterns.
- Investigate successful and failed authentication activity.
- Review authentication activity across multiple servers.
- Develop detection searches using Splunk SPL.
- Document investigation findings in a SOC-style report.

## Tools and Technologies

- Splunk Enterprise 10.6.1.1
- SPL (Search Processing Language)
- Linux SSH authentication logs
- Windows 11
- GitHub

## Lab Environment

- SIEM platform: Splunk Enterprise
- Index: `security`
- Sourcetype: `linux_secure`
- Log source: Linux SSH authentication events
- Servers observed: web1, web2, web3

The lab uses a historical authentication-log dataset rather than live production traffic.

## Investigation and Detection

### 1. Identify Failed SSH Login Attempts

The initial search identified 25,099 failed SSH authentication events.

```spl
index=security "Failed password"
```

### 2. Identify Top Source IP Addresses

This search extracts source IP addresses and counts failed authentication attempts.

```spl
index=security "Failed password"
| rex "from (?<source_ip>\S+)"
| stats count by source_ip
| sort -count
```

Top observed source IP:

| Source IP | Failed Attempts |
|---|---:|
| 87.194.216.51 | 730 |
| 211.166.11.101 | 554 |
| 128.241.220.82 | 487 |
| 109.169.32.135 | 365 |
| 216.221.226.11 | 330 |

### 3. Investigate Targeted Usernames

This search identifies the number of failed attempts and distinct usernames associated with each source IP.

```spl
index=security "Failed password"
| rex "Failed password for (invalid user )?(?<username>\S+) from (?<source_ip>\S+)"
| stats count as failed_attempts
        dc(username) as unique_usernames
        values(username) as usernames
        by source_ip
| where failed_attempts >= 100 AND unique_usernames >= 10
| sort -failed_attempts
```

**Key finding:**

The source IP `87.194.216.51` generated:

- 730 failed SSH authentication attempts.
- 137 distinct targeted usernames.
- Activity involving multiple servers.

This pattern is consistent with automated SSH credential guessing or username enumeration.

### 4. Review Successful SSH Authentication

Successful SSH authentication events were investigated to understand the broader authentication activity.

```spl
index=security "Accepted"
| stats count by host
| sort -count
```

A total of 1,219 successful SSH authentication events were identified in the search results.

### 5. Investigate a Specific Account

A separate investigation examined authentication activity for the account `djohnson` and source IP `10.3.10.46`.

Findings:

| Authentication Result | Events |
|---|---:|
| Successful logins | 718 |
| Failed logins | 94 |
| Total events | 812 |

The activity was observed across web1, web2, and web3.

The failed events involved the valid username `djohnson`. This was treated as a separate account investigation and not automatically classified as brute-force activity.

## Key Investigation Findings

- Identified 25,099 failed SSH authentication events.
- Identified source IP addresses with high volumes of failed login attempts.
- Found a source IP associated with 730 failed attempts and 137 distinct usernames.
- Observed suspicious authentication patterns across multiple servers.
- Investigated successful and failed authentication activity for a specific account.
- Examined authentication patterns using SPL searches and statistical aggregation.

## Detection Logic

The investigation used the following indicators to identify suspicious SSH activity:

- High volumes of failed authentication attempts.
- Multiple distinct usernames targeted by a single source IP.
- Repeated authentication failures across multiple servers.
- Comparison of failed and successful authentication events.

The detection thresholds used in the lab are investigation rules for this dataset, not universal security thresholds.

## Important Data Limitations

- The dataset contains historical authentication events, not live network activity.
- The original raw log timestamps are from 2021, while Splunk's indexed timestamps show November 2026.
- Because of this timestamp discrepancy, indexed-time-based time windows should not be interpreted as reliable original event chronology.
- Private IP addresses require additional network and asset context before being classified as malicious.
- Failed authentication events alone do not prove that a system was compromised.
- No matching successful authentication from `87.194.216.51` was identified in the available investigation results. This does not prove that no successful authentication occurred outside the available logs.

## Skills Demonstrated

- SIEM monitoring and log analysis
- Splunk Enterprise
- SPL query development
- SSH authentication investigation
- Brute-force detection concepts
- Source IP and username analysis
- Authentication event correlation
- Security incident investigation
- SOC documentation and reporting

## Project Outcome

Developed a Splunk-based SSH authentication investigation lab that identifies suspicious login patterns, highlights potential brute-force activity, and supports further investigation through structured SPL searches.

This project demonstrates foundational Security Operations Center (SOC) skills relevant to an entry-level SOC Analyst role.

## Author

Prashanthi Potharaj

Cybersecurity | SOC Analyst | SIEM | Splunk
