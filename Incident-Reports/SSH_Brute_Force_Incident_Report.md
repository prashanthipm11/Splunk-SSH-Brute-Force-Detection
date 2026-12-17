# SSH Brute-Force Activity Investigation Report

## 1. Executive Summary

A security investigation was conducted using Splunk Enterprise to identify suspicious SSH authentication activity within Linux authentication logs.

The investigation identified multiple source IP addresses generating high volumes of failed SSH login attempts. One source IP, `87.194.216.51`, generated 730 failed authentication attempts involving 137 distinct usernames.

The observed pattern is consistent with automated SSH credential guessing or username enumeration.

A separate investigation examined authentication activity associated with the account `djohnson` from source IP `10.3.10.46`.

The investigation identified suspicious authentication patterns requiring further review. However, the available logs alone do not establish whether any system was compromised.

## 2. Incident Overview

| Field | Details |
|---|---|
| Incident Title | SSH Brute-Force Activity Investigation |
| Category | Authentication Attack / Suspicious Login Activity |
| Severity | High investigation priority |
| SIEM Platform | Splunk Enterprise 10.6.1.1 |
| Log Source | Linux SSH Authentication Logs |
| Index | security |
| Sourcetype | linux_secure |
| Systems Observed | web1, web2, web3 |
| Investigation Type | Historical Log Analysis |

## 3. Detection and Initial Analysis

The initial Splunk search identified 25,099 failed SSH authentication events.

```spl
index=security "Failed password"
```

The high volume of authentication failures required further investigation to identify the source IP addresses responsible.

## 4. Source IP Investigation

The following SPL query was used to identify source IP addresses generating the highest number of failed SSH login attempts.

```spl
index=security "Failed password"
| rex "from (?<source_ip>\S+)"
| stats count by source_ip
| sort -count
```

### Key Findings

| Source IP | Failed Attempts |
|---|---:|
| 87.194.216.51 | 730 |
| 211.166.11.101 | 554 |
| 128.241.220.82 | 487 |
| 109.169.32.135 | 365 |
| 216.221.226.11 | 330 |

The source IP `87.194.216.51` was selected for deeper investigation because it had the highest number of failed authentication attempts.

## 5. Username Enumeration Investigation

The next stage examined how many distinct usernames were targeted by the suspicious source IP.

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

### Key Findings

Source IP: `87.194.216.51`

- Failed authentication attempts: 730
- Distinct usernames targeted: 137
- Multiple Linux servers observed: web1, web2, web3

The activity pattern is consistent with automated credential guessing or username enumeration.

No matching successful SSH authentication from this source IP was identified in the available investigation results.

This does not establish that no successful login occurred outside the available logs.

## 6. Successful Authentication Analysis

Successful SSH authentication events were reviewed to understand the broader authentication activity.

The investigation identified 1,219 successful SSH authentication events.

The source IP distribution included:

| Source IP | Successful Logins |
|---|---:|
| 10.3.10.46 | 718 |
| 10.2.10.163 | 374 |
| 10.1.10.172 | 127 |

These are private IP addresses. Their legitimacy cannot be determined without additional network and asset information.

## 7. Separate Account Investigation

A separate investigation examined authentication activity associated with the account `djohnson` from source IP `10.3.10.46`.

### Authentication Summary

| Authentication Result | Events |
|---|---:|
| Successful logins | 718 |
| Failed logins | 94 |
| Total authentication events | 812 |
| Failure rate | 11.58% |

### Server-Level Distribution

| Server | Successful | Failed | Total |
|---|---:|---:|---:|
| web1 | 259 | 38 | 297 |
| web2 | 237 | 26 | 263 |
| web3 | 222 | 30 | 252 |
| **Total** | **718** | **94** | **812** |

### Observations

- Both successful and failed password authentication events were observed.
- All matching successful events used password authentication.
- The account activity was observed across three servers.
- The available logs showed the same source IP for the account's successful and failed events.
- The failed authentication events involved the valid username `djohnson`.

This activity was investigated separately and was not automatically classified as brute-force activity.

## 8. Detection Logic

The investigation used the following indicators to identify suspicious SSH authentication behavior:

1. High volumes of failed SSH login attempts.
2. Multiple usernames targeted by the same source IP.
3. Authentication failures observed across multiple servers.
4. Comparison of successful and failed authentication events.
5. Account-level authentication pattern analysis.

The detection thresholds were selected for this lab and should be tuned according to an organization's normal authentication behavior.

## 9. Analyst Assessment

The source IP `87.194.216.51` demonstrated a pattern of repeated SSH authentication failures involving numerous usernames.

This behavior is consistent with automated SSH credential guessing or username enumeration and should be investigated further in a real production environment.

The separate `djohnson` account investigation identified both successful and failed authentication activity. Additional context would be required to determine whether this activity was expected or suspicious.

The available evidence does not independently confirm unauthorized access or system compromise.

## 10. Recommended Security Actions

If similar activity were detected in a production environment, the following actions would be recommended:

- Review the source IP reputation and network ownership.
- Check authentication logs for successful logins associated with suspicious source IPs.
- Review targeted accounts for unusual access patterns.
- Validate whether the activity is expected based on approved network sources.
- Apply rate limiting and account lockout policies where appropriate.
- Disable password-based SSH authentication where operationally feasible.
- Prefer SSH key-based authentication with appropriate key management.
- Restrict SSH access to approved networks.
- Configure SIEM alerts for repeated authentication failures.
- Continue monitoring affected systems for additional suspicious activity.

## 11. Data Limitations

- The investigation used historical authentication logs rather than live production traffic.
- Original raw log dates were from March and April 2021.
- Splunk indexed timestamps showed November 2026.
- Because of this discrepancy, indexed-time-based detection windows cannot reliably establish the original event chronology.
- Raw timestamps had limited granularity, so exact authentication sequences could not be established.
- Private IP addresses cannot be classified as malicious without network context.
- Authentication failures alone do not prove successful compromise.

## 12. Final Conclusion

The investigation successfully demonstrated how Splunk Enterprise can be used to identify suspicious SSH authentication patterns, investigate high-volume failed login attempts, analyze targeted usernames, and review account-level authentication activity.

The findings provide a foundation for further investigation and demonstrate practical SIEM monitoring, SPL development, authentication analysis, and SOC incident documentation skills.

**Investigation Status:** Completed — Historical Log Analysis

**Analyst:** SOC Analyst Lab Project
