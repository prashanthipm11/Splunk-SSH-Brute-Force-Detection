# Lessons Learned: Splunk SSH Brute-Force Detection

## 1. Splunk SIEM Fundamentals

- Learned how to investigate Linux authentication logs using Splunk Enterprise.
- Practiced searching, filtering, extracting, and analyzing security events.
- Developed SPL queries to identify suspicious authentication patterns.

## 2. SSH Authentication Analysis

- Learned to distinguish successful and failed SSH authentication events.
- Investigated repeated authentication failures.
- Analyzed source IP addresses and targeted usernames.
- Examined authentication activity across multiple Linux servers.

## 3. Brute-Force Detection

- Developed threshold-based detection logic.
- Identified a source IP associated with 730 failed authentication attempts and 137 distinct usernames.
- Learned how multiple targeted usernames can indicate automated credential guessing or username enumeration.

## 4. Account Investigation

- Investigated successful and failed authentication activity for a specific account.
- Compared authentication patterns across multiple servers.
- Learned why suspicious-looking activity requires additional context before being classified as malicious.

## 5. SPL Development

Practiced the following SPL commands:

- `rex` — Extract fields from raw log events.
- `stats` — Calculate event counts and statistics.
- `dc()` — Count distinct values.
- `values()` — Display unique field values.
- `sort` — Sort investigation results.
- `where` — Filter results using conditions.
- `bin` — Group events into time buckets.
- `eval` — Create calculated fields.

## 6. Alert Configuration

- Created a scheduled Splunk detection alert.
- Configured alert severity and triggering conditions.
- Learned why historical datasets require careful alert configuration.
- Disabled the alert after testing to avoid treating historical events as live security activity.

## 7. Important Lessons About Log Analysis

- Indexed timestamps and original raw timestamps may differ.
- Time-based detection requires reliable event timestamps.
- Private IP addresses cannot automatically be classified as malicious.
- Failed login attempts do not independently prove a successful compromise.
- Security investigations should distinguish observed evidence from assumptions.

## 8. Skills Developed

- SIEM monitoring and investigation.
- Splunk Enterprise administration fundamentals.
- SPL query development.
- SSH authentication log analysis.
- Brute-force detection concepts.
- Username enumeration analysis.
- Incident documentation.
- Security event investigation and reporting.

## 9. Final Reflection

This project provided practical experience investigating SSH authentication activity using Splunk Enterprise.

It strengthened my understanding of SIEM monitoring, authentication analysis, detection logic, and SOC investigation workflows.

The project also reinforced the importance of validating evidence, understanding data limitations, and avoiding unsupported conclusions during security investigations.
