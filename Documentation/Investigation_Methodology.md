# SSH Brute-Force Investigation Methodology

## 1. Objective

The objective of this investigation was to identify suspicious SSH authentication activity using Splunk Enterprise and Linux authentication logs.

The investigation focused on identifying repeated failed login attempts, suspicious source IP addresses, targeted usernames, and unusual authentication patterns.

## 2. Log Collection and Initial Review

The investigation used Linux SSH authentication logs stored in the Splunk `security` index.

The following search was used to identify failed authentication events:

```spl
index=security "Failed password"
```

A total of 25,099 failed authentication events were identified.

## 3. Source IP Analysis

Failed authentication events were grouped by source IP address to identify the highest-volume sources.

The source IP `87.194.216.51` generated 730 failed authentication attempts and was selected for further investigation.

## 4. Username Enumeration Analysis

The investigation examined the number of distinct usernames targeted by each source IP.

The selected source IP was associated with 137 distinct usernames.

This pattern was consistent with automated credential guessing or username enumeration.

## 5. Authentication Success Analysis

Successful SSH authentication events were reviewed to understand the broader authentication activity.

The investigation identified 1,219 successful authentication events.

Source IP addresses and server distributions were reviewed to understand the observed access patterns.

## 6. Account-Level Investigation

A separate investigation examined the account `djohnson` and source IP `10.3.10.46`.

The analysis identified:

- 718 successful authentication events.
- 94 failed authentication events.
- Activity across three servers.

This activity was documented separately from the suspected brute-force activity.

## 7. Detection and Alert Configuration

A threshold-based Splunk detection search was developed using:

- At least 20 failed authentication attempts.
- At least 5 distinct usernames.
- A five-minute indexed-time bucket.

A scheduled alert was also configured and tested. It was subsequently disabled because the dataset contains historical events.

## 8. Investigation Limitations

The dataset contains original raw timestamps from 2021, while Splunk indexed timestamps show November 2026.

Consequently, indexed-time-based time windows cannot reliably establish the original event chronology.

The investigation also cannot establish system compromise based solely on failed authentication events.

## 9. Conclusion

This investigation demonstrates a structured approach to SSH authentication monitoring using Splunk.

The methodology includes log analysis, source IP investigation, username enumeration detection, authentication review, threshold-based detection, and SOC documentation.
