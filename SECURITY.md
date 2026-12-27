# Security policy

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/thanhan92f1/zonelint/security/advisories/new)
("Report a vulnerability" on the Security tab). Do not open a public issue.

zonelint reads zone files that may come from third parties (AXFR output,
customer uploads in a hosting panel). Crashes, hangs or excessive memory use
on crafted input, and any way to make it read files other than the ones
given (it refuses `$INCLUDE`), are security issues.
