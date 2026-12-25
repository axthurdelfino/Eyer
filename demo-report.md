# Eyer Supply Chain Security Report — `vulnerable_app`

- **Scanned at:** 2026-12-25T01:28:27.887632Z
- **Files parsed:** `.npmrc`, `package-lock.json`, `package.json`, `requirements.txt`
- **Total dependencies:** 12
- **Risk score:** **100/100** (`CRITICAL`)

## Summary by Severity

| CRITICAL | HIGH | MEDIUM | LOW | INFO |
| :---: | :---: | :---: | :---: | :---: |
| 10 | 31 | 73 | 6 | 0 |

## Findings

| Severity | Category | Package | ID | Details & Recommendation |
| :--- | :--- | :--- | :--- | :--- |
| **CRITICAL** | `CVE` | `axois@0.21.1` | `GHSA-wpfc-3w63-g4hm` | **GHSA-wpfc-3w63-g4hm in axois@0.21.1**<br>Review advisory GHSA-wpfc-3w63-g4hm and consider upgrading or replacing 'axois'. |
| **CRITICAL** | `CVE` | `Django@3.2.0` | `CVE-2021-35042` | **CVE-2021-35042 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.1.13, 3.2.5. |
| **CRITICAL** | `CVE` | `Django@3.2.0` | `CVE-2022-28346` | **CVE-2022-28346 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 2.2.28, 3.2.13, 4.0.4. |
| **CRITICAL** | `CVE` | `Django@3.2.0` | `CVE-2022-28347` | **CVE-2022-28347 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 2.2.28, 3.2.13, 4.0.4. |
| **CRITICAL** | `CVE` | `Django@3.2.0` | `CVE-2022-34265` | **CVE-2022-34265 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.2.14, 4.0.6. |
| **CRITICAL** | `CVE` | `Django@3.2.0` | `CVE-2023-31047` | **CVE-2023-31047 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.2.19, 4.1.9, 4.2.1. |
| **CRITICAL** | `CVE` | `Django@3.2.0` | `CVE-2025-64459` | **CVE-2025-64459 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 4.2.26, 5.1.14, 5.2.8. |
| **CRITICAL** | `CVE` | `minimist@1.2.5` | `CVE-2021-44906` | **CVE-2021-44906 in minimist@1.2.5**<br>Upgrade 'minimist' to a fixed version: 0.2.4, 1.2.6. |
| **CRITICAL** | `CVE` | `PyYAML@5.3.1` | `CVE-2020-14343` | **CVE-2020-14343 in PyYAML@5.3.1**<br>Upgrade 'PyYAML' to a fixed version: 5.4. |
| **CRITICAL** | `MALWARE` | `axois@0.21.1` | `MAL-2025-15245` | **Malicious package detected: axois (MAL-2025-15245)**<br>Immediately remove 'axois' from your project, rotate any exposed credentials, and audit build/runtime environments where this package was installed. |
| **HIGH** | `CVE` | `Django@3.2.0` | `CVE-2021-31542` | **CVE-2021-31542 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 2.2.21, 3.1.9, 3.2.1. |
| **HIGH** | `CVE` | `Django@3.2.0` | `CVE-2021-33571` | **CVE-2021-33571 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 2.2.24, 3.1.12, 3.2.4. |
| **HIGH** | `CVE` | `Django@3.2.0` | `CVE-2021-45115` | **CVE-2021-45115 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 2.2.26, 3.2.11, 4.0.1. |
| **HIGH** | `CVE` | `Django@3.2.0` | `CVE-2021-45116` | **CVE-2021-45116 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 2.2.26, 3.2.11, 4.0.1. |
| **HIGH** | `CVE` | `Django@3.2.0` | `CVE-2022-23833` | **CVE-2022-23833 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 2.2.27, 3.2.12, 4.0.2. |
| **HIGH** | `CVE` | `Django@3.2.0` | `CVE-2022-36359` | **CVE-2022-36359 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.2.15, 4.0.7. |
| **HIGH** | `CVE` | `Django@3.2.0` | `CVE-2022-41323` | **CVE-2022-41323 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.2.16, 4.0.8, 4.1.2. |
| **HIGH** | `CVE` | `Django@3.2.0` | `CVE-2023-23969` | **CVE-2023-23969 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.2.17, 4.0.9, 4.1.6. |
| **HIGH** | `CVE` | `Django@3.2.0` | `CVE-2023-24580` | **CVE-2023-24580 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.2.18, 4.0.10, 4.1.7. |
| **HIGH** | `CVE` | `Django@3.2.0` | `CVE-2023-36053` | **CVE-2023-36053 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.2.20, 4.1.10, 4.2.3. |
| **HIGH** | `CVE` | `Django@3.2.0` | `CVE-2023-43665` | **CVE-2023-43665 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.2.22, 4.1.12, 4.2.6. |
| **HIGH** | `CVE` | `Django@3.2.0` | `CVE-2023-46695` | **CVE-2023-46695 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.2.23, 4.1.13, 4.2.7. |
| **HIGH** | `CVE` | `Django@3.2.0` | `CVE-2024-24680` | **CVE-2024-24680 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.2.24, 4.2.10, 5.0.2. |
| **HIGH** | `CVE` | `Django@3.2.0` | `CVE-2025-57833` | **CVE-2025-57833 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 4.2.24, 5.1.12, 5.2.6. |
| **HIGH** | `CVE` | `Django@3.2.0` | `CVE-2025-64458` | **CVE-2025-64458 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 4.2.26, 5.1.14, 5.2.8. |
| **HIGH** | `CVE` | `Django@3.2.0` | `CVE-2026-15307` | **CVE-2026-15307 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 5.2.17, 6.0.8. |
| **HIGH** | `CVE` | `lodash@4.17.20` | `CVE-2021-23337` | **CVE-2021-23337 in lodash@4.17.20**<br>Upgrade 'lodash' to a fixed version: 4.17.21. |
| **HIGH** | `CVE` | `lodash@4.17.20` | `CVE-2026-4800` | **CVE-2026-4800 in lodash@4.17.20**<br>Upgrade 'lodash' to a fixed version: 4.18.0. |
| **HIGH** | `CVE` | `urllib3@1.25.8` | `CVE-2021-33503` | **CVE-2021-33503 in urllib3@1.25.8**<br>Upgrade 'urllib3' to a fixed version: 1.26.5. |
| **HIGH** | `CVE` | `urllib3@1.25.8` | `CVE-2023-43804` | **CVE-2023-43804 in urllib3@1.25.8**<br>Upgrade 'urllib3' to a fixed version: 1.26.17, 2.0.6. |
| **HIGH** | `CVE` | `urllib3@1.25.8` | `CVE-2025-66418` | **CVE-2025-66418 in urllib3@1.25.8**<br>Upgrade 'urllib3' to a fixed version: 2.6.0. |
| **HIGH** | `CVE` | `urllib3@1.25.8` | `CVE-2025-66471` | **CVE-2025-66471 in urllib3@1.25.8**<br>Upgrade 'urllib3' to a fixed version: 2.6.0. |
| **HIGH** | `CVE` | `urllib3@1.25.8` | `CVE-2026-21441` | **CVE-2026-21441 in urllib3@1.25.8**<br>Upgrade 'urllib3' to a fixed version: 2.6.3. |
| **HIGH** | `CVE` | `urllib3@1.25.8` | `CVE-2026-44431` | **CVE-2026-44431 in urllib3@1.25.8**<br>Upgrade 'urllib3' to a fixed version: 2.7.0. |
| **HIGH** | `CVE` | `urllib3@1.25.8` | `CVE-2026-97689` | **CVE-2026-97689 in urllib3@1.25.8**<br>Upgrade 'urllib3' to a fixed version: 2.8.0. |
| **HIGH** | `DEPENDENCY_CONFUSION` | `(pip-config)` | `DEPCONF-EXTRA-INDEX-2` | **Unsafe '--extra-index-url' configuration detected**<br>Use a single private proxy registry with '--index-url' (e.g. Artifactory/DevPI) or pin exact package versions with '--require-hashes'. |
| **HIGH** | `DEPENDENCY_CONFUSION` | `acme-billing-core@99.9.9` | `DEPCONF-HIGHVER-acme-billing-core` | **Suspiciously high major version (99.9.9) on 'acme-billing-core'**<br>Audit the origin and publisher of 'acme-billing-core' immediately. |
| **HIGH** | `TYPOSQUATTING` | `axois@0.21.1` | `TYPO-EDIT-axois` | **Possible typosquatting: 'axois' is very similar to 'axios'**<br>Double-check spelling; did you mean 'axios'? |
| **HIGH** | `TYPOSQUATTING` | `expre5s@1.0.0` | `TYPO-HOMOGLYPH-expre5s` | **Possible homoglyph typosquatting: 'expre5s' resembles 'express'**<br>Verify whether you intended to install 'express' instead of 'expre5s'. |
| **HIGH** | `TYPOSQUATTING` | `p1llow@9.0.0` | `TYPO-EDIT-p1llow` | **Possible typosquatting: 'p1llow' is very similar to 'pillow'**<br>Double-check spelling; did you mean 'pillow'? |
| **HIGH** | `TYPOSQUATTING` | `reqeusts@1.0.0` | `TYPO-EDIT-reqeusts` | **Possible typosquatting: 'reqeusts' is very similar to 'requests'**<br>Double-check spelling; did you mean 'requests'? |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2021-31542` | **CVE-2021-31542 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 2.2.21, 3.1.9, 3.2.1. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2021-32052` | **CVE-2021-32052 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 2.2.22, 3.1.10, 3.2.2. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2021-32052` | **CVE-2021-32052 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 2.2.22, 3.1.10, 3.2.2. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2021-33203` | **CVE-2021-33203 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 2.2.24, 3.1.12, 3.2.4. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2021-33203` | **CVE-2021-33203 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 2.2.24, 3.1.12, 3.2.4. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2021-33571` | **CVE-2021-33571 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 2.2.24, 3.1.12, 3.2.4. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2021-35042` | **CVE-2021-35042 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.1.13, 3.2.5. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2021-44420` | **CVE-2021-44420 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 2.2.25, 3.1.14, 3.2.10. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2021-44420` | **CVE-2021-44420 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 2.2.25, 3.1.14, 3.2.10. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2021-45115` | **CVE-2021-45115 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 2.2.26, 3.2.11, 4.0.1. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2021-45116` | **CVE-2021-45116 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 2.2.26, 3.2.11, 4.0.1. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2021-45452` | **CVE-2021-45452 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 2.2.26, 3.2.11, 4.0.1. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2021-45452` | **CVE-2021-45452 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 2.2.26, 3.2.11, 4.0.1. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2022-22818` | **CVE-2022-22818 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 2.2.27, 3.2.12, 4.0.2. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2022-22818` | **CVE-2022-22818 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 2.2.27, 3.2.12, 4.0.2. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2022-23833` | **CVE-2022-23833 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 2.2.27, 3.2.12, 4.0.2. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2022-28346` | **CVE-2022-28346 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 2.2.28, 3.2.13, 4.0.4. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2022-28347` | **CVE-2022-28347 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 2.2.28, 3.2.13, 4.0.4. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2022-34265` | **CVE-2022-34265 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.2.14, 4.0.6. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2022-36359` | **CVE-2022-36359 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.2.15, 4.0.7. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2022-41323` | **CVE-2022-41323 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.2.16, 4.0.8, 4.1.2, 5b6b257fa7ec37ff27965358800c67e2dd11c924. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2023-23969` | **CVE-2023-23969 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.2.17, 4.0.9, 4.1.6. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2023-24580` | **CVE-2023-24580 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.2.18, 4.0.10, 4.1.7. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2023-31047` | **CVE-2023-31047 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.2.19, 4.1.9, 4.2.1. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2023-36053` | **CVE-2023-36053 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.2.20, 4.1.10, 4.2.3. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2023-41164` | **CVE-2023-41164 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.2.21, 4.1.11, 4.2.5. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2023-41164` | **CVE-2023-41164 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.2.21, 4.1.11, 4.2.5. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2023-43665` | **CVE-2023-43665 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.2.22, 4.1.12, 4.2.6. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2023-46695` | **CVE-2023-46695 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.2.23, 4.1.13, 4.2.7. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2024-24680` | **CVE-2024-24680 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.2.24, 4.2.10, 5.0.2. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2024-27351` | **CVE-2024-27351 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.2.25, 4.2.11, 5.0.3. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2024-27351` | **CVE-2024-27351 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 3.2.25, 4.2.11, 5.0.3. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2024-45231` | **CVE-2024-45231 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 4.2.16, 5.0.9, 5.1.1. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2024-45231` | **CVE-2024-45231 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 4.2.16, 5.0.9, 5.1.1. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2025-48432` | **CVE-2025-48432 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 4.2.22, 5.1.10, 5.2.2. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2026-114582` | **CVE-2026-114582 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 5.2.19, 6.0.10, 6.1.3. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2026-15307` | **CVE-2026-15307 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 5.2.17, 6.0.8. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2026-15830` | **CVE-2026-15830 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 5.2.17, 6.0.8, 6.1.1. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2026-15830` | **CVE-2026-15830 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 5.2.17, 6.0.8. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2026-53877` | **CVE-2026-53877 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 5.2.16, 6.0.7. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2026-53878` | **CVE-2026-53878 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 5.2.16, 6.0.7. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2026-77050` | **CVE-2026-77050 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 5.2.18, 6.0.9, 6.1.2. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2026-84429` | **CVE-2026-84429 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 5.2.18, 6.0.9, 6.1.2. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2026-87890` | **CVE-2026-87890 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 5.2.18, 6.0.9, 6.1.2. |
| **MEDIUM** | `CVE` | `Django@3.2.0` | `CVE-2026-87975` | **CVE-2026-87975 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 5.2.18, 6.0.9, 6.1.2. |
| **MEDIUM** | `CVE` | `lodash@4.17.20` | `CVE-2020-28500` | **CVE-2020-28500 in lodash@4.17.20**<br>Upgrade 'lodash' to a fixed version: 4.17.21. |
| **MEDIUM** | `CVE` | `lodash@4.17.20` | `CVE-2025-13465` | **CVE-2025-13465 in lodash@4.17.20**<br>Upgrade 'lodash' to a fixed version: 4.17.23. |
| **MEDIUM** | `CVE` | `PyYAML@5.3.1` | `CVE-2020-14343` | **CVE-2020-14343 in PyYAML@5.3.1**<br>Upgrade 'PyYAML' to a fixed version: 5.4. |
| **MEDIUM** | `CVE` | `requests@2.25.0` | `CVE-2023-32681` | **CVE-2023-32681 in requests@2.25.0**<br>Upgrade 'requests' to a fixed version: 2.31.0. |
| **MEDIUM** | `CVE` | `requests@2.25.0` | `CVE-2023-32681` | **CVE-2023-32681 in requests@2.25.0**<br>Upgrade 'requests' to a fixed version: 2.31.0, 74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5. |
| **MEDIUM** | `CVE` | `requests@2.25.0` | `CVE-2024-35195` | **CVE-2024-35195 in requests@2.25.0**<br>Upgrade 'requests' to a fixed version: 2.32.0. |
| **MEDIUM** | `CVE` | `requests@2.25.0` | `CVE-2024-35195` | **CVE-2024-35195 in requests@2.25.0**<br>Upgrade 'requests' to a fixed version: 2.32.0. |
| **MEDIUM** | `CVE` | `requests@2.25.0` | `CVE-2024-47081` | **CVE-2024-47081 in requests@2.25.0**<br>Upgrade 'requests' to a fixed version: 2.32.4. |
| **MEDIUM** | `CVE` | `requests@2.25.0` | `CVE-2024-47081` | **CVE-2024-47081 in requests@2.25.0**<br>Upgrade 'requests' to a fixed version: 2.32.4. |
| **MEDIUM** | `CVE` | `requests@2.25.0` | `CVE-2026-25645` | **CVE-2026-25645 in requests@2.25.0**<br>Upgrade 'requests' to a fixed version: 2.33.0. |
| **MEDIUM** | `CVE` | `requests@2.25.0` | `CVE-2026-25645` | **CVE-2026-25645 in requests@2.25.0**<br>Upgrade 'requests' to a fixed version: 2.33.0. |
| **MEDIUM** | `CVE` | `urllib3@1.25.8` | `CVE-2020-26137` | **CVE-2020-26137 in urllib3@1.25.8**<br>Upgrade 'urllib3' to a fixed version: 1.25.9. |
| **MEDIUM** | `CVE` | `urllib3@1.25.8` | `CVE-2020-26137` | **CVE-2020-26137 in urllib3@1.25.8**<br>Upgrade 'urllib3' to a fixed version: 1.25.9, 1dd69c5c5982fae7c87a620d487c2ebf7a6b436b. |
| **MEDIUM** | `CVE` | `urllib3@1.25.8` | `CVE-2021-33503` | **CVE-2021-33503 in urllib3@1.25.8**<br>Upgrade 'urllib3' to a fixed version: 1.26.5, 2d4a3fee6de2fa45eb82169361918f759269b4ec. |
| **MEDIUM** | `CVE` | `urllib3@1.25.8` | `CVE-2023-43804` | **CVE-2023-43804 in urllib3@1.25.8**<br>Upgrade 'urllib3' to a fixed version: 01220354d389cd05474713f8c982d05c9b17aafb, 1.26.17, 2.0.6, 644124ecd0b6e417c527191f866daa05a5a2056d. |
| **MEDIUM** | `CVE` | `urllib3@1.25.8` | `CVE-2023-45803` | **CVE-2023-45803 in urllib3@1.25.8**<br>Upgrade 'urllib3' to a fixed version: 1.26.18, 2.0.7. |
| **MEDIUM** | `CVE` | `urllib3@1.25.8` | `CVE-2023-45803` | **CVE-2023-45803 in urllib3@1.25.8**<br>Upgrade 'urllib3' to a fixed version: 1.26.18, 2.0.7, 4e98d57809dacab1cbe625fddeec1a290c478ea9. |
| **MEDIUM** | `CVE` | `urllib3@1.25.8` | `CVE-2024-37891` | **CVE-2024-37891 in urllib3@1.25.8**<br>Upgrade 'urllib3' to a fixed version: 1.26.19, 2.2.2. |
| **MEDIUM** | `CVE` | `urllib3@1.25.8` | `CVE-2024-37891` | **CVE-2024-37891 in urllib3@1.25.8**<br>Upgrade 'urllib3' to a fixed version: 1.26.19, 2.2.2. |
| **MEDIUM** | `CVE` | `urllib3@1.25.8` | `CVE-2025-50181` | **CVE-2025-50181 in urllib3@1.25.8**<br>Upgrade 'urllib3' to a fixed version: 2.5.0. |
| **MEDIUM** | `CVE` | `urllib3@1.25.8` | `CVE-2025-50181` | **CVE-2025-50181 in urllib3@1.25.8**<br>Upgrade 'urllib3' to a fixed version: 2.5.0. |
| **MEDIUM** | `CVE` | `urllib3@1.25.8` | `CVE-2025-66418` | **CVE-2025-66418 in urllib3@1.25.8**<br>Upgrade 'urllib3' to a fixed version: 2.6.0. |
| **MEDIUM** | `CVE` | `urllib3@1.25.8` | `CVE-2025-66471` | **CVE-2025-66471 in urllib3@1.25.8**<br>Upgrade 'urllib3' to a fixed version: 2.6.0. |
| **MEDIUM** | `CVE` | `urllib3@1.25.8` | `CVE-2026-21441` | **CVE-2026-21441 in urllib3@1.25.8**<br>Upgrade 'urllib3' to a fixed version: 2.6.3. |
| **MEDIUM** | `CVE` | `urllib3@1.25.8` | `CVE-2026-44431` | **CVE-2026-44431 in urllib3@1.25.8**<br>Upgrade 'urllib3' to a fixed version: 2.7.0. |
| **MEDIUM** | `CVE` | `urllib3@1.25.8` | `CVE-2026-97689` | **CVE-2026-97689 in urllib3@1.25.8**<br>Upgrade 'urllib3' to a fixed version: 2.8.0. |
| **MEDIUM** | `DEPENDENCY_CONFUSION` | `(pip-config)` | `DEPCONF-TRUSTED-HOST-3` | **TLS verification disabled via '--trusted-host pypi.internal.acme.corp'**<br>Remove '--trusted-host' and configure valid HTTPS certificates. |
| **MEDIUM** | `TYPOSQUATTING` | `python-fastapi@0.1.0` | `TYPO-COMBO-python-fastapi` | **Possible combosquatting: 'python-fastapi' wraps popular package 'fastapi'**<br>Confirm 'python-fastapi' is an official extension and not a spoof of 'fastapi'. |
| **LOW** | `CVE` | `Django@3.2.0` | `CVE-2026-113593` | **CVE-2026-113593 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 5.2.19, 6.0.10, 6.1.3. |
| **LOW** | `CVE` | `Django@3.2.0` | `CVE-2026-48587` | **CVE-2026-48587 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 5.2.15, 6.0.6. |
| **LOW** | `CVE` | `Django@3.2.0` | `CVE-2026-48588` | **CVE-2026-48588 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 5.2.16, 6.0.7. |
| **LOW** | `CVE` | `Django@3.2.0` | `CVE-2026-6873` | **CVE-2026-6873 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 5.2.15, 6.0.6. |
| **LOW** | `CVE` | `Django@3.2.0` | `CVE-2026-8404` | **CVE-2026-8404 in Django@3.2.0**<br>Upgrade 'Django' to a fixed version: 5.2.15, 6.0.6. |
| **LOW** | `DEPENDENCY_CONFUSION` | `(npm-config)` | `DEPCONF-NPMRC-1` | **Unscoped custom npm registry in .npmrc**<br>Scope all internal npm packages under '@your-org/' and bind that scope in .npmrc. |
