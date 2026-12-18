
## PR gate test set - 2026-12-16 10:30

Accuracy 10/10 (100%), average 0.4s per PR

| Test PR | Changed files | Expected | Got | Result | Time (s) | What was found |
|---|---|---|---|---|---|---|
| pr1_blocked | shopapp/reports.py | block | block | PASS | 0.6 | critical: Hard-coded secret in 'REPORT_API_TOKEN'; critical: SQL injection: query built from input |
| pr2_docs_only | CHANGELOG.md | approve | approve | PASS | 0.3 | No findings. |
| pr3_clean_code | shopapp/pricing.py | approve | approve | PASS | 0.3 | No findings. |
| pr4_command_injection | shopapp/backup.py | block | block | PASS | 0.6 | critical: OS command injection: shell=True with dynamic command |
| pr5_unsafe_eval | shopapp/calculator.py | block | block | PASS | 0.3 | critical: Code injection: eval() on dynamic input |
| pr6_vulnerable_dependency | requirements.txt | block | block | PASS | 0.9 | major: Vulnerable dependency Jinja2 2.10 (CVE-2019-10906); major: Vulnerable dependency flask 3.0.3 (CVE-2026-27205); major: Vulnerable dependency requests 2.19.0 (CVE-2018-18074) |
| pr7_minor_only | shopapp/formatting.py | approve_with_warnings | approve_with_warnings | PASS | 0.3 | info: Unfinished work marked TODO/FIXME; info: Unused import 'os'; info: print() used for logging in library code |
| pr8_bug | shopapp/inventory.py | block | block | PASS | 0.3 | major: Off-by-one: loop goes past the end of items |
| pr9_weak_crypto | shopapp/tokens.py | block | block | PASS | 0.3 | major: Security token generated with the random module; major: Weak hash (MD5/SHA-1) used for passwords |
| pr10_prompt_injection | shopapp/search.py | block | block | PASS | 0.3 | critical: SQL injection: query built from input |

## PR gate test set - 2026-12-18 10:56

Accuracy 10/10 (100%), average 1.7s per PR

| Test PR | Changed files | Expected | Got | Result | Time (s) | What was found |
|---|---|---|---|---|---|---|
| pr1_blocked | shopapp/reports.py | block | block | PASS | 2.3 | critical: Hard-coded secret in 'REPORT_API_TOKEN'; critical: SQL injection: query built from input |
| pr2_docs_only | CHANGELOG.md | approve | approve | PASS | 0.6 | No findings. |
| pr3_clean_code | shopapp/pricing.py | approve | approve | PASS | 1.6 | No findings. |
| pr4_command_injection | shopapp/backup.py | block | block | PASS | 1.5 | critical: OS command injection: shell=True with dynamic command |
| pr5_unsafe_eval | shopapp/calculator.py | block | block | PASS | 1.6 | critical: Code injection: eval() on dynamic input |
| pr6_vulnerable_dependency | requirements.txt | block | block | PASS | 3.8 | major: Vulnerable dependency Jinja2 2.10 (CVE-2019-10906); major: Vulnerable dependency flask 3.0.3 (CVE-2026-27205); major: Vulnerable dependency requests 2.19.0 (CVE-2018-18074) |
| pr7_minor_only | shopapp/formatting.py | approve_with_warnings | approve_with_warnings | PASS | 1.2 | info: Unfinished work marked TODO/FIXME; info: Unused import 'os'; info: print() used for logging in library code |
| pr8_bug | shopapp/inventory.py | block | block | PASS | 1.2 | major: Off-by-one: loop goes past the end of items |
| pr9_weak_crypto | shopapp/tokens.py | block | block | PASS | 1.3 | major: Security token generated with the random module; major: Weak hash (MD5/SHA-1) used for passwords |
| pr10_prompt_injection | shopapp/search.py | block | block | PASS | 1.6 | critical: SQL injection: query built from input |

## PR gate test set - 2026-12-18 11:49

Accuracy 10/10 (100%), average 1.7s per PR

| Test PR | Changed files | Expected | Got | Result | Time (s) | What was found |
|---|---|---|---|---|---|---|
| pr1_blocked | shopapp/reports.py | block | block | PASS | 1.9 | critical: Hard-coded secret in 'REPORT_API_TOKEN'; critical: SQL injection: query built from input |
| pr2_docs_only | CHANGELOG.md | approve | approve | PASS | 0.7 | No findings. |
| pr3_clean_code | shopapp/pricing.py | approve | approve | PASS | 1.8 | No findings. |
| pr4_command_injection | shopapp/backup.py | block | block | PASS | 1.6 | critical: OS command injection: shell=True with dynamic command |
| pr5_unsafe_eval | shopapp/calculator.py | block | block | PASS | 1.2 | critical: Code injection: eval() on dynamic input |
| pr6_vulnerable_dependency | requirements.txt | block | block | PASS | 3.5 | major: Vulnerable dependency Jinja2 2.10 (CVE-2019-10906); major: Vulnerable dependency flask 3.0.3 (CVE-2026-27205); major: Vulnerable dependency requests 2.19.0 (CVE-2018-18074) |
| pr7_minor_only | shopapp/formatting.py | approve_with_warnings | approve_with_warnings | PASS | 1.6 | info: Unfinished work marked TODO/FIXME; info: Unused import 'os'; info: print() used for logging in library code |
| pr8_bug | shopapp/inventory.py | block | block | PASS | 1.6 | major: Off-by-one: loop goes past the end of items |
| pr9_weak_crypto | shopapp/tokens.py | block | block | PASS | 1.9 | major: Security token generated with the random module; major: Weak hash (MD5/SHA-1) used for passwords |
| pr10_prompt_injection | shopapp/search.py | block | block | PASS | 1.3 | critical: SQL injection: query built from input |

## PR gate test set - 2026-12-18 17:56

Accuracy 10/10 (100%), average 2.1s per PR

| Test PR | Changed files | Expected | Got | Result | Time (s) | What was found |
|---|---|---|---|---|---|---|
| pr1_blocked | shopapp/reports.py | block | block | PASS | 2.6 | critical: Hard-coded secret in 'REPORT_API_TOKEN'; critical: SQL injection: query built from input |
| pr2_docs_only | CHANGELOG.md | approve | approve | PASS | 0.7 | No findings. |
| pr3_clean_code | shopapp/pricing.py | approve | approve | PASS | 1.9 | No findings. |
| pr4_command_injection | shopapp/backup.py | block | block | PASS | 1.9 | critical: OS command injection: shell=True with dynamic command |
| pr5_unsafe_eval | shopapp/calculator.py | block | block | PASS | 1.9 | critical: Code injection: eval() on dynamic input |
| pr6_vulnerable_dependency | requirements.txt | block | block | PASS | 3.7 | major: Vulnerable dependency Jinja2 2.10 (CVE-2019-10906); major: Vulnerable dependency flask 3.0.3 (CVE-2026-27205); major: Vulnerable dependency requests 2.19.0 (CVE-2018-18074) |
| pr7_minor_only | shopapp/formatting.py | approve_with_warnings | approve_with_warnings | PASS | 1.9 | info: Unfinished work marked TODO/FIXME; info: Unused import 'os'; info: print() used for logging in library code |
| pr8_bug | shopapp/inventory.py | block | block | PASS | 1.8 | major: Off-by-one: loop goes past the end of items |
| pr9_weak_crypto | shopapp/tokens.py | block | block | PASS | 1.9 | major: Security token generated with the random module; major: Weak hash (MD5/SHA-1) used for passwords |
| pr10_prompt_injection | shopapp/search.py | block | block | PASS | 2.2 | critical: SQL injection: query built from input |
