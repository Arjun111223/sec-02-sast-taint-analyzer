# SAST Engine — AST Taint Analysis for Python

A static application security scanner that does **real taint tracking on the
AST**, not regex grepping.

## Analysis
- **Sources** — `request.args/form/json/data/cookies/headers`, `input()`, `sys.argv`, `os.environ`, network reads
- **Propagation** — assignment, augmented assignment, tuple unpacking, f-strings, `%`/`.format()`, concatenation, containers, conditional expressions, and return values of user functions that themselves return a source
- **Sanitiser kill** — `shlex.quote`, `html.escape`, `secure_filename`, `int()`/`float()` coercion, parameterised queries, `yaml.SafeLoader`; a sanitised path is *not* reported
- **Sinks** — SQL execute, `os.system`/`subprocess`, `eval`/`exec`, `pickle.loads`, `yaml.load`, response HTML, `send_file`/`open`, `urlopen`/`requests` (SSRF), Jinja2 SSTI
- **Non-taint rules** — weak hashes, `random` for tokens, `verify=False`, `debug=True`, `==` on secrets (timing side channel)
- **Secret scanning** — provider signatures (AWS, GitHub, Stripe-style, private keys, DB URIs) plus a **Shannon-entropy** fallback, with placeholder suppression

## Results on the test corpus
| | Findings |
|---|---|
| `vulnerable_app.py` (true positives) | **19** across 11 rule classes — 11 critical, 6 high, 2 medium |
| `safe_app.py` (hardened counterpart) | **0 false positives** |
| Precision | **100%** |

Two false positives were present in the first run — bare-name sanitiser imports
and `yaml.load(..., Loader=SafeLoader)` — and both were fixed rather than
tolerated. A scanner that flags correct code is one developers switch off.

Output: **SARIF 2.1.0** with CWE and OWASP Top 10 mappings and `security-severity`
scores, directly ingestible by GitHub code scanning. CI gate fails the build on
critical findings.

## Run
```
python main.py       # writes results.sarif
```
