# Username Timing Analyzer

A Python-based command-line interface (CLI) tool for statistically analyzing **timing attacks** against web login endpoints to identify potential **timing-based username enumeration vulnerabilities**.

---

## Concept & Methodology

In some insecure authentication implementations, server response times may vary depending on whether a **username exists** or not. For example, password hashing may only be performed when a username is found in the database, resulting in measurable timing differences.

Instead of relying on a fixed threshold (e.g., "if the response takes longer than 150ms, the username is valid"), this tool:

1. Establishes a **statistical baseline** using multiple usernames that are known not to exist.
2. Tests each candidate username multiple times to reduce the impact of network noise and random fluctuations.
3. Uses **Welch's t-test** and **Cohen's d** to determine whether observed timing differences are statistically significant and practically meaningful, rather than random noise.

This approach enables **adaptive thresholding** based on actual measurements from the target environment instead of relying on hardcoded timing values.

---

## Project Architecture

```text
timing_enum_analyzer/
├── cli.py            # CLI entry point, argument parsing, and orchestration
├── config.py         # TargetConfig and RunConfig dataclasses
├── http_client.py    # Login requests, precise timing measurements, and CSRF support
├── rate_limiter.py   # Randomized request delays (jitter) to reduce noise and lockout risks
├── sampler.py        # Repeated username sampling, warm-up, and emergency stop detection
├── analyzer.py       # Statistical engine: outlier removal, t-test, Cohen's d, and verdict generation
└── reporter.py       # Colored terminal output (Rich), JSON, and CSV reporting
```

### Execution Workflow

```text
CLI parses command-line arguments
   |
   v
Sampler.run_baseline()
   └── Tests multiple known-invalid usernames N times
   |
   v
TimingAnalyzer initialization
   └── Calculates baseline mean and standard deviation
   |
   v
Sampler.run_candidates()
   └── Tests each candidate username N times
   |
   v
TimingAnalyzer.analyze()
   └── Performs statistical analysis and generates a verdict
   |
   v
Reporter
   └── Displays or exports the results
```

---

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/Tahasoltani766/username-timing-analyzer.git
cd timing-enum-analyzer
```

### 2. Create and activate a virtual environment

**Linux / macOS:**

```bash
python3 -m venv venv
source venv/bin/activate
```

**Windows (PowerShell):**

```powershell
python -m venv venv
venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
pip install -e .
```

After installation, the `timing-enum-analyzer` command should be available.

Alternatively, run the tool directly:

```bash
python -m timing_enum_analyzer.cli --help
```

---

## Usage

### Basic Usage

```bash
timing-enum-analyzer \
  --url https://target.example.com/login \
  --username-field username \
  --password-field password \
  --users-file examples/candidates.txt \
  --baseline-users zzz_fake_user_1 zzz_fake_user_2 zzz_fake_user_3 \
  --samples 25 \
  --baseline-samples 60 \
  --min-delay 0.3 \
  --max-delay 0.8 \
  --yes-i-am-authorized
```

### CSRF Token Support

If the login form requires a CSRF token that must be retrieved from a page using an HTTP GET request:

```bash
timing-enum-analyzer \
  --url https://target.example.com/login \
  --csrf-url https://target.example.com/login \
  --csrf-field csrf_token \
  --csrf-regex 'name="csrf_token" value="([^"]+)"' \
  --users-file examples/candidates.txt \
  --baseline-users zzz_fake_1 zzz_fake_2 \
  --yes-i-am-authorized
```

### Using a Burp Suite Proxy

To route requests through Burp Suite for simultaneous manual inspection:

```bash
timing-enum-analyzer \
  --url https://target.example.com/login \
  --proxy http://127.0.0.1:8080 \
  --insecure \
  --users-file examples/candidates.txt \
  --baseline-users zzz_fake_1 zzz_fake_2 \
  --yes-i-am-authorized
```

### Exporting Results to JSON

```bash
timing-enum-analyzer \
  --url https://target.example.com/login \
  --users-file examples/candidates.txt \
  --baseline-users zzz_fake_1 zzz_fake_2 \
  --output-format json \
  --output-file results.json \
  --yes-i-am-authorized
```


---
## Example Output

The following example demonstrates how the tool analyzes
login response times and identifies potential timing-based
username enumeration vulnerabilities.

![Timing Analysis Results](example.png)

In this example, the tool identifies `admin` as a
`likely_valid_username` based on a statistically significant
timing difference compared to the baseline.

Other tested usernames show timing behavior statistically
similar to the baseline and are classified as `likely_invalid`.

**Note:** These results are illustrative. Timing-based findings
should be manually verified and should not be treated as
definitive proof of username validity.
---

## Command-Line Arguments

| Argument                                          | Description                                                                 |
| ------------------------------------------------- | --------------------------------------------------------------------------- |
| `--url`                                           | Login endpoint URL                                                          |
| `--username-field` / `--password-field`           | Form field names for username and password                                  |
| `--users-file`                                    | Text file containing candidate usernames, one per line                      |
| `--baseline-users`                                | Usernames known or assumed not to exist, used to establish the baseline     |
| `--samples`                                       | Number of measurements per candidate username                               |
| `--baseline-samples`                              | Total number of baseline measurements distributed across baseline usernames |
| `--min-delay` / `--max-delay`                     | Randomized delay range between requests, in seconds                         |
| `--z-threshold`, `--p-threshold`, `--effect-size` | Statistical thresholds used for verdict generation                          |
| `--no-abort-on-status-change`                     | Disables automatic stopping when HTTP status codes change                   |
| `--yes-i-am-authorized`                           | **Required.** Confirms that you have authorization to test the target       |

### Analysis Verdicts

Each candidate username receives one of the following verdicts:

- `likely_valid_username` — The observed timing difference is statistically significant and sufficiently meaningful.
- `likely_invalid` — The observed timing behavior is statistically similar to the baseline.
- `inconclusive` — The collected data is insufficient to reach a reliable conclusion; additional samples may be required.

> **Note:** Results are indicators, not definitive proof of username validity. Always manually verify `likely_valid_username` findings using additional methods, such as differences in error messages or HTTP response bodies, before including them in a penetration testing report.

---

## Ethical & Security Considerations

- This tool generates multiple login requests and may trigger account lockouts, WAF rules, rate limiting, or security alerts in the target organization's SIEM.
- Always operate within the agreed **Rules of Engagement (RoE)** defined for the penetration testing engagement.
- Use appropriate `--min-delay` and `--max-delay` values and reasonable sample counts to minimize service disruption.
- The `--yes-i-am-authorized` flag is an acknowledgment mechanism, not an actual security control. The user remains responsible for obtaining proper authorization.

---

## Roadmap

- [ ] True parallel execution with integrated rate limiting
- [ ] Multi-step login support (e.g., OAuth / SSO redirect chains)
- [ ] Automatic lockout pattern detection based on IP address and username
- [ ] Mann-Whitney U test as a non-parametric alternative to Welch's t-test

---

## License

This project is licensed under the **MIT License**. See the [LICENSE](LICENSE) file for details.
