# TruffleHog Secret Scanner — Feature Demonstration

![Python Version](https://img.shields.io/badge/python-3.x-blue.svg)
![Status](https://img.shields.io/badge/status-educational-brightgreen.svg)

## Description
This project is an educational simulation of the industry-standard **TruffleHog secret scanning tool**. It demonstrates the core functionality of a modern DevSecOps security pipeline by identifying hardcoded secrets, analyzing their potential blast radius, actively preventing future leaks, and orchestrating the remediation process.

## Key Features
* **Detect**: Multi-source code scanning utilizing regular expressions and entropy logic. Scans the local filesystem, Git commit history, Dockerfile layers, and mocked remote URLs.
* **Analyze**: Maps the exact permissions and resources each secret grants access to, automatically generating a comparative Risk Score (out of 10).
* **Prevent**: Intercepts leaks before they happen by dynamically installing `pre-commit` and `pre-receive` Git hooks, and configuring CI/CD pipelines (e.g., GitHub Actions workflows).
* **Remediate**: Monitors key rotation status and outputs actionable, step-by-step developer guides to revoke exposed keys safely.

## Installation & Setup
**Prerequisites**: Python 3.7 or higher

This project is a standalone simulation and requires no external dependencies! It uses pure Python.

```bash
# Clone the repository
git clone <your-repo-url>
cd trufflehog-demo

# Run the demonstration script
python3 trufflehog_demo.py
```

## Usage
Running the script initiates a live end-to-end CLI execution flow:
1. Performs a deep scan of the simulated environment.
2. Formats the output with detailed, color-coded CLI tables highlighting the location and severity of each finding.
3. Automatically sets up security guardrails directly inside the `.git/hooks` and `.github/workflows` directories.
4. Simulates a blocked developer commit, natively verifying the hook's functionality.
5. Emits detailed rotation guides for the discovered vulnerabilities.

## Outputs
After execution, the tool consolidates all findings into formal scan reports inside the `/reports` directory:
- `reports/scan_report.json`: Structured JSON dump of all vulnerabilities for API integrations.
- `reports/scan_report.html`: An interactive, stylized visual dashboard presenting the complete security posture. 
