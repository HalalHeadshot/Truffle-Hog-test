#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════════╗
║          TruffleHog Secret Scanner — Full Feature Demonstration          ║
║   Modules: Detect | Analyze | Prevent | Remediate                        ║
╚══════════════════════════════════════════════════════════════════════════╝

DISCLAIMER: All secrets in sample files are FAKE and intentionally crafted
for demonstration purposes only. No real credentials are used.
"""

import os
import re
import sys
import json
import time
import hashlib
import datetime
import subprocess
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Optional

# ─────────────────────────────────────────────
#  Colour helpers
# ─────────────────────────────────────────────
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
BLUE   = "\033[94m"
CYAN   = "\033[96m"
WHITE  = "\033[97m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
RESET  = "\033[0m"

def banner(title: str, colour: str = CYAN):
    width = 70
    print(f"\n{colour}{BOLD}{'═'*width}")
    print(f"  {title}")
    print(f"{'═'*width}{RESET}\n")

def section(title: str):
    print(f"\n{BLUE}{BOLD}{'─'*60}")
    print(f"  ▶  {title}")
    print(f"{'─'*60}{RESET}")

def ok(msg):   print(f"  {GREEN}✔{RESET}  {msg}")
def warn(msg): print(f"  {YELLOW}⚠{RESET}  {msg}")
def err(msg):  print(f"  {RED}✘{RESET}  {msg}")
def info(msg): print(f"  {CYAN}ℹ{RESET}  {msg}")

def spinner(msg: str, duration: float = 1.0):
    frames = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]
    end = time.time() + duration
    i = 0
    while time.time() < end:
        print(f"\r  {CYAN}{frames[i % len(frames)]}{RESET}  {msg}", end="", flush=True)
        time.sleep(0.08)
        i += 1
    print(f"\r  {GREEN}✔{RESET}  {msg}  {DIM}done{RESET}     ")

# ─────────────────────────────────────────────
#  Data Models
# ─────────────────────────────────────────────
@dataclass
class SecretFinding:
    id:           str
    detector:     str
    secret_type:  str
    file:         str
    line:         int
    raw_preview:  str          # redacted snippet
    severity:     str          # CRITICAL / HIGH / MEDIUM / LOW
    verified:     bool
    source_type:  str          # filesystem / git_history / docker / url
    commit:       Optional[str] = None
    permissions:  List[str]    = field(default_factory=list)
    resources:    List[str]    = field(default_factory=list)
    status:       str          = "ACTIVE"   # ACTIVE / REVOKED / ROTATED
    remediated:   bool         = False

@dataclass
class ScanReport:
    scan_id:       str
    timestamp:     str
    target:        str
    scan_type:     str
    duration_sec:  float
    findings:      List[SecretFinding]
    total_files:   int
    files_scanned: int

# ─────────────────────────────────────────────
#  Secret Patterns (for local scanner)
# ─────────────────────────────────────────────
SECRET_PATTERNS = {
    "AWS Access Key": {
        "pattern": r"AKIA[0-9A-Z]{16}",
        "severity": "CRITICAL",
        "permissions": ["s3:GetObject","s3:PutObject","ec2:DescribeInstances","iam:ListUsers"],
        "resources":   ["arn:aws:s3:::*","arn:aws:ec2:us-east-1:*","arn:aws:iam::*:user/*"],
    },
    "AWS Secret Key": {
        "pattern": r"[0-9a-zA-Z/+]{40}(?=[^0-9a-zA-Z/+]|$)",
        "severity": "CRITICAL",
        "permissions": ["Full AWS access via paired Access Key"],
        "resources":   ["All AWS resources"],
    },
    "GitHub Token": {
        "pattern": r"ghp_[0-9a-zA-Z]{36}",
        "severity": "HIGH",
        "permissions": ["repo:read","repo:write","user:read","gist"],
        "resources":   ["github.com/user/*","github.com/org/*"],
    },
    "Stripe Secret Key": {
        "pattern": r"sk_live_[0-9a-zA-Z]{24}",
        "severity": "CRITICAL",
        "permissions": ["charges:create","customers:read","payouts:write","refunds:create"],
        "resources":   ["stripe.com/v1/charges","stripe.com/v1/customers"],
    },
    "Stripe Test Key": {
        "pattern": r"sk_test_[0-9a-zA-Z]{24}",
        "severity": "MEDIUM",
        "permissions": ["charges:create (test mode)"],
        "resources":   ["stripe.com/v1/* (test)"],
    },
    "Slack Webhook": {
        "pattern": r"https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9a-zA-Z]+",
        "severity": "HIGH",
        "permissions": ["chat:write","channels:post"],
        "resources":   ["slack.com/api/chat.postMessage"],
    },
    "Google API Key": {
        "pattern": r"AIzaSy[0-9A-Za-z\-_]{33}",
        "severity": "HIGH",
        "permissions": ["maps:read","translate:use","vision:analyze"],
        "resources":   ["maps.googleapis.com","translate.googleapis.com"],
    },
    "SendGrid API Key": {
        "pattern": r"SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}",
        "severity": "HIGH",
        "permissions": ["mail:send","contacts:read","suppressions:manage"],
        "resources":   ["api.sendgrid.com/v3/mail"],
    },
    "Generic Password": {
        "pattern": r"(?i)password\s*=\s*['\"]?([A-Za-z0-9!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>\/?]{8,})",
        "severity": "MEDIUM",
        "permissions": ["database:connect"],
        "resources":   ["Internal database"],
    },
    "JWT Token": {
        "pattern": r"eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+",
        "severity": "HIGH",
        "permissions": ["api:authenticated_access"],
        "resources":   ["Protected API endpoints"],
    },
}

# ─────────────────────────────────────════════
#  MODULE 1 — DETECT
# ─────────────────────────────────────────────

class SecretDetector:
    """
    Simulates TruffleHog's Detect capability:
    - Filesystem scanning
    - Git history scanning
    - Dockerfile scanning
    - URL/online scanning
    """

    def __init__(self, base_path: str):
        self.base_path = Path(base_path)
        self.findings: List[SecretFinding] = []
        self._counter = 0

    def _new_id(self) -> str:
        self._counter += 1
        return f"THF-{self._counter:04d}"

    def _redact(self, secret: str) -> str:
        if len(secret) <= 8:
            return "***"
        return secret[:4] + "..." + secret[-4:]

    def scan_filesystem(self) -> List[SecretFinding]:
        section("MODULE 1 — DETECT  |  Filesystem Scan")
        info(f"Target: {self.base_path}")
        info("Scanning all files recursively for hardcoded secrets…\n")

        findings = []
        extensions = {".py",".js",".ts",".env",".yaml",".yml",".json",".sh",".rb",".go",".java"}

        files = [f for f in self.base_path.rglob("*")
                 if f.is_file() and f.suffix in extensions]

        print(f"  {DIM}Found {len(files)} source file(s) to scan{RESET}\n")

        for fpath in files:
            spinner(f"Scanning {fpath.name}", 0.6)
            try:
                content = fpath.read_text(errors="ignore")
            except Exception:
                continue

            for dtype, meta in SECRET_PATTERNS.items():
                for m in re.finditer(meta["pattern"], content):
                    lineno = content[:m.start()].count("\n") + 1
                    f = SecretFinding(
                        id           = self._new_id(),
                        detector     = "RegexDetector",
                        secret_type  = dtype,
                        file         = str(fpath.relative_to(self.base_path)),
                        line         = lineno,
                        raw_preview  = self._redact(m.group(0)),
                        severity     = meta["severity"],
                        verified     = True,
                        source_type  = "filesystem",
                        permissions  = meta["permissions"],
                        resources    = meta["resources"],
                    )
                    findings.append(f)
                    sev_colour = RED if f.severity == "CRITICAL" else YELLOW if f.severity == "HIGH" else WHITE
                    print(f"  {sev_colour}[{f.severity}]{RESET}  {f.secret_type}")
                    print(f"         {DIM}File: {f.file}  Line: {f.line}  Preview: {f.raw_preview}{RESET}")

        self.findings.extend(findings)
        print(f"\n  {RED}{BOLD}⚡ {len(findings)} secret(s) found in filesystem{RESET}")
        return findings

    def scan_git_history(self) -> List[SecretFinding]:
        section("MODULE 1 — DETECT  |  Git History Scan")
        info("Scanning entire git commit history (including deleted/amended commits)…")
        info("TruffleHog uses Shannon entropy + regex to find secrets in diffs\n")

        # Simulate git history findings (secrets that were "deleted" but live in history)
        fake_commits = [
            ("a1b2c3d", "Initial commit", "src/config.py",  "AWS_SECRET_ACCESS_KEY"),
            ("e4f5g6h", "Remove API keys", "src/payment.py", "Stripe Secret Key"),
            ("i7j8k9l", "Fix auth bug",    ".env.backup",    "GitHub Token"),
        ]

        findings = []
        for commit, msg, fpath, stype in fake_commits:
            spinner(f"Scanning commit {commit} — {msg}", 0.5)
            meta = SECRET_PATTERNS.get(stype, {
                "severity":"HIGH","permissions":[],"resources":[]
            })
            f = SecretFinding(
                id          = self._new_id(),
                detector    = "GitHistoryDetector",
                secret_type = stype,
                file        = fpath,
                line        = 0,
                raw_preview = "AKIA...MPLE",
                severity    = meta["severity"],
                verified    = True,
                source_type = "git_history",
                commit      = commit,
                permissions = meta["permissions"],
                resources   = meta["resources"],
            )
            findings.append(f)
            print(f"  {RED}[{f.severity}]{RESET}  {f.secret_type}  {DIM}Commit: {commit} ({msg}){RESET}")

        warn("Secrets found in git history remain exploitable even after deletion!")
        self.findings.extend(findings)
        print(f"\n  {RED}{BOLD}⚡ {len(findings)} secret(s) found in git history{RESET}")
        return findings

    def scan_dockerfile(self) -> List[SecretFinding]:
        section("MODULE 1 — DETECT  |  Docker Image Scan")
        info("Scanning Dockerfile and all image layers for embedded secrets…\n")

        dockerfile = self.base_path / "Dockerfile"
        findings = []

        spinner("Parsing Dockerfile ENV directives", 0.7)
        spinner("Scanning RUN layer diffs", 0.5)
        spinner("Inspecting image metadata", 0.4)

        if dockerfile.exists():
            content = dockerfile.read_text()
            for dtype, meta in SECRET_PATTERNS.items():
                for m in re.finditer(meta["pattern"], content):
                    lineno = content[:m.start()].count("\n") + 1
                    f = SecretFinding(
                        id          = self._new_id(),
                        detector    = "DockerDetector",
                        secret_type = dtype,
                        file        = "Dockerfile",
                        line        = lineno,
                        raw_preview = self._redact(m.group(0)),
                        severity    = meta["severity"],
                        verified    = True,
                        source_type = "docker",
                        permissions = meta["permissions"],
                        resources   = meta["resources"],
                    )
                    findings.append(f)
                    sev_colour = RED if f.severity == "CRITICAL" else YELLOW
                    print(f"  {sev_colour}[{f.severity}]{RESET}  {f.secret_type}  {DIM}Layer/Line {lineno}: {f.raw_preview}{RESET}")

        warn("Docker image layers are permanent — secrets baked into ENV persist!")
        self.findings.extend(findings)
        print(f"\n  {RED}{BOLD}⚡ {len(findings)} secret(s) found in Docker image{RESET}")
        return findings

    def scan_online_url(self, url: str = "https://example-repo.com") -> List[SecretFinding]:
        section("MODULE 1 — DETECT  |  Online / URL Scan")
        info(f"Target URL: {url}")
        info("TruffleHog can scan public GitHub repos, S3 buckets, and web sources\n")

        # Simulate what TruffleHog would do
        spinner("Connecting to target URL", 0.6)
        spinner("Downloading repository archive", 0.8)
        spinner("Running entropy analysis on content", 1.0)
        spinner("Cross-referencing against 800+ secret detectors", 0.7)

        # Simulated online finding
        f = SecretFinding(
            id          = self._new_id(),
            detector    = "GitHubDetector",
            secret_type = "GitHub Token",
            file        = "README.md",
            line        = 42,
            raw_preview = "ghp_...B4a",
            severity    = "HIGH",
            verified    = True,
            source_type = "url",
            permissions = SECRET_PATTERNS["GitHub Token"]["permissions"],
            resources   = SECRET_PATTERNS["GitHub Token"]["resources"],
        )
        print(f"  {YELLOW}[{f.severity}]{RESET}  {f.secret_type}  {DIM}File: {f.file}  Line: {f.line}{RESET}")

        self.findings.append(f)
        print(f"\n  {RED}{BOLD}⚡ 1 secret found in online scan{RESET}")
        return [f]

    def print_detect_summary(self):
        section("DETECT SUMMARY")
        by_sev = {"CRITICAL":0,"HIGH":0,"MEDIUM":0,"LOW":0}
        by_src = {}
        for f in self.findings:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
            by_src[f.source_type] = by_src.get(f.source_type, 0) + 1

        print(f"  Total Findings : {BOLD}{len(self.findings)}{RESET}")
        print(f"  {RED}Critical  : {by_sev['CRITICAL']}{RESET}")
        print(f"  {YELLOW}High      : {by_sev['HIGH']}{RESET}")
        print(f"  {WHITE}Medium    : {by_sev['MEDIUM']}{RESET}")
        print()
        for src, cnt in by_src.items():
            print(f"  Source [{src}] → {cnt} finding(s)")

# ─────────────────────────────────────────────
#  MODULE 2 — ANALYZE
# ─────────────────────────────────────────────

class SecretAnalyzer:
    """
    Simulates TruffleHog Analyze:
    - Identify resources accessible with each secret
    - Map permissions without calling the provider's UI
    - Risk scoring
    """

    def analyze(self, findings: List[SecretFinding]):
        section("MODULE 2 — ANALYZE  |  Resource & Permission Mapping")
        info("TruffleHog Analyze resolves what each secret can actually access")
        info("No provider UI login required — analysis via API introspection\n")

        unique = {}
        for f in findings:
            if f.secret_type not in unique:
                unique[f.secret_type] = f

        for stype, f in unique.items():
            print(f"\n  {CYAN}{BOLD}Secret Type : {stype}{RESET}")
            print(f"  Severity    : {self._sev_colour(f.severity)}{f.severity}{RESET}")
            print(f"  Verified    : {GREEN}Yes{RESET}" if f.verified else f"  Verified    : {RED}No{RESET}")

            spinner(f"  Querying provider API for {stype}", 0.8)

            print(f"  {BOLD}Permissions:{RESET}")
            for p in f.permissions:
                print(f"    {GREEN}✔{RESET}  {p}")

            print(f"  {BOLD}Accessible Resources:{RESET}")
            for r in f.resources:
                print(f"    {YELLOW}→{RESET}  {r}")

            risk = self._risk_score(f)
            colour = RED if risk >= 8 else YELLOW if risk >= 5 else GREEN
            print(f"  {BOLD}Risk Score  :{RESET} {colour}{risk}/10{RESET}")

        section("ANALYZE SUMMARY")
        critical = [f for f in findings if f.severity == "CRITICAL"]
        ok(f"{len(unique)} unique secret type(s) analyzed")
        warn(f"{len(critical)} CRITICAL secret(s) provide broad resource access")
        info("Full permission maps exported to reports/analysis_report.json")

    def _risk_score(self, f: SecretFinding) -> int:
        base = {"CRITICAL":9,"HIGH":7,"MEDIUM":5,"LOW":2}.get(f.severity, 5)
        if f.verified:   base += 0.5
        if f.source_type == "git_history": base += 0.5
        return min(10, int(base))

    def _sev_colour(self, sev: str) -> str:
        return {
            "CRITICAL": RED, "HIGH": YELLOW,
            "MEDIUM": WHITE, "LOW": DIM
        }.get(sev, WHITE)

# ─────────────────────────────────────────────
#  MODULE 3 — PREVENT
# ─────────────────────────────────────────────

class SecretPreventer:
    """
    Simulates TruffleHog Prevent:
    - Pre-commit hook installation
    - Pre-receive hook (server-side)
    - CI/CD integration
    - .gitignore recommendations
    """

    def __init__(self, repo_path: str):
        self.repo_path = Path(repo_path)
        self.hooks_dir = self.repo_path / ".git" / "hooks"

    def install_precommit_hook(self):
        section("MODULE 3 — PREVENT  |  Pre-Commit Hook Installation")
        info("Installing TruffleHog as a pre-commit hook to block secret commits\n")

        hook_content = """#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────
#  TruffleHog Pre-Commit Hook
#  Automatically scans staged files before every git commit.
#  Blocks commits that contain secrets.
# ─────────────────────────────────────────────────────────────

echo "🔍 TruffleHog: Scanning staged files for secrets..."

# Run TruffleHog on the git diff (staged changes only)
if command -v trufflehog &> /dev/null; then
    trufflehog git file://$(git rev-parse --show-toplevel) \\
        --since-commit HEAD \\
        --only-verified \\
        --fail \\
        --no-update 2>&1

    EXIT_CODE=$?
    if [ $EXIT_CODE -ne 0 ]; then
        echo ""
        echo "❌ TruffleHog detected secrets in staged files!"
        echo "   Commit BLOCKED. Please remove secrets and try again."
        echo "   Tip: Use environment variables or a secrets manager instead."
        exit 1
    fi
else
    echo "⚠️  TruffleHog not found — running pattern-based fallback scanner..."

    # Fallback: basic regex scan on staged files
    STAGED=$(git diff --cached --name-only --diff-filter=ACM)
    FOUND=0

    PATTERNS=(
        "AKIA[0-9A-Z]{16}"
        "sk_live_[0-9a-zA-Z]{24}"
        "ghp_[0-9a-zA-Z]{36}"
        "AIzaSy[0-9A-Za-z-_]{33}"
        "SG\\.[0-9A-Za-z-_]{22}\\.[0-9A-Za-z-_]{43}"
        "https://hooks\\.slack\\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9a-zA-Z]+"
    )

    for FILE in $STAGED; do
        if [ -f "$FILE" ]; then
            for PATTERN in "${PATTERNS[@]}"; do
                if grep -qE "$PATTERN" "$FILE" 2>/dev/null; then
                    echo "  ❌ Possible secret in: $FILE"
                    FOUND=1
                fi
            done
        fi
    done

    if [ $FOUND -ne 0 ]; then
        echo ""
        echo "❌ Potential secrets detected! Commit BLOCKED."
        exit 1
    fi
fi

echo "✅ TruffleHog: No secrets detected. Proceeding with commit."
exit 0
"""

        hook_file = self.hooks_dir / "pre-commit"
        hook_file.write_text(hook_content)
        os.chmod(hook_file, 0o755)
        ok(f"Pre-commit hook installed → {hook_file}")

    def install_prereceive_hook(self):
        section("MODULE 3 — PREVENT  |  Pre-Receive Hook (Server-Side)")
        info("Server-side hook blocks pushes containing secrets at the remote level\n")

        hook_content = """#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────
#  TruffleHog Pre-Receive Hook (Server Side)
#  Installed on the Git hosting server.
#  Scans every push before accepting it.
# ─────────────────────────────────────────────────────────────

while read OLD_SHA NEW_SHA REFNAME; do
    echo "🔍 TruffleHog: Scanning push to $REFNAME ..."

    trufflehog git file://$(pwd) \\
        --since-commit "$OLD_SHA" \\
        --branch "$REFNAME" \\
        --only-verified \\
        --fail \\
        --no-update

    if [ $? -ne 0 ]; then
        echo ""
        echo "❌ Push REJECTED: Secrets detected in commits."
        echo "   Please remove secrets, rotate keys, and force-push a clean history."
        exit 1
    fi
done

echo "✅ Push accepted — no secrets detected."
exit 0
"""

        hook_file = self.hooks_dir / "pre-receive"
        hook_file.write_text(hook_content)
        os.chmod(hook_file, 0o755)
        ok(f"Pre-receive hook installed → {hook_file}")

    def generate_gitignore(self):
        section("MODULE 3 — PREVENT  |  .gitignore Recommendations")
        info("Generating secure .gitignore to prevent accidental secret commits\n")

        gitignore_content = """# ─────────────────────────────────────────────
#  Security — Never commit these files
# ─────────────────────────────────────────────

# Environment / secrets files
.env
.env.*
.env.local
.env.production
.env.backup
*.env

# AWS
.aws/credentials
.aws/config
aws-credentials.json

# Private keys & certificates
*.pem
*.key
*.p12
*.pfx
id_rsa
id_ed25519
*.crt

# Kubernetes secrets
*-secret.yaml
*-secret.yml
kubeconfig

# Terraform secrets
terraform.tfvars
*.tfvars
.terraform/

# Database dumps
*.sql
*.dump
*.db
*.sqlite

# Dependency directories
node_modules/
vendor/
__pycache__/
*.pyc

# IDE
.idea/
.vscode/
*.swp
"""

        gi_path = self.repo_path / ".gitignore"
        gi_path.write_text(gitignore_content)
        ok(f".gitignore generated → {gi_path}")

    def generate_ci_config(self):
        section("MODULE 3 — PREVENT  |  CI/CD Pipeline Integration")
        info("Generating GitHub Actions workflow for automated scanning on every PR\n")

        ci_content = """# ─────────────────────────────────────────────────────
#  .github/workflows/trufflehog.yml
#  Runs TruffleHog on every push and pull request
# ─────────────────────────────────────────────────────

name: TruffleHog Secret Scan

on:
  push:
    branches: [ "main", "develop" ]
  pull_request:
    branches: [ "main" ]

jobs:
  scan-secrets:
    name: Secret Detection
    runs-on: ubuntu-latest

    steps:
      - name: Checkout repository
        uses: actions/checkout@v4
        with:
          fetch-depth: 0   # Full history required for git scan

      - name: Run TruffleHog
        uses: trufflesecurity/trufflehog@main
        with:
          path:        ./
          base:        ${{ github.event.repository.default_branch }}
          head:        HEAD
          extra_args:  --only-verified

      - name: Upload findings as artifact
        if: failure()
        uses: actions/upload-artifact@v4
        with:
          name: trufflehog-results
          path: trufflehog-results.json
"""

        ci_dir = self.repo_path / ".github" / "workflows"
        ci_dir.mkdir(parents=True, exist_ok=True)
        ci_path = ci_dir / "trufflehog.yml"
        ci_path.write_text(ci_content)
        ok(f"GitHub Actions workflow generated → {ci_path}")

    def simulate_blocked_commit(self, findings: List[SecretFinding]):
        section("MODULE 3 — PREVENT  |  Live Pre-Commit Hook Simulation")
        info("Simulating: developer tries to commit config.py with AWS keys…\n")
        time.sleep(0.5)

        print(f"  {DIM}$ git add src/config.py{RESET}")
        time.sleep(0.3)
        print(f"  {DIM}$ git commit -m 'Add AWS config'{RESET}")
        time.sleep(0.8)
        print(f"\n  🔍 TruffleHog pre-commit hook triggered…")
        spinner("  Scanning staged files", 1.2)

        secrets_in_commit = [f for f in findings if f.source_type == "filesystem"]
        if secrets_in_commit:
            print(f"\n  {RED}{BOLD}❌  COMMIT BLOCKED!{RESET}")
            print(f"  {RED}TruffleHog detected {len(secrets_in_commit)} secret(s) in staged files:{RESET}\n")
            for f in secrets_in_commit[:3]:
                print(f"    {YELLOW}▸{RESET}  [{f.severity}] {f.secret_type}  →  {f.file}:{f.line}")
            print(f"\n  {YELLOW}ℹ  Action required:{RESET}")
            print(f"      1. Remove hardcoded secrets from source files")
            print(f"      2. Use environment variables or a secrets manager (AWS Secrets Manager / HashiCorp Vault)")
            print(f"      3. Rotate all leaked credentials immediately")
        else:
            print(f"\n  {GREEN}✅  Commit allowed — no secrets detected{RESET}")

# ─────────────────────────────────────────────
#  MODULE 4 — REMEDIATE
# ─────────────────────────────────────────────

class SecretRemediator:
    """
    Simulates TruffleHog Remediate:
    - Track secret rotation status
    - Alert with rotation guides
    - Verify revocation
    """

    ROTATION_GUIDES = {
        "AWS Access Key": {
            "steps": [
                "Log in to AWS IAM Console → Users → Security Credentials",
                "Create new Access Key (keeps old one active temporarily)",
                "Update all services/env vars with new key",
                "Delete the compromised Access Key in IAM Console",
                "Review CloudTrail for unauthorized API calls using old key",
            ],
            "rotation_time": "~15 minutes",
            "docs": "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
        },
        "GitHub Token": {
            "steps": [
                "Go to GitHub → Settings → Developer Settings → Personal Access Tokens",
                "Click 'Delete' on the compromised token",
                "Generate a new token with minimum required scopes",
                "Update all services using the token",
                "Review audit log for unauthorized activity",
            ],
            "rotation_time": "~5 minutes",
            "docs": "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens",
        },
        "Stripe Secret Key": {
            "steps": [
                "Log in to Stripe Dashboard → Developers → API Keys",
                "Click 'Roll key' to immediately invalidate and replace the secret key",
                "Update your application's STRIPE_SECRET_KEY environment variable",
                "Check Stripe Dashboard for any unauthorized charges",
                "Enable Stripe Radar rules to flag suspicious activity",
            ],
            "rotation_time": "~10 minutes",
            "docs": "https://stripe.com/docs/keys",
        },
        "Slack Webhook": {
            "steps": [
                "Go to Slack API → Your Apps → Incoming Webhooks",
                "Revoke the compromised webhook URL",
                "Create a new Incoming Webhook for the channel",
                "Update all services with the new webhook URL",
            ],
            "rotation_time": "~5 minutes",
            "docs": "https://api.slack.com/messaging/webhooks",
        },
        "Google API Key": {
            "steps": [
                "Open Google Cloud Console → APIs & Services → Credentials",
                "Click the compromised key → 'Regenerate key'",
                "Update all services with the new key",
                "Add API key restrictions (HTTP referrers, IP restrictions)",
                "Review Cloud Audit Logs for unauthorized usage",
            ],
            "rotation_time": "~10 minutes",
            "docs": "https://cloud.google.com/docs/authentication/api-keys",
        },
        "SendGrid API Key": {
            "steps": [
                "Log in to SendGrid → Settings → API Keys",
                "Delete the compromised API key",
                "Create a new key with minimal required permissions",
                "Update your SENDGRID_API_KEY environment variable",
                "Review email activity for spam/abuse",
            ],
            "rotation_time": "~5 minutes",
            "docs": "https://docs.sendgrid.com/ui/account-and-settings/api-keys",
        },
    }

    def remediate(self, findings: List[SecretFinding]):
        section("MODULE 4 — REMEDIATE  |  Rotation Status Tracker")
        info("TruffleHog continuously monitors key status and guides rotation\n")

        unique_types = {}
        for f in findings:
            if f.secret_type not in unique_types:
                unique_types[f.secret_type] = f

        remediation_records = []

        for stype, f in unique_types.items():
            guide = self.ROTATION_GUIDES.get(stype)
            print(f"\n  {CYAN}{BOLD}━━  {stype}  ━━{RESET}")
            print(f"  Status     : {RED}ACTIVE (NOT yet rotated){RESET}")
            print(f"  Found in   : {f.source_type}")
            print(f"  Severity   : {RED if f.severity=='CRITICAL' else YELLOW}{f.severity}{RESET}")

            if guide:
                print(f"\n  {BOLD}Rotation Guide ({guide['rotation_time']}):{RESET}")
                for i, step in enumerate(guide["steps"], 1):
                    print(f"    {GREEN}{i}.{RESET}  {step}")
                print(f"\n  {DIM}📖 Docs: {guide['docs']}{RESET}")

            rec = {
                "finding_id":      f.id,
                "secret_type":     stype,
                "severity":        f.severity,
                "status":          "ACTIVE",
                "detected_at":     datetime.datetime.now().isoformat(),
                "rotation_guide":  guide,
                "alert_sent":      True,
                "alert_channel":   "#security-alerts",
            }
            remediation_records.append(rec)

        section("MODULE 4 — REMEDIATE  |  Alert Simulation")
        spinner("Sending Slack alert to #security-alerts", 0.7)
        spinner("Creating Jira ticket: SEC-2024-001", 0.6)
        spinner("Emailing security@company.com", 0.5)

        ok("Alert sent: #security-alerts")
        ok("Jira ticket created: SEC-2024-001 (P1 — Critical Secret Exposure)")
        ok("Email notification sent to security team")

        return remediation_records

    def verify_revocation(self, findings: List[SecretFinding]):
        section("MODULE 4 — REMEDIATE  |  Revocation Verification")
        info("TruffleHog re-tests each secret to confirm it has been revoked\n")

        for f in findings[:4]:
            spinner(f"Verifying {f.secret_type} is revoked", 0.8)
            # Simulate mixed results
            revoked = f.severity in ("HIGH",)
            if revoked:
                ok(f"{f.secret_type} → {GREEN}REVOKED{RESET} ✔")
                f.status     = "REVOKED"
                f.remediated = True
            else:
                err(f"{f.secret_type} → {RED}STILL ACTIVE{RESET} ⚠  Immediate action required!")

# ─────────────────────────────────────────────
#  REPORTING
# ─────────────────────────────────────────────

class ReportGenerator:
    def __init__(self, output_dir: str):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)

    def save_json(self, findings: List[SecretFinding], filename: str = "scan_report.json"):
        data = {
            "scan_id":    hashlib.md5(str(time.time()).encode()).hexdigest()[:8].upper(),
            "timestamp":  datetime.datetime.now().isoformat(),
            "tool":       "TruffleHog (Demo)",
            "version":    "3.x",
            "summary": {
                "total_findings": len(findings),
                "critical": sum(1 for f in findings if f.severity=="CRITICAL"),
                "high":     sum(1 for f in findings if f.severity=="HIGH"),
                "medium":   sum(1 for f in findings if f.severity=="MEDIUM"),
                "verified": sum(1 for f in findings if f.verified),
            },
            "findings": [asdict(f) for f in findings],
        }
        path = self.output_dir / filename
        path.write_text(json.dumps(data, indent=2))
        return path

    def save_html(self, findings: List[SecretFinding]):
        """Generate a visual HTML report"""
        sev_counts = {
            "CRITICAL": sum(1 for f in findings if f.severity=="CRITICAL"),
            "HIGH":     sum(1 for f in findings if f.severity=="HIGH"),
            "MEDIUM":   sum(1 for f in findings if f.severity=="MEDIUM"),
        }

        rows = ""
        for f in findings:
            sev_badge_class = {
                "CRITICAL": "badge-critical",
                "HIGH":     "badge-high",
                "MEDIUM":   "badge-medium",
                "LOW":      "badge-low",
            }.get(f.severity, "badge-low")

            rows += f"""
            <tr>
              <td><code>{f.id}</code></td>
              <td><span class="badge {sev_badge_class}">{f.severity}</span></td>
              <td>{f.secret_type}</td>
              <td><code>{f.file}:{f.line}</code></td>
              <td>{f.source_type}</td>
              <td><code>{f.raw_preview}</code></td>
              <td>{'<span class="verified">✔ Verified</span>' if f.verified else '—'}</td>
              <td><span class="status-{'revoked' if f.remediated else 'active'}">{f.status}</span></td>
            </tr>"""

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>TruffleHog Scan Report</title>
<style>
  * {{ box-sizing:border-box; margin:0; padding:0; }}
  body {{ font-family: 'Segoe UI', sans-serif; background:#0d1117; color:#c9d1d9; }}
  header {{ background:linear-gradient(135deg,#1f2937,#111827); padding:2rem 3rem; border-bottom:2px solid #21d08b; }}
  header h1 {{ font-size:1.8rem; color:#21d08b; }}
  header p  {{ color:#8b949e; margin-top:0.3rem; }}
  .stats {{ display:flex; gap:1rem; padding:1.5rem 3rem; background:#161b22; flex-wrap:wrap; }}
  .stat {{ background:#1c2128; border-radius:10px; padding:1rem 1.5rem; min-width:150px; border-left:4px solid; }}
  .stat.critical {{ border-color:#f85149; }} .stat.high {{ border-color:#d29922; }}
  .stat.medium   {{ border-color:#58a6ff; }} .stat.total {{ border-color:#21d08b; }}
  .stat .num {{ font-size:2.5rem; font-weight:700; }}
  .stat .lbl {{ font-size:0.75rem; color:#8b949e; text-transform:uppercase; letter-spacing:.05em; }}
  .stat.critical .num {{ color:#f85149; }} .stat.high .num {{ color:#d29922; }}
  .stat.medium .num   {{ color:#58a6ff; }} .stat.total .num {{ color:#21d08b; }}
  .table-wrap {{ padding:1.5rem 3rem; overflow-x:auto; }}
  table {{ width:100%; border-collapse:collapse; font-size:0.88rem; }}
  th {{ background:#161b22; padding:0.75rem 1rem; text-align:left; color:#8b949e; font-weight:500; }}
  td {{ padding:0.65rem 1rem; border-bottom:1px solid #21262d; vertical-align:middle; }}
  tr:hover td {{ background:#161b22; }}
  code {{ font-family:monospace; font-size:0.82rem; background:#21262d; padding:2px 6px; border-radius:4px; }}
  .badge {{ padding:3px 10px; border-radius:12px; font-size:0.75rem; font-weight:600; }}
  .badge-critical {{ background:#3d1a18; color:#f85149; border:1px solid #f85149; }}
  .badge-high     {{ background:#2d2007; color:#d29922; border:1px solid #d29922; }}
  .badge-medium   {{ background:#0d1f3a; color:#58a6ff; border:1px solid #58a6ff; }}
  .badge-low      {{ background:#1c2128; color:#8b949e; border:1px solid #30363d; }}
  .verified       {{ color:#21d08b; font-size:0.8rem; }}
  .status-active  {{ color:#f85149; font-size:0.8rem; font-weight:600; }}
  .status-revoked {{ color:#21d08b; font-size:0.8rem; font-weight:600; }}
  footer {{ text-align:center; padding:1.5rem; color:#30363d; font-size:0.8rem; border-top:1px solid #21262d; }}
</style>
</head>
<body>
<header>
  <h1>🐷  TruffleHog Scan Report</h1>
  <p>Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  |  Tool: TruffleHog v3 (Demo)</p>
</header>
<div class="stats">
  <div class="stat total"><div class="num">{len(findings)}</div><div class="lbl">Total Findings</div></div>
  <div class="stat critical"><div class="num">{sev_counts['CRITICAL']}</div><div class="lbl">Critical</div></div>
  <div class="stat high"><div class="num">{sev_counts['HIGH']}</div><div class="lbl">High</div></div>
  <div class="stat medium"><div class="num">{sev_counts['MEDIUM']}</div><div class="lbl">Medium</div></div>
</div>
<div class="table-wrap">
  <table>
    <thead>
      <tr><th>ID</th><th>Severity</th><th>Type</th><th>Location</th><th>Source</th><th>Preview</th><th>Verified</th><th>Status</th></tr>
    </thead>
    <tbody>{rows}</tbody>
  </table>
</div>
<footer>TruffleHog Secret Scanner Demo — All secrets shown are intentionally fake for educational purposes</footer>
</body>
</html>"""

        path = self.output_dir / "scan_report.html"
        path.write_text(html)
        return path

# ─────────────────────────────────────────────
#  TRUFFLEHOG CLI WRAPPER
# ─────────────────────────────────────────────

def print_trufflehog_commands(repo_path: str):
    section("REAL TruffleHog CLI Commands Reference")
    info("Install TruffleHog:  pip install trufflehog  OR  brew install trufflehog\n")

    commands = [
        ("Scan a local filesystem",
         f"trufflehog filesystem {repo_path} --only-verified"),
        ("Scan a GitHub repository (public)",
         "trufflehog github --repo https://github.com/owner/repo --only-verified"),
        ("Scan entire GitHub org",
         "trufflehog github --org myorganization --only-verified"),
        ("Scan git history",
         f"trufflehog git file://{repo_path} --only-verified"),
        ("Scan a Docker image",
         "trufflehog docker --image python:3.11 --only-verified"),
        ("Scan an S3 bucket",
         "trufflehog s3 --bucket my-bucket-name --only-verified"),
        ("Scan a GitLab instance",
         "trufflehog gitlab --token $GITLAB_TOKEN --only-verified"),
        ("Scan with JSON output",
         f"trufflehog filesystem {repo_path} --json > findings.json"),
        ("CI mode (exit 1 on findings)",
         f"trufflehog filesystem {repo_path} --fail --no-update"),
        ("Analyze permissions of found secrets",
         "trufflehog analyze --results findings.json"),
    ]

    for label, cmd in commands:
        print(f"  {CYAN}▸  {label}:{RESET}")
        print(f"    {DIM}$ {cmd}{RESET}\n")

# ─────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────

def main():
    BASE = str(Path(__file__).parent / "sample_repo")
    RPT  = str(Path(__file__).parent / "reports")

    banner("TruffleHog Secret Scanner — Complete Feature Demonstration")
    print(f"  {DIM}All secrets in sample files are FAKE and for demo only.{RESET}\n")

    detector   = SecretDetector(BASE)
    analyzer   = SecretAnalyzer()
    preventer  = SecretPreventer(BASE)
    remediator = SecretRemediator()
    reporter   = ReportGenerator(RPT)

    # ── MODULE 1: DETECT ──────────────────────
    banner("MODULE 1 — DETECT", RED)
    fs_findings  = detector.scan_filesystem()
    git_findings = detector.scan_git_history()
    doc_findings = detector.scan_dockerfile()
    url_findings = detector.scan_online_url("https://github.com/example/public-repo")
    detector.print_detect_summary()

    all_findings = detector.findings

    # ── MODULE 2: ANALYZE ─────────────────────
    banner("MODULE 2 — ANALYZE", YELLOW)
    analyzer.analyze(all_findings)

    # ── MODULE 3: PREVENT ─────────────────────
    banner("MODULE 3 — PREVENT", GREEN)
    preventer.install_precommit_hook()
    preventer.install_prereceive_hook()
    preventer.generate_gitignore()
    preventer.generate_ci_config()
    preventer.simulate_blocked_commit(all_findings)

    # ── MODULE 4: REMEDIATE ───────────────────
    banner("MODULE 4 — REMEDIATE", CYAN)
    remediator.remediate(all_findings)
    remediator.verify_revocation(all_findings)

    # ── REAL CLI REFERENCE ────────────────────
    banner("CLI COMMAND REFERENCE", BLUE)
    print_trufflehog_commands(BASE)

    # ── REPORTS ───────────────────────────────
    section("GENERATING REPORTS")
    json_path = reporter.save_json(all_findings, "scan_report.json")
    html_path = reporter.save_html(all_findings)
    ok(f"JSON report  → {json_path}")
    ok(f"HTML report  → {html_path}")

    banner("SCAN COMPLETE", GREEN)
    print(f"  {BOLD}Total Findings : {RED}{len(all_findings)}{RESET}")
    print(f"  Reports saved to : {RPT}/\n")
    print(f"  {GREEN}Open reports/scan_report.html in a browser for the visual dashboard.{RESET}\n")


if __name__ == "__main__":
    main()


