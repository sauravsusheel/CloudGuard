# CloudGuard: Automated Detection and Remediation of Cloud Security Misconfigurations

A beginner-friendly Python project that scans AWS accounts for **8 common security misconfigurations**, calculates a transparent **0–100 security score**, saves scan history in **SQLite**, displays everything in a **Streamlit dashboard**, supports **safe auto-fix** for S3 and Security Groups, and exports **CSV and PDF reports**.

> **No AWS account yet?** CloudGuard includes **Demo Mode** (enabled by default), so you can run the full dashboard, score calculator, auto-fix workflow, history charts, and report exports completely offline.

---

## Features

### 8 Automated Security Checks
Each check lives in its own well-commented function inside `scanners/`:

| # | Check | Service | Severity | Auto-Fix |
|---|---|---|---|---|
| 1 | S3 buckets with public access or Block Public Access off | S3 | Critical / High | Yes |
| 2 | Security groups allowing SSH (22) or RDP (3389) from `0.0.0.0/0` or `::/0` | EC2 | Critical | Yes |
| 3 | IAM users with console access but no MFA | IAM | High | No |
| 4 | Root account without MFA | IAM | Critical | No |
| 5 | Active IAM access keys older than 90 days | IAM | Medium | No |
| 6 | CloudTrail not enabled or not logging | CloudTrail | High | No |
| 7 | Unencrypted EBS volumes | EBS | Medium | No |
| 8 | Publicly accessible RDS instances | RDS | Critical | No |

Every finding includes: **resource ID**, **region**, **severity**, a **plain-language risk explanation**, and **step-by-step fix instructions**.

### Security Score Formula (0–100)
```text
Score = max(0, 100 - (15 × Critical + 10 × High + 5 × Medium + 2 × Low))
```
- **90–100:** Strong
- **70–89:** Fair
- **40–69:** Needs Attention
- **0–39:** High Risk

Fixed findings no longer subtract points.

### Safe Auto-Fix (Checks 1 & 2 Only)
- **Dry-run by default** (shows a preview without changing anything).
- **Explicit confirmation** required before applying any change.
- **Targeted fixes only:** enables all 4 S3 Block Public Access flags (never deletes objects or policies), and revokes only exact public SSH/RDP ingress rules (skips broad ranges like `0–65535` so unrelated traffic is never broken).
- **Audit log:** every preview and applied change is saved to SQLite with UTC time, previous setting, and new setting.

---

## Project Structure

```text
CloudGuard/
├── config.py                  # Region, thresholds, score weights
├── models.py                  # Finding, ScanResult, RemediationResult dataclasses
├── requirements.txt           # Python dependencies
├── .gitignore                 # Ignores secrets, .env, DB files, exports, caches
├── policies/
│   ├── cloudguard_scan_readonly.json   # Read-only IAM policy (Checks 1-8)
│   └── cloudguard_fix_remediate.json   # Separate fix IAM policy (Checks 1-2)
├── scanners/                  # AWS & Demo Mode scanners (one function per check)
├── remediation/               # Dry-run/confirmed auto-fix + audit logging
├── database/                  # SQLite schema and query helpers
├── reports/                   # Security score calculator + CSV/PDF exporters
├── dashboard/                 # Streamlit web dashboard
├── docs/                      # Architecture diagram & demo script
└── tests/                     # pytest + moto test suite (no real AWS needed)
```

---

## Quick Start (Windows PowerShell)

### 1. Create a virtual environment and install packages
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Run the dashboard (Demo Mode works immediately)
```powershell
streamlit run dashboard/app.py
```

### 3. Run the automated test suite (uses `moto` mocks — no AWS calls)
```powershell
pytest -v
```

---

## Connecting to a Real AWS Account (Optional)

1. Install and configure the AWS CLI using a named profile (never hardcode keys in code!):
   ```powershell
   aws configure --profile cloudguard-readonly
   ```
2. Attach the least-privilege IAM policy to that IAM user/role:
   - For scanning only: attach `policies/cloudguard_scan_readonly.json`.
   - Only if you want Auto-Fix: separately attach `policies/cloudguard_fix_remediate.json`.
3. In the dashboard sidebar:
   - Turn **Demo Mode** OFF.
   - Choose your **AWS Region** (or set `AWS_REGION` / `AWS_DEFAULT_REGION`).
   - Enter your **AWS CLI Profile** name (e.g., `cloudguard-readonly`).
   - Click **Run Scan**.

---

## Documentation

- Architecture diagram: [docs/architecture.md](docs/architecture.md)
- Live presentation walkthrough: [docs/demo_script.md](docs/demo_script.md)

## Optional Future Enhancement

When needed, CloudGuard can be extended with scheduled **email alerts** using **AWS Lambda**, **Amazon EventBridge**, and **Amazon SNS**.
