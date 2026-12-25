# CloudGuard Architecture

This diagram shows how data flows through CloudGuard—from running a scan (in Demo Mode or Live AWS Mode) to calculating the score, saving history, safely auto-fixing S3/Security Group issues, and exporting reports.

```mermaid
flowchart TD
    User["User (Browser)"] --> UI["Streamlit Dashboard\n(dashboard/app.py)"]

    UI -->|"Run Scan (Demo or Live)"| Runner["Scan Runner\n(scanners/runner.py)"]

    Runner -->|"Demo Mode"| Demo["Mock Data\n(scanners/demo_data.py)"]
    Runner -->|"Live AWS Mode\n(Read-Only IAM Policy)"| Session["AWS CLI Profile Session\n(scanners/aws_session.py)"]

    Session --> S3["Check 1: S3 Public Access\n(s3_scanner.py)"]
    Session --> SG["Check 2: Open SSH/RDP SGs\n(sg_scanner.py)"]
    Session --> IAM["Checks 3-5: IAM & Root MFA\n(iam_scanner.py)"]
    Session --> CT["Check 6: CloudTrail Logging\n(cloudtrail_scanner.py)"]
    Session --> EBS["Check 7: Unencrypted EBS\n(ebs_scanner.py)"]
    Session --> RDS["Check 8: Public RDS\n(rds_scanner.py)"]

    Demo --> Score["Security Score\n(reports/score.py)"]
    S3 & SG & IAM & CT & EBS & RDS --> Score

    Score --> DB[("SQLite Database\ndata/cloudguard.db\n(scans, findings, remediation_logs)")]
    DB --> UI

    UI -->|"Auto-Fix (Checks 1 & 2 only)\nDry-Run Default + Confirmation"| Fixer["Remediation Dispatcher\n(remediation/dispatcher.py)"]
    Fixer --> FixS3["S3 Block Public Access\n(s3_remediation.py)"]
    Fixer --> FixSG["Revoke Open SSH/RDP\n(sg_remediation.py)"]
    FixS3 & FixSG -->|"Audit Log (before/after)"| DB

    UI --> Exports["CSV & PDF Reports\n(reports/csv_report.py, pdf_report.py)"]
```

## Security Separation Principle

1. **Read-only scanning policy** (`policies/cloudguard_scan_readonly.json`) only grants `List*`, `Describe*`, and `Get*` permissions needed for Checks 1–8.
2. **Separate remediation policy** (`policies/cloudguard_fix_remediate.json`) only grants `s3:PutBucketPublicAccessBlock` and `ec2:RevokeSecurityGroupIngress`.
3. **No hardcoded secrets:** credentials always come from the user's local AWS CLI profile or environment chain.
4. **Local storage:** SQLite (`data/cloudguard.db`) and exported reports are ignored by `.gitignore`.

## Optional Future Extension (Not Yet Built)

If requested later, automated email alerts can be added using AWS native serverless services:

```mermaid
flowchart LR
    EB["Amazon EventBridge\n(Scheduled Rule)"] --> Lambda["AWS Lambda\n(Runs CloudGuard Checks)"]
    Lambda --> SNS["Amazon SNS Topic"]
    SNS --> Email["Security Team Email"]
```
