# CloudGuard Demo Script

Use this 5-minute script when presenting CloudGuard to a class, mentor, or reviewer—no AWS account needed!

## Before You Start

1. Open a terminal in the `CloudGuard` project folder.
2. Activate the virtual environment and start the dashboard:
   ```powershell
   .\.venv\Scripts\streamlit.exe run dashboard/app.py
   ```
3. Confirm your browser opens the CloudGuard dashboard with **Demo Mode** toggled **ON**.

## Step-by-Step Walkthrough

### 1. Introduce the Problem (30 seconds)
> "Most cloud security breaches happen because of simple misconfigurations—like a public S3 bucket, an open SSH port, or missing MFA. CloudGuard automatically detects 8 common AWS misconfigurations, explains each risk in plain language, scores your security posture from 0 to 100, and safely fixes S3 and Security Group issues."

### 2. Run a Demo Scan (45 seconds)
1. Point out the sidebar: **Demo Mode** is ON, **AWS Region** is configurable (`us-east-1` by default), and no secret keys are ever entered in the UI.
2. Click **Run Scan**.
3. Highlight the **Security Score (0–100)** and expand **"How is the Security Score calculated?"** to show the exact formula:
   `max(0, 100 - (15×Critical + 10×High + 5×Medium + 2×Low))`.

### 3. Filter and Inspect Findings (60 seconds)
1. Filter the Findings table by **Severity = Critical** to focus on the highest risks first.
2. Filter by **Service = IAM** to show Checks 3, 4, and 5 (console user without MFA, root without MFA, access key older than 90 days).
3. Clear filters and expand one finding (e.g., `demo-orders-db`) to show:
   - Resource ID, Region, Severity
   - Plain-language **Why is this risky?**
   - Step-by-step **How to fix it**

### 4. Demonstrate Safe Auto-Fix (90 seconds)
1. Expand the **S3** finding (`cloudguard-demo-public-assets`).
2. Keep **Dry-run mode** checked and click **Preview Fix (Dry-Run)** — point out that no change was made and the preview was logged.
3. Uncheck **Dry-run mode**, show the **Previous Setting vs. New Setting** diff (all 4 Block Public Access flags moving from `false` to `true`), tick the **confirmation checkbox**, and click **Apply Fix Now**.
4. Show that the finding turns **FIXED** and the **Security Score immediately increases**.
5. Scroll to the **Remediation Audit Log** table to show the UTC timestamp, action, previous setting, and new setting recorded in SQLite.

### 5. Show Scan History & Export Reports (45 seconds)
1. Click **Run Scan** a second time (optional) to show the **Scan History** line chart updating across scans stored in SQLite.
2. Click **Export CSV Report** and **Export PDF Report** to download shareable reports.

### 6. Mention Testing & Least-Privilege Safety (30 seconds)
- Point out `policies/cloudguard_scan_readonly.json` and `policies/cloudguard_fix_remediate.json` are kept strictly separate.
- Mention that all AWS checks and fixes are verified offline using `pytest` and `moto`:
  ```powershell
  .\.venv\Scripts\python.exe -m pytest -v
  ```
