"""
dashboard/app.py - CloudGuard Streamlit Dashboard.

Run from the project root folder with:
    streamlit run dashboard/app.py

Features:
- Demo Mode (default ON) so everything runs without an AWS account
- Live AWS Mode using your AWS CLI profile and configurable region
- Security Score (0-100) with transparent formula explanation
- Findings table with Severity and Service filters
- Plain-language risk explanation and manual fix steps for every finding
- Scan History chart powered by SQLite
"""

import sys
from pathlib import Path

# Make sure the project root folder is importable when launched via Streamlit
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pandas as pd
import streamlit as st

import config
from database.db import (
    get_findings_for_scan,
    get_latest_scan,
    get_remediation_logs,
    get_scans,
    init_db,
)
from remediation.dispatcher import apply_remediation
from reports.csv_report import findings_to_csv_bytes
from reports.pdf_report import build_pdf_report
from reports.score import explain_score
from scanners.runner import run_scan


def main() -> None:
    st.set_page_config(
        page_title="CloudGuard - AWS Security Dashboard",
        page_icon="🛡️",
        layout="wide",
    )

    # Ensure the local SQLite database exists on first launch
    init_db()

    st.title("🛡️ CloudGuard: AWS Security Misconfiguration Scanner")
    st.caption(
        "Automated detection (and safe remediation for S3 & Security Groups) "
        "of common AWS security misconfigurations."
    )

    # ------------------------------------------------------------------
    # Sidebar: Scan Controls (Demo Mode ON by default for safety)
    # ------------------------------------------------------------------
    with st.sidebar:
        st.header("Scan Settings")

        demo_mode = st.toggle(
            "Demo Mode (no AWS required)",
            value=True,
            help="Uses realistic mock findings so you can test CloudGuard safely without AWS.",
        )

        selected_region = st.selectbox(
            "AWS Region",
            options=config.COMMON_AWS_REGIONS + ["Custom..."],
            index=0,
        )
        if selected_region == "Custom...":
            region = st.text_input("Enter custom AWS region", value=config.DEFAULT_REGION).strip()
        else:
            region = selected_region

        profile_name = None
        if not demo_mode:
            profile_input = st.text_input(
                "AWS CLI Profile (optional)",
                value=config.DEFAULT_PROFILE or "",
                help="Uses your local AWS CLI profile. Never paste secret keys here!",
            ).strip()
            profile_name = profile_input or None
            st.info(
                "Live AWS Mode runs **read-only** checks first. "
                "No resources are created or changed during a scan."
            )

        run_clicked = st.button("🚀 Run Scan", type="primary", use_container_width=True)

    # ------------------------------------------------------------------
    # Handle "Run Scan" button click
    # ------------------------------------------------------------------
    if run_clicked:
        mode = "demo" if demo_mode else "live"
        with st.spinner(f"Running {mode.upper()} scan in {region}..."):
            try:
                result = run_scan(
                    mode=mode,
                    region=region,
                    profile_name=profile_name,
                    save_to_db=True,
                )
                st.success(
                    f"Scan #{result.scan_id} complete! Found {len(result.findings)} "
                    f"issue(s). Security Score: **{result.score}/100**."
                )
                for err in result.errors:
                    st.warning(err)
            except Exception as exc:
                st.error(f"Scan failed: {exc}")

    # ------------------------------------------------------------------
    # Load latest scan from SQLite
    # ------------------------------------------------------------------
    latest_scan = get_latest_scan()
    if not latest_scan:
        st.info(
            "No scans saved yet. Keep **Demo Mode** enabled and click **Run Scan** "
            "in the sidebar to generate your first report!"
        )
        return

    findings = get_findings_for_scan(latest_scan["id"])
    score_info = explain_score(findings)
    counts = score_info["counts"]

    # ------------------------------------------------------------------
    # Top KPI Row: Score + Severity Breakdown
    # ------------------------------------------------------------------
    st.subheader(
        f"Latest Scan #{latest_scan['id']}  "
        f"({latest_scan['mode'].upper()} • {latest_scan['region']} • {latest_scan['timestamp']})"
    )

    col1, col2, col3, col4, col5, col6 = st.columns(6)
    col1.metric("Security Score", f"{score_info['score']}/100", score_info["label"])
    col2.metric("Open Findings", sum(counts.values()))
    col3.metric("Critical", counts["Critical"])
    col4.metric("High", counts["High"])
    col5.metric("Medium", counts["Medium"])
    col6.metric("Low", counts["Low"])

    st.progress(score_info["score"] / 100)

    with st.expander("How is the Security Score calculated?"):
        st.write(
            "CloudGuard starts at **100 points** and subtracts penalty points "
            "for each **open** finding (findings marked as `fixed` no longer count):"
        )
        st.markdown(
            "- **Critical:** -15 points\n"
            "- **High:** -10 points\n"
            "- **Medium:** -5 points\n"
            "- **Low:** -2 points\n"
            "- Minimum score is **0**."
        )
        st.code(score_info["formula_text"], language="text")

    # Report Download Buttons (CSV & PDF)
    dl_col1, dl_col2, _ = st.columns([1, 1, 3])
    with dl_col1:
        st.download_button(
            label="⬇️ Export CSV Report",
            data=findings_to_csv_bytes(findings),
            file_name=f"cloudguard_scan_{latest_scan['id']}.csv",
            mime="text/csv",
            use_container_width=True,
        )
    with dl_col2:
        st.download_button(
            label="⬇️ Export PDF Report",
            data=build_pdf_report(latest_scan, findings, score_info),
            file_name=f"cloudguard_scan_{latest_scan['id']}.pdf",
            mime="application/pdf",
            use_container_width=True,
        )

    st.divider()

    # ------------------------------------------------------------------
    # Findings Table with Severity & Service Filters
    # ------------------------------------------------------------------
    st.subheader("Security Findings")

    available_services = sorted({f.service for f in findings})
    filter_col1, filter_col2 = st.columns(2)
    with filter_col1:
        selected_severities = st.multiselect(
            "Filter by Severity",
            options=config.SEVERITY_ORDER,
            default=config.SEVERITY_ORDER,
        )
    with filter_col2:
        selected_services = st.multiselect(
            "Filter by Service",
            options=available_services,
            default=available_services,
        )

    filtered = [
        f
        for f in findings
        if f.severity in selected_severities and f.service in selected_services
    ]

    if not filtered:
        st.success("No findings match the selected filters.")
    else:
        table_rows = [
            {
                "Status": f.status.upper(),
                "Severity": f.severity,
                "Service": f.service,
                "Resource ID": f.resource_id,
                "Region": f.region,
                "Finding": f.title,
                "Auto-Fix": "Supported" if f.auto_fixable else "Manual",
            }
            for f in filtered
        ]
        st.dataframe(pd.DataFrame(table_rows), use_container_width=True, hide_index=True)

        st.markdown("#### Finding Details & Remediation Steps")
        for f in filtered:
            status_badge = "✅ FIXED" if f.status == "fixed" else f.severity.upper()
            header = f"[{status_badge}] {f.service} — {f.resource_id}: {f.title}"
            with st.expander(header):
                meta1, meta2, meta3 = st.columns(3)
                meta1.write(f"**Region:** `{f.region}`")
                meta2.write(f"**Severity:** {f.severity}")
                meta3.write(
                    f"**Auto-Fix:** {'Supported (S3 / SG)' if f.auto_fixable else 'Manual only'}"
                )
                st.markdown("**Why is this risky?**")
                st.write(f.risk_explanation)
                st.markdown("**How to fix it:**")
                st.code(f.remediation_steps, language="text")

                # Auto-Fix controls (ONLY for Checks 1 & 2 while still open)
                if f.auto_fixable and f.status == "open":
                    st.markdown("---")
                    st.markdown("**Automated Remediation (Safe Auto-Fix)**")
                    is_demo_scan = latest_scan["mode"] == "demo"
                    key_base = f"fix_{latest_scan['id']}_{f.db_id}"

                    dry_run_choice = st.checkbox(
                        "Dry-run mode (preview only, make no changes)",
                        value=True,
                        key=f"{key_base}_dryrun",
                    )

                    if f.check_id == "CHECK_1_S3_PUBLIC":
                        st.caption(
                            "Preview: All 4 S3 Block Public Access flags will be set to `True`."
                        )
                        before_view = {"public_access_block": f.details.get("public_access_block", {})}
                        after_view = {
                            "public_access_block": {
                                "BlockPublicAcls": True,
                                "IgnorePublicAcls": True,
                                "BlockPublicPolicy": True,
                                "RestrictPublicBuckets": True,
                            }
                        }
                    else:
                        st.caption(
                            "Preview: Only exact public SSH (22) / RDP (3389) ingress rules will be revoked."
                        )
                        before_view = {"revoked_ingress_rules": f.details.get("offending_permissions", [])}
                        after_view = {"revoked_ingress_rules": [], "status": "public SSH/RDP rules removed"}

                    diff_col1, diff_col2 = st.columns(2)
                    with diff_col1:
                        st.write("Previous Setting")
                        st.json(before_view)
                    with diff_col2:
                        st.write("New Setting")
                        st.json(after_view)

                    confirmed = False
                    if not dry_run_choice:
                        target_label = "DEMO simulation" if is_demo_scan else "LIVE AWS account"
                        confirmed = st.checkbox(
                            f"I confirm I want to apply this fix to my {target_label}.",
                            value=False,
                            key=f"{key_base}_confirm",
                        )

                    btn_label = (
                        "Preview Fix (Dry-Run)"
                        if dry_run_choice
                        else "Apply Fix Now"
                    )
                    if st.button(btn_label, key=f"{key_base}_btn"):
                        action_res = apply_remediation(
                            finding=f,
                            dry_run=dry_run_choice,
                            confirmed=confirmed,
                            demo_mode=is_demo_scan,
                            profile_name=None if is_demo_scan else latest_scan.get("profile"),
                            scan_id=latest_scan["id"],
                        )
                        if action_res.status == "preview":
                            st.info(action_res.message)
                        elif action_res.status == "applied":
                            st.success(action_res.message)
                            st.rerun()
                        elif action_res.status == "skipped":
                            st.warning(action_res.message)
                        else:
                            st.error(action_res.message)

    st.divider()

    # ------------------------------------------------------------------
    # Remediation Audit Log
    # ------------------------------------------------------------------
    st.subheader("Remediation Audit Log")
    audit_logs = get_remediation_logs()
    if not audit_logs:
        st.caption("No auto-fix previews or changes have been recorded yet.")
    else:
        log_rows = [
            {
                "Timestamp (UTC)": entry["timestamp"],
                "Mode": "DRY-RUN" if entry["dry_run"] else "APPLY",
                "Status": entry["status"].upper(),
                "Service": entry["service"],
                "Resource ID": entry["resource_id"],
                "Action": entry["action"],
                "Previous Setting": str(entry["previous_setting"]),
                "New Setting": str(entry["new_setting"]),
                "Message": entry["message"],
            }
            for entry in audit_logs
        ]
        st.dataframe(pd.DataFrame(log_rows), use_container_width=True, hide_index=True)

    st.divider()

    # ------------------------------------------------------------------
    # Scan History Chart
    # ------------------------------------------------------------------
    st.subheader("Scan History")
    scans = get_scans()
    if len(scans) == 1:
        st.info("Run another scan to see your Security Score trend over time.")

    history_df = pd.DataFrame(scans)
    history_df["Scan"] = history_df["id"].apply(lambda i: f"#{i}")
    chart_df = history_df.set_index("Scan")[["score"]].rename(columns={"score": "Security Score"})
    st.line_chart(chart_df, height=250)

    display_cols = [
        "id",
        "timestamp",
        "mode",
        "region",
        "score",
        "total_findings",
        "critical_count",
        "high_count",
        "medium_count",
        "low_count",
    ]
    st.dataframe(history_df[display_cols], use_container_width=True, hide_index=True)


if __name__ == "__main__":
    main()
