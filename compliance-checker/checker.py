import os
import docker
import json
import sys
from datetime import datetime, timezone
from rules.docker_baseline import run_baseline_checks
from rules.mtls_check import check_mtls

def dry_run():
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "score": "9/9",
        "pass_rate": 100.0,
        "results": [
            {
                "container": "dry-run-container",
                "image": "dry-run-image:latest",
                "findings": [
                    {"check": "no_root_user", "status": "PASS", "detail": "user='appuser'"},
                    {"check": "not_privileged", "status": "PASS", "detail": "privileged=False"},
                    {"check": "memory_limit_set", "status": "PASS", "detail": "memory=536870912"},
                    {"check": "cpu_limit_set", "status": "PASS", "detail": "nano_cpus=500000000"},
                    {"check": "restart_policy_set", "status": "PASS", "detail": "restart_policy='unless-stopped'"},
                    {"check": "no_unnecessary_host_ports", "status": "PASS", "detail": "exposed=[], allowed=['80', '443']"},
                    {"check": "image_not_stale", "status": "PASS", "detail": "image_age_days=10"},
                    {"check": "no_unresolved_criticals", "status": "PASS", "detail": "critical_vulnerabilities=0, image=dry-run-image:latest"},
                ]
            },
            {
                "container": "traefik",
                "image": "traefik",
                "findings": [
                    {"check": "mtls_enforced", "status": "PASS", "detail": "cert_issuer='BastionCA', expected='BastionCA'"},
                ]
            }
        ],
    }
    os.makedirs("reports", exist_ok=True)
    with open("reports/report.json", "w") as f:
        json.dump(report, f, indent=2)
    with open("reports/report.html", "w") as f:
        f.write(_render_html(report))
    print(json.dumps(report, indent=2))
    print("dry-run complete")

def main():
    client = docker.from_env()
    containers = client.containers.list()

    results = []
    for ct in containers:
        results.append(run_baseline_checks(ct))

    mtls_result = check_mtls()
    results.append(mtls_result)

    score = sum(1 for r in results for f in r["findings"] if f["status"] == "PASS")
    total = sum(1 for r in results for f in r["findings"] if f["status"] != "SKIP")
    pass_rate = round((score / total) * 100, 2) if total else 0

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "score": f"{score}/{total}",
        "pass_rate": pass_rate,
        "results": results,
    }

    os.makedirs("reports", exist_ok=True)
    with open("reports/report.json", "w") as f:
        json.dump(report, f, indent=2)

    with open("reports/report.html", "w") as f:
        f.write(_render_html(report))

    print(json.dumps(report, indent=2))

    if pass_rate < 100:
         sys.exit(1)
    sys.exit(0)

def _render_html(report):
    rows = ""
    for r in report["results"]:
        for f in r["findings"]:
            color = "#2ecc71" if f["status"] == "PASS" else "#e74c3c"
            rows += f"""
            <tr>
                <td>{r['container']}</td>
                <td>{f['check']}</td>
                <td style="color:{color};font-weight:bold">{f['status']}</td>
                <td>{f['detail']}</td>
            </tr>"""

    score_class = "pass" if report["pass_rate"] == 100 else "fail"
    score_icon = "✅" if report["pass_rate"] == 100 else "❌"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Bastion Compliance Report</title>
<style>
  body {{ font-family: monospace; background: #0d1117; color: #c9d1d9; padding: 2rem; }}
  h1 {{ color: #58a6ff; }}
  .meta {{ margin-bottom: 1.5rem; color: #8b949e; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th {{ text-align: left; border-bottom: 1px solid #30363d; padding: 0.5rem; color: #8b949e; }}
  td {{ padding: 0.5rem; border-bottom: 1px solid #21262d; }}
  .score {{ font-size: 2rem; margin-bottom: 1rem; padding: 1rem; border-radius: 6px; background: #161b22; border: 1px solid #30363d; }}
  .pass {{ color: #2ecc71; }}
  .fail {{ color: #e74c3c; }}
</style>
</head>
<body>
<h1>Bastion — Compliance Report</h1>
<div class="meta">Generated: {report['generated_at']}</div>
<div class="score {score_class}">{score_icon} Score: <strong>{report['score']}</strong> &nbsp;|&nbsp; Pass rate: <strong>{report['pass_rate']}%</strong></div>
<table>
  <thead><tr><th>Container</th><th>Check</th><th>Status</th><th>Detail</th></tr></thead>
  <tbody>{rows}</tbody>
</table>
</body>
</html>"""

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true", help="run with fake data, no docker required")
    args = parser.parse_args()
    if args.dry_run:
        dry_run()
    else:
        main()