
import csv
import ipaddress
from pathlib import Path
from collections import Counter

# Project directories
PROJECT_DIR = Path(__file__).resolve().parent.parent
LOG_FILE = PROJECT_DIR / "data" / "security_logs.csv"
IOC_FILE = PROJECT_DIR / "threat_intel" / "known_iocs.csv"
REPORT_DIR = PROJECT_DIR / "reports"
REPORT_FILE = REPORT_DIR / "ioc_analysis_report.txt"


def load_iocs():
    """Load known indicators of compromise from CSV."""
    indicators = {}

    with IOC_FILE.open("r", newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)

        for row in reader:
            indicator = row["indicator"].strip().lower()
            severity = row["severity"].strip().upper()
            indicators[indicator] = severity

    return indicators


def analyze_logs():
    """Analyze security logs and identify known IOCs."""
    known_iocs = load_iocs()
    findings = []
    ip_counts = Counter()

    with LOG_FILE.open("r", newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)

        for row in reader:
            source_ip = row["source_ip"].strip()
            destination = row["destination"].strip()
            event = row["event"].strip()

            ip_counts[source_ip] += 1

            indicators_found = []

            matched_iocs = []

            for value in (source_ip, destination):
                normalized_value = value.strip().lower()

                if normalized_value in known_iocs:
                    matched_iocs.append({
                        "indicator": value,
                        "severity": known_iocs[normalized_value]
                    })

            # Validate IP address formatting
            try:
                ipaddress.ip_address(source_ip)
            except ValueError:
                findings.append({
                    "severity": "MEDIUM",
                    "event": event,
                    "source_ip": source_ip,
                    "destination": destination,
                    "details": "Invalid source IP address format."
                })

            if matched_iocs:
                for match in matched_iocs:
                    findings.append({
                        "severity": match["severity"],
                        "event": event,
                        "source_ip": source_ip,
                        "destination": destination,
                        "details": "Known IOC match: " + match["indicator"]
                    })

    return findings, ip_counts


def generate_report(findings, ip_counts):
    """Generate a text report of IOC analysis."""
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    with REPORT_FILE.open("w", encoding="utf-8") as file:
        file.write("PYTHON IOC LOG ANALYZER - INVESTIGATION REPORT\n")
        file.write("=" * 55 + "\n\n")

        file.write(f"Total IOC findings: {len(findings)}\n\n")

        severity_counts = Counter(
            finding["severity"] for finding in findings
        )

        file.write("SEVERITY SUMMARY\n")
        file.write("-" * 55 + "\n")
        for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            file.write(
                f"{severity}: {severity_counts.get(severity, 0)}\n"
            )

        file.write("\n")

        file.write("SOURCE IP ACTIVITY\n")
        file.write("-" * 55 + "\n")

        for ip, count in ip_counts.most_common():
            file.write(f"{ip}: {count} event(s)\n")

        file.write("\nDETAILED FINDINGS\n")
        file.write("-" * 55 + "\n")

        for number, finding in enumerate(findings, start=1):
            file.write(f"\nFinding #{number}\n")
            for key, value in finding.items():
                file.write(f"{key.replace('_', ' ').title()}: {value}\n")

        file.write("\nANALYST NOTES\n")
        file.write("These results are based on simulated lab data.\n")
        file.write("IOC matches require analyst validation before escalation.\n")

    print(f"Analysis complete. Report saved to: {REPORT_FILE}")


def main():
    findings, ip_counts = analyze_logs()
    generate_report(findings, ip_counts)


if __name__ == "__main__":
    main()
