# Python IOC Log Analyzer

A Python-based cybersecurity project that analyzes security logs and identifies suspicious activity by matching indicators of compromise (IOCs) against a local threat intelligence dataset.

## Project Overview

The Python IOC Log Analyzer helps demonstrate how security analysts can use threat intelligence to investigate security events.

The tool reads security log entries, checks source IP addresses and destination values against known indicators, identifies matches, assigns severity levels, and generates an investigation report.

This project uses simulated security events and documentation-only example indicators for educational purposes.

## Features

- Loads security events from CSV files.
- Loads known indicators of compromise from a threat intelligence CSV file.
- Detects matching IP addresses and domains.
- Supports case-insensitive domain matching.
- Validates source IP address formatting.
- Assigns severity levels based on IOC data.
- Generates an IOC investigation report.
- Summarizes findings by severity.
- Includes automated unit tests.

## Technologies Used

- Python 3.14
- CSV
- IP Address Validation (`ipaddress`)
- Unit Testing (`unittest`)
- PowerShell
- Git and GitHub

## Project Structure

```text
python-ioc-log-analyzer/
|
|-- data/
|   |-- security_logs.csv
|
|-- reports/
|   |-- ioc_analysis_report.txt
|
|-- screenshots/
|   |-- 01-ioc-investigation-report.png
|   |-- 02-unit-test-results.png
|   |-- 03-analyzer-execution.png
|
|-- src/
|   |-- ioc_analyzer.py
|
|-- tests/
|   |-- test_ioc_analyzer.py
|
|-- threat_intel/
|   |-- known_iocs.csv
|
|-- README.md
|-- .gitignore
```

## How the Analyzer Works

1. Reads security events from `data/security_logs.csv`.
2. Loads known indicators from `threat_intel/known_iocs.csv`.
3. Compares source IP addresses and destination values against known indicators.
4. Identifies matching indicators.
5. Assigns severity based on the threat intelligence dataset.
6. Generates an investigation report in the reports directory.

## Running the Project

Make sure Python 3.14 is installed.

Run the analyzer from the project root directory:

```powershell
py -3.14 .\src\ioc_analyzer.py
```

The generated report is saved as:

```text
reports/ioc_analysis_report.txt
```

## Running Unit Tests

Run the automated tests:

```powershell
py -3.14 -m unittest discover -s tests -v
```

## Testing Results

All 5 unit tests passed.

The tests cover:

- Known IP detection.
- Known domain detection.
- Case-insensitive domain matching.
- Clean events generating no findings.
- Medium-severity IOC detection.

## Sample Analysis Results

The sample dataset produces 6 IOC findings.

| Severity | Findings |
|---|---:|
| Critical | 0 |
| High | 5 |
| Medium | 1 |
| Low | 0 |
| Total | 6 |

These results are based on the project's simulated sample data.

## Screenshots

### 1. IOC Investigation Report

![IOC Investigation Report](screenshots/01-ioc-investigation-report.png)

### 2. Unit Test Results

![Unit Test Results](screenshots/02-unit-test-results.png)

### 3. Analyzer Execution

![Analyzer Execution](screenshots/03-analyzer-execution.png)

## Security Disclaimer

This project uses simulated security events and documentation-only example indicators. The findings are for educational and defensive cybersecurity purposes.

The example indicators are not confirmation of active malicious infrastructure. IOC matches should be validated by a security analyst before escalation or response.

## Author

**Usama**

Cybersecurity learner interested in SOC operations, threat intelligence, incident response, and defensive security.

GitHub: https://github.com/Usama-HealthInformatics
