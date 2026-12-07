# Python IOC Log Analyzer



A Python-based Security Operations Center (SOC) tool that analyzes security logs, identifies known Indicators of Compromise (IOCs), and generates an investigation report.



## Project Overview



The Python IOC Log Analyzer automates basic threat intelligence matching by comparing security log events against a known IOC database.



It identifies suspicious IP addresses and domains, assigns severity based on the IOC database, and produces a structured report to support security alert triage.



## Key Features



- IP address IOC detection

- Domain IOC detection

- Case-insensitive IOC matching

- IOC severity classification (HIGH, MEDIUM, LOW)

- Multiple IOC matches within a single event

- Source IP activity tracking

- Automated investigation report generation

- Unit testing with Python unittest



## Project Structure



```text

python-ioc-log-analyzer/

â”‚

â”œâ”€â”€ data/

â”‚   â””â”€â”€ security_logs.csv

â”‚

â”œâ”€â”€ reports/

â”‚   â””â”€â”€ ioc_analysis_report.txt

â”‚

â”œâ”€â”€ screenshots/

â”‚

â”œâ”€â”€ src/

â”‚   â””â”€â”€ ioc_analyzer.py

â”‚

â”œâ”€â”€ tests/

â”‚   â””â”€â”€ test_ioc_analyzer.py

â”‚

â”œâ”€â”€ threat_intel/

â”‚   â””â”€â”€ known_iocs.csv

â”‚

â””â”€â”€ README.md

```



## Technologies Used



- Python 3.14

- CSV data processing

- IP address validation

- Python unittest

- PowerShell



## How It Works



1. Loads security events from a CSV log file.

2. Loads known indicators from the IOC database.

3. Compares source IP addresses and destination values against known IOCs.

4. Identifies matching indicators.

5. Assigns severity based on the IOC database.

6. Tracks source IP activity.

7. Generates an investigation report.



## Running the Project



Clone the repository:



```bash

git clone https://github.com/Usama-HealthInformatics/python-ioc-log-analyzer.git

cd python-ioc-log-analyzer

```



Run the analyzer:



```bash

py -3.14 src/ioc_analyzer.py

```



Run unit tests:



```bash

py -3.14 -m unittest discover -s tests -v

```



## Testing Results



All 5 unit tests passed.



- Known IP detection

- Known domain detection

- Clean event handling

- Case-insensitive domain matching

- Medium-severity IOC detection



## Sample Analysis Results



The current simulated dataset produces:



| Severity | Findings |

|---|---:|

| Critical | 0 |

| High | 5 |

| Medium | 1 |

| Low | 0 |

| Total | 6 |





## Screenshots



### 1. IOC Investigation Report



![IOC Investigation Report](screenshots/01-ioc-investigation-report.png)



### 2. Unit Test Results



![Unit Test Results](screenshots/02-unit-test-results.png)



### 3. Analyzer Execution



![Analyzer Execution](screenshots/03-analyzer-execution.png)





## Security Disclaimer



This project uses simulated security events and documentation-only example indicators. The findings are for educational and defensive cybersecurity purposes. IOC matches should be validated by a security analyst before escalation or response.



## Author



**Usama**



Cybersecurity learner interested in SOC operations, threat intelligence, Python automation, and defensive security.






