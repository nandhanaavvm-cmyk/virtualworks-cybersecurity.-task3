# Email Risk Analyzer

A Python script built for **Task 3** of the VirtualWorks Cyber Security Internship. It scans email subjects and bodies to detect common phishing and social engineering indicators.

## Features
- **Urgency Detection:** Flags high-pressure phrases designed to rush the user.
- **Sensitive Data Prompts:** Identifies requests for passwords, OTPs, or banking details.
- **Link Inspection:** Extracts URLs and flags IP-based links, URL shorteners, or suspicious keywords.
- **Risk Scoring:** Categorizes emails into Low, Moderate, or High Risk with clear explanations.

## How to Run
```bash
python email_risk_analyzer.py
