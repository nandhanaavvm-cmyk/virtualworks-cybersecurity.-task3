import re

def analyze_email(subject, body):
    risk_score = 0
    flags = []

    content = f"{subject} {body}".lower()

    # 1. Check for urgent or threatening language
    urgent_keywords = [
        "urgent", "immediately", "verify your account", "suspended",
        "action required", "24 hours", "unauthorized", "security alert", "click here"
    ]
    found_urgent = [word for word in urgent_keywords if word in content]
    if found_urgent:
        risk_score += 2
        flags.append(f"Urgent/pressure language detected: {', '.join(found_urgent)}")

    # 2. Check for sensitive data prompts
    sensitive_keywords = [
        "password", "otp", "pin", "credit card", "bank account",
        "ssn", "social security", "login credentials", "cvv"
    ]
    found_sensitive = [word for word in sensitive_keywords if word in content]
    if found_sensitive:
        risk_score += 3
        flags.append(f"Requests sensitive information: {', '.join(found_sensitive)}")

    # 3. Check for suspicious or shortened links
    urls = re.findall(r'https?://[^\s]+', body)
    suspicious_domains = ["bit.ly", "tinyurl", "ngrok", "free", "login", "verify", "secure-"]
    for url in urls:
        if any(domain in url.lower() for domain in suspicious_domains) or re.search(r'https?://\d+\.\d+\.\d+\.\d+', url):
            risk_score += 3
            flags.append(f"Suspicious link detected: {url}")
        else:
            risk_score += 1
            flags.append(f"External link present (verify domain before clicking): {url}")

    # Determine overall risk level
    if risk_score >= 5:
        verdict = "HIGH RISK (Likely Phishing)"
    elif risk_score >= 2:
        verdict = "MODERATE RISK (Suspicious)"
    else:
        verdict = "LOW RISK (Appears Safe)"

    return verdict, risk_score, flags


if __name__ == "__main__":
    print("=== Email Risk Analyzer ===")
    email_subject = input("Enter Email Subject: ")
    print("Enter Email Body (type 'END' on a new line when done):")
    
    lines = []
    while True:
        line = input()
        if line.strip().upper() == "END":
            break
        lines.append(line)
    email_body = "\n".join(lines)

    verdict, score, detected_flags = analyze_email(email_subject, email_body)

    print("\n--- Analysis Report ---")
    print(f"Status: {verdict}")
    print(f"Risk Score: {score}")
    if detected_flags:
        print("Flags Triggered:")
        for flag in detected_flags:
            print(f" - {flag}")
    else:
        print("No suspicious patterns detected.")
