import re
import ipaddress
from urllib.parse import urlparse


# --------------------------------------------------
# SUSPICIOUS LANGUAGE PATTERNS
# --------------------------------------------------

SCAM_PATTERNS = {
    "Banking Impersonation": [
        r"\bdigital banking security team\b",
        r"\bsecurity review\b",
        r"\bsecurity department\b",
        r"\byour bank account\b",
        r"\bbanking services\b",
        r"\bupi transactions\b",
        r"\bbank verification\b"
    ],

    "Suspicious Login Activity": [
        r"\bunusual login attempt\b",
        r"\bunauthorized login\b",
        r"\bnew device\b",
        r"\bsuspicious login\b",
        r"\bunknown device\b"
    ],

    "Account Verification Manipulation": [
        r"\bcomplete the pending verification\b",
        r"\bcomplete verification\b",
        r"\bverify your account\b",
        r"\baccount verification\b",
        r"\bsecurity verification\b",
        r"\bconfirm your account\b"
    ],

    "Credential Theft": [
        r"\b(?:share|send|provide|enter|submit|tell us|confirm)\s+(?:the\s+)?(?:otp|one[- ]time password)\b",
        r"\b(?:enter|share|provide|submit)\s+(?:your\s+)?(?:atm|upi|debit card)\s*pin\b",
        r"\b(?:enter|share|provide|submit)\s+(?:your\s+)?(?:password|passcode|login credentials)\b",
        r"\b(?:internet banking|net banking)\s+(?:username|user name)\b",
        r"\b(?:username|user name)\s+and\s+password\b",
        r"\b(?:debit|credit)\s+card\s+(?:number|details)\b",
        r"\byour\s+(?:atm|upi)\s+pin\b",
        r"\byour\s+(?:debit|credit)\s+card\s+(?:number|details)\b",
        r"\byour\s+(?:internet banking|net banking)\s+(?:username|user name)\b",
        r"\byour\s+otp\b",
        r"\bcard\s+details\b",
        r"\b(?:otp|one[- ]time password)\s+(?:sent|received)\s+to\b",
        r"\bbank account details\b",
        r"\bconfirm your credentials\b",
        r"\bshare your password\b",
        r"\benter your password\b",
        r"\bshare your upi pin\b",
        r"\bcard details\b"
    ],

    "Urgency and Intimidation": [
        r"\bact immediately\b",
        r"\burgent\b",
        r"\blimited time\b",
        r"\bexpires today\b",
        r"\bwithin 24 hours\b",
        r"\bimmediately\b",
        r"\bavoid interruption\b",
        r"\btemporarily restricted\b",
        r"\baccount will be blocked\b",
        r"\baccount suspended\b",
        r"\blegal action\b",
        r"\bpolice complaint\b",
        r"\baccount will be closed\b"
    ],

    "Financial Manipulation": [
        r"\bclaim your prize\b",
        r"\byou have won\b",
        r"\bfree money\b",
        r"\bguaranteed profit\b",
        r"\bcash reward\b",
        r"\blottery winner\b",
        r"\bguaranteed placement\b",
        r"\bguaranteed income\b"
    ],

    "Payment Requests": [
        r"\bregistration fee\b",
        r"\bprocessing fee\b",
        r"\bpay now\b",
        r"\bsend money\b",
        r"\badvance payment\b",
        r"\brefundable fee\b",
        r"\bpayment confirmation\b",
        r"\btransfer money\b"
    ],

    "Delivery Scam": [
        r"\bparcel delivery has failed\b",
        r"\bfailed delivery\b",
        r"\bredelivery fee\b",
        r"\bdelivery fee\b",
        r"\bparcel is on hold\b",
        r"\bpackage is on hold\b",
        r"\bupdate delivery address\b",
        r"\bpay to release your parcel\b",
        r"\bdelivery attempt failed\b"
    ]
}


# --------------------------------------------------
# URL EXTRACTION
# --------------------------------------------------

def extract_urls(text):

    pattern = r'https?://[^\s<>"\']+|www\.[^\s<>"\']+'

    urls = re.findall(pattern, text, re.IGNORECASE)

    return list(dict.fromkeys(
        url.rstrip(".,;:!?)]}")
        for url in urls
    ))


# --------------------------------------------------
# URL INVESTIGATION
# --------------------------------------------------

def analyze_urls(text):

    urls = extract_urls(text)

    findings = []

    for url in urls:

        normalized_url = url

        if normalized_url.lower().startswith("www."):
            normalized_url = "http://" + normalized_url

        parsed = urlparse(normalized_url)

        domain = parsed.hostname or ""
        indicators = []

        if parsed.scheme.lower() != "https":

            indicators.append({
                "name": "Insecure Connection",
                "detail": "URL does not use HTTPS. The connection may not be encrypted."
            })

        if "xn--" in domain.lower():

            indicators.append({
                "name": "Internationalized Domain",
                "detail": "Domain contains an encoded internationalized label."
            })

        try:

            ipaddress.ip_address(domain)

            indicators.append({
                "name": "IP-Based Website",
                "detail": "Website uses an IP address instead of a conventional domain name."
            })

        except ValueError:
            pass

        if parsed.username or parsed.password:

            indicators.append({
                "name": "Embedded Credentials",
                "detail": "URL contains embedded login credentials."
            })

        if domain.count("-") >= 3:

            indicators.append({
                "name": "Unusual Domain Structure",
                "detail": "Domain contains multiple hyphens."
            })

        brand_keywords = [
            "sbi",
            "hdfc",
            "icici",
            "axis",
            "paytm",
            "phonepe",
            "googlepay"
        ]

        domain_parts = domain.lower().split(".")

        detected_brands = [
            brand for brand in brand_keywords
            if any(
                brand in part
                for part in domain_parts[:-1]
            )
        ]

        if detected_brands:

            indicators.append({
                "name": "Possible Brand Impersonation",
                "detail": (
                    "Domain contains a name associated with a financial "
                    "brand. Its ownership has not been verified."
                )
            })

        if not indicators:

            indicators.append({
                "name": "No Obvious URL Warning",
                "detail": (
                    "No obvious structural warning was identified. "
                    "This does not establish that the website is safe."
                )
            })

        findings.append({
            "url": url,
            "domain": domain,
            "indicators": indicators
        })

    return findings


# --------------------------------------------------
# INTELLIGENT RISK SCORING
# --------------------------------------------------

def calculate_risk_score(findings, url_findings):

    weights = {
        "Banking Impersonation": 5,
        "Suspicious Login Activity": 12,
        "Account Verification Manipulation": 12,
        "Credential Theft": 40,
        "Urgency and Intimidation": 8,
        "Financial Manipulation": 22,
        "Payment Requests": 22,
        "Delivery Scam": 30
    }

    score = 0

    detected_categories = {
        finding["category"]
        for finding in findings
    }

    # Individual category scoring
    for category in detected_categories:

        score += weights.get(category, 0)

    # Multiple warning categories
    if len(detected_categories) >= 2:

        score += min(
            (len(detected_categories) - 1) * 4,
            12
        )

    # Direct requests for sensitive credentials are high-severity evidence.
    if "Credential Theft" in detected_categories:
        score += 15
        if (
            "Urgency and Intimidation" in detected_categories
            or "Account Verification Manipulation" in detected_categories
            or "Banking Impersonation" in detected_categories
        ):
            score += 10

    # Prize claims combined with upfront payment requests
    if (
        "Financial Manipulation" in detected_categories
        and "Payment Requests" in detected_categories
    ):
        score += 15

    # Delivery scam combined with a suspicious URL
    if "Delivery Scam" in detected_categories and url_findings:

        score += 15

    # URL risk scoring
    url_weights = {
        "Insecure Connection": 3,
        "Internationalized Domain": 25,
        "IP-Based Website": 20,
        "Embedded Credentials": 25,
        "Unusual Domain Structure": 8,
        "Possible Brand Impersonation": 12
    }

    for item in url_findings:

        url_score = 0

        for indicator in item["indicators"]:

            name = indicator["name"]

            url_score += url_weights.get(name, 0)

        score += min(url_score, 35)

    return min(score, 100)


# --------------------------------------------------
# RISK CLASSIFICATION
# --------------------------------------------------

def classify_risk(score):

    if score >= 60:
        return "HIGH"

    elif score >= 30:
        return "MEDIUM"

    return "LOW"


# --------------------------------------------------
# MAIN CONTENT ANALYSIS
# --------------------------------------------------

def analyze_content(content):

    original_content = content

    content = content.lower()

    findings = []

    # Detect suspicious language
    for category, patterns in SCAM_PATTERNS.items():

        detected = []

        for pattern in patterns:

            matches = re.finditer(pattern, content)

            for match in matches:

                actual_text = original_content[
                    match.start():match.end()
                ]

                detected.append(actual_text)

        if detected:

            findings.append({
                "category": category,
                "evidence": list(dict.fromkeys(detected))
            })

    # Investigate URLs
    url_findings = analyze_urls(original_content)

    # Calculate risk score
    score = calculate_risk_score(
        findings,
        url_findings
    )

    # Classify risk
    risk_level = classify_risk(score)

    warnings_found = bool(findings) or any(
        indicator["name"] != "No Obvious URL Warning"
        for item in url_findings
        for indicator in item["indicators"]
    )

    message = (
        "Potential warning signs detected."
        if warnings_found
        else "No configured warning patterns detected. This does not guarantee safety."
    )

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "findings": findings,
        "url_analysis": url_findings,
        "message": message
    }