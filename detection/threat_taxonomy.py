"""
CyberGuard Desktop - Structured Threat Taxonomy Mapper
Maps rule-engine matches, URL analysis indicators, and risk evaluation results
into a structured 13-category cybersecurity taxonomy for context-aware alerts.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional
from detection.scam_rules import RuleDetectionResult
from detection.url_analyzer import URLAnalysisResult
from detection.risk_engine import RiskEvaluationResult


THREAT_CATEGORIES: Dict[str, Dict[str, str]] = {
    "OTP_THEFT": {
        "label": "OTP and Verification-Code Theft",
        "group": "banking_otp",
        "action": "Never share your OTP or verification code with anyone.",
    },
    "UPI_FRAUD": {
        "label": "UPI and Payment Fraud",
        "group": "financial",
        "action": "Verify the recipient before approving any UPI or payment request.",
    },
    "BANK_IMPERSONATION": {
        "label": "Fake Bank Impersonation",
        "group": "banking_otp",
        "action": "Contact your bank only through its official app or published helpline.",
    },
    "FAKE_KYC": {
        "label": "Fake KYC and Account-Blocking Threat",
        "group": "banking_otp",
        "action": "Do not click KYC links; verify status inside your bank's official app.",
    },
    "PHISHING_URL": {
        "label": "Suspicious Website or Phishing Link",
        "group": "phishing_cred",
        "action": "Do not enter passwords or banking details on unverified websites.",
    },
    "CREDENTIAL_THEFT": {
        "label": "Password and Login Credential Theft",
        "group": "phishing_cred",
        "action": "Do not submit your password, PIN, or CVV on this page.",
    },
    "FAKE_JOB": {
        "label": "Fake Recruitment and Fee Scam",
        "group": "social_general",
        "action": "Legitimate employers do not demand upfront registration or kit fees.",
    },
    "COURIER_SCAM": {
        "label": "Fake Parcel and Delivery-Fee Scam",
        "group": "social_general",
        "action": "Verify parcel tracking directly on the courier company's official website.",
    },
    "REMOTE_ACCESS": {
        "label": "Remote-Access Application Scam",
        "group": "phishing_cred",
        "action": "Do not install remote-access tools or share screen codes with strangers.",
    },
    "ELECTRICITY_SCAM": {
        "label": "Electricity Disconnection and Bill Scam",
        "group": "financial",
        "action": "Verify your electricity bill status on your official utility portal.",
    },
    "MALWARE_DOWNLOAD": {
        "label": "Suspicious Download or Attachment",
        "group": "phishing_cred",
        "action": "Do not open or install unverified files or APK downloads.",
    },
    "INVESTMENT_SCAM": {
        "label": "Fake Investment / Guaranteed-Return Scheme",
        "group": "financial",
        "action": "Avoid schemes promising guaranteed daily returns or urgent crypto transfers.",
    },
    "GENERAL_SCAM": {
        "label": "General Suspicious Activity",
        "group": "social_general",
        "action": "Review the alert details carefully before taking any action.",
    },
}


@dataclass
class ThreatClassification:
    primary_category: str
    category_label: str
    category_group: str
    severity: str
    confidence: float  # 0.0 to 1.0
    secondary_categories: List[str] = field(default_factory=list)
    detected_risk_indicators: List[str] = field(default_factory=list)
    recommended_user_action: str = ""


def classify_threat(
    rule_result: Optional[RuleDetectionResult],
    url_results: Optional[List[URLAnalysisResult]],
    risk_result: RiskEvaluationResult,
) -> ThreatClassification:
    """
    Map existing ScamRuleEngine + URLAnalyzer + RiskEngine outputs into the
    structured 13-category taxonomy without replacing the underlying risk engine.
    Falls back to GENERAL_SCAM when confidence is low or no specific vector dominates.
    """
    cat_scores: Dict[str, float] = {k: 0.0 for k in THREAT_CATEGORIES}
    safe_indicators: List[str] = []

    if rule_result:
        for m in rule_result.matches:
            expl_l = m.explanation.lower()
            ind_l = m.indicator.lower()
            w = m.weight

            if "otp" in expl_l or "one-time" in expl_l or "verification code" in expl_l:
                cat_scores["OTP_THEFT"] += w + 15.0
                safe_indicators.append("Message requests an OTP or verification code")
            elif "upi" in expl_l or "upi" in ind_l or "qr" in ind_l:
                cat_scores["UPI_FRAUD"] += w + 15.0
                safe_indicators.append("Suspicious UPI or QR payment request")
            elif "kyc" in expl_l or "kyc" in ind_l:
                cat_scores["FAKE_KYC"] += w + 15.0
                safe_indicators.append("Urgent KYC verification threat")
            elif "remote-access" in expl_l or "anydesk" in ind_l or "teamviewer" in ind_l:
                cat_scores["REMOTE_ACCESS"] += w + 20.0
                safe_indicators.append("Remote-access software installation request")
            elif "electricity" in expl_l or "electricity" in ind_l:
                cat_scores["ELECTRICITY_SCAM"] += w + 20.0
                safe_indicators.append("Electricity disconnection threat")
            elif "apk" in expl_l or "download" in expl_l:
                cat_scores["MALWARE_DOWNLOAD"] += w + 15.0
                safe_indicators.append("Suspicious executable or APK download prompt")
            elif "courier" in expl_l or "parcel" in expl_l:
                cat_scores["COURIER_SCAM"] += w + 15.0
                safe_indicators.append("Fake courier delivery or customs fee claim")
            elif "investment" in expl_l or "guaranteed returns" in expl_l:
                cat_scores["INVESTMENT_SCAM"] += w + 15.0
                safe_indicators.append("Unrealistic guaranteed-return investment claim")
            elif m.category == "Fake Job":
                cat_scores["FAKE_JOB"] += w + 10.0
                safe_indicators.append("Upfront fee or fake recruitment indicator")
            elif "password" in expl_l or "pin or cvv" in expl_l:
                cat_scores["CREDENTIAL_THEFT"] += w + 10.0
                safe_indicators.append("Requests sensitive password, PIN, or CVV")
            elif "bank" in expl_l:
                cat_scores["BANK_IMPERSONATION"] += w
                safe_indicators.append("Possible bank impersonation wording")
            elif m.category == "Payment Request" and "prize" not in expl_l and "lottery" not in expl_l:
                cat_scores["UPI_FRAUD"] += w * 0.85
                safe_indicators.append("Direct fund transfer or advance-fee request")
            elif "account suspension" in expl_l and cat_scores["BANK_IMPERSONATION"] > 0:
                cat_scores["FAKE_KYC"] += w * 0.5
                safe_indicators.append("Account suspension threat")
            elif "deceptive link" in expl_l:
                cat_scores["PHISHING_URL"] += w * 0.7
                safe_indicators.append("Deceptive verification link prompt")

    if url_results:
        max_url = max((u.risk_score for u in url_results), default=0.0)
        if max_url >= 35.0:
            cat_scores["PHISHING_URL"] += max_url
            safe_indicators.append("Suspicious or deceptive website link detected")

    # Select primary specific category (exclude GENERAL_SCAM during ranking)
    specific_ranked = sorted(
        ((k, v) for k, v in cat_scores.items() if k != "GENERAL_SCAM" and v >= 35.0),
        key=lambda x: x[1],
        reverse=True,
    )

    if not specific_ranked:
        primary = "GENERAL_SCAM"
        confidence = min(0.55, max(0.20, risk_result.score / 100.0))
        secondary = []
    else:
        primary = specific_ranked[0][0]
        top_score = specific_ranked[0][1]
        confidence = min(0.98, max(0.55, top_score / 100.0))
        secondary = [k for k, v in specific_ranked[1:4] if v >= 45.0]

    # Deduplicate safe indicators preserving order
    dedup_indicators = list(dict.fromkeys(safe_indicators))
    meta = THREAT_CATEGORIES[primary]

    return ThreatClassification(
        primary_category=primary,
        category_label=meta["label"],
        category_group=meta["group"],
        severity=risk_result.severity,
        confidence=round(confidence, 2),
        secondary_categories=secondary,
        detected_risk_indicators=dedup_indicators,
        recommended_user_action=meta["action"],
    )

