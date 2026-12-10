"""
CyberGuard Desktop - Context-Aware Multilingual Voice & Notification Message Engine
Generates category-specific, severity-aware, privacy-safe spoken warnings and
matching visual notification summaries across English (en-IN), Hindi (hi-IN),
Kannada (kn-IN), and Telugu (te-IN).
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from detection.threat_taxonomy import THREAT_CATEGORIES


TEMPLATE_VERSION = "v2"

# Category-group speaker defaults verified for Sarvam bulbul:v4-flash
CATEGORY_GROUP_SPEAKERS: Dict[str, Dict[str, str]] = {
    "en-IN": {
        "banking_otp": "shubh_en_narration",
        "financial": "rohan_en_recovery",
        "phishing_cred": "simran_en_customer",
        "social_general": "ishita_en_customer",
    },
    "hi-IN": {
        "banking_otp": "aparna_hi_kyc",
        "financial": "sanchita_hi_banking",
        "phishing_cred": "simran_hi_assistant",
        "social_general": "shubh_hi_customer",
    },
    "kn-IN": {
        "banking_otp": "chaitra_kn_narration",
        "financial": "chetan_kn_conversation",
        "phishing_cred": "chaitra_kn_conversation",
        "social_general": "suchitra_kn_narration",
    },
    "te-IN": {
        "banking_otp": "kavitha_te_narration",
        "financial": "tarun_te_narration",
        "phishing_cred": "kavitha_te_conversation",
        "social_general": "pooja_te_conversation",
    },
}

CATEGORY_GROUP_LABELS: Dict[str, str] = {
    "banking_otp": "OTP & Banking Threats",
    "financial": "UPI, Utility & Investment Fraud",
    "phishing_cred": "Phishing, Credentials & Malware",
    "social_general": "Fake Jobs, Courier & General Scams",
}


@dataclass
class ThreatVoiceContext:
    threat_category: str
    severity: str
    confidence: float = 0.8
    detected_risk_indicators: List[str] = field(default_factory=list)
    recommended_user_action: str = ""
    selected_language: str = "en-IN"


@dataclass
class VoiceAlertMessage:
    category_id: str
    category_label: str
    category_group: str
    severity: str
    language_code: str
    speaker: str
    spoken_text: str
    visual_headline: str
    visual_body: str
    template_version: str = TEMPLATE_VERSION


# ---------------------------------------------------------------------------
# Natural, native-script message library:
# 13 categories x 3 severities (Suspicious, High, Critical) x 4 languages
# ---------------------------------------------------------------------------
MESSAGE_LIBRARY: Dict[str, Dict[str, Dict[str, str]]] = {
    "OTP_THEFT": {
        "en-IN": {
            "Suspicious": "Notice. This screen may be asking for a verification code. Check who is requesting it before sharing any OTP.",
            "High": "Warning. This message is asking you to share your OTP. Never share your verification code with anyone.",
            "Critical": "Critical warning. Stop immediately. This message is attempting to steal your OTP. Do not share your verification code.",
        },
        "hi-IN": {
            "Suspicious": "ध्यान दें। यह संदेश आपसे सत्यापन कोड मांग सकता है। कोई भी ओटीपी साझा करने से पहले जांच करें।",
            "High": "सावधान। यह संदेश आपसे ओटीपी साझा करने के लिए कह रहा है। अपना ओटीपी किसी के साथ साझा न करें।",
            "Critical": "गंभीर चेतावनी। तुरंत रुकें। यह संदेश आपका ओटीपी चुराने की कोशिश कर रहा है। अपना सत्यापन कोड बिल्कुल साझा न करें।",
        },
        "kn-IN": {
            "Suspicious": "ಗಮನಿಸಿ. ಈ ಸಂದೇಶವು ಪರಿಶೀಲನಾ ಕೋಡ್ ಕೇಳುತ್ತಿರಬಹುದು. ಯಾವುದೇ ಒಟಿಪಿ ಹಂಚಿಕೊಳ್ಳುವ ಮೊದಲು ಪರಿಶೀಲಿಸಿ.",
            "High": "ಎಚ್ಚರಿಕೆ. ಈ ಸಂದೇಶವು ನಿಮ್ಮ ಒಟಿಪಿ ಹಂಚಿಕೊಳ್ಳಲು ಕೇಳುತ್ತಿದೆ. ನಿಮ್ಮ ಪರಿಶೀಲನಾ ಕೋಡ್ ಅನ್ನು ಯಾರೊಂದಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.",
            "Critical": "ಗಂಭೀರ ಎಚ್ಚರಿಕೆ. ತಕ್ಷಣ ನಿಲ್ಲಿಸಿ. ಈ ಸಂದೇಶವು ನಿಮ್ಮ ಒಟಿಪಿ ಕದಿಯಲು ಪ್ರಯತ್ನಿಸುತ್ತಿದೆ. ನಿಮ್ಮ ಕೋಡ್ ಅನ್ನು ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.",
        },
        "te-IN": {
            "Suspicious": "గమనించండి. ఈ సందేశం ధృవీకరణ కోడ్ అడుగుతుండవచ్చు. ఏదైనా ఓటీపీ పంచుకునే ముందు నిర్ధారించుకోండి.",
            "High": "హెచ్చరిక. ఈ సందేశం మీ ఓటీపీని పంచుకోమని అడుగుతోంది. మీ ధృవీకరణ కోడ్‌ను ఎవరితోనూ పంచుకోకండి.",
            "Critical": "తీవ్ర హెచ్చరిక. వెంటనే ఆపండి. ఈ సందేశం మీ ఓటీపీని దొంగిలించడానికి ప్రయత్నిస్తోంది. మీ కోడ్‌ను పంచుకోకండి.",
        },
    },
    "UPI_FRAUD": {
        "en-IN": {
            "Suspicious": "Notice. This screen shows a payment request with unusual indicators. Verify the recipient before approving any UPI transaction.",
            "High": "Warning. A suspicious payment request has been detected. Verify the recipient before approving any UPI transaction.",
            "Critical": "Critical payment alert. Do not approve this UPI request or scan any QR code. Stop the transaction immediately.",
        },
        "hi-IN": {
            "Suspicious": "ध्यान दें। इस स्क्रीन पर एक संदिग्ध भुगतान अनुरोध दिख रहा है। किसी भी यूपीआई लेनदेन को मंजूरी देने से पहले प्राप्तकर्ता की जांच करें।",
            "High": "सावधान। संदिग्ध यूपीआई भुगतान अनुरोध पाया गया है। भुगतान स्वीकार करने से पहले प्राप्तकर्ता की पुष्टि करें।",
            "Critical": "गंभीर भुगतान चेतावनी। यह यूपीआई अनुरोध स्वीकार न करें और क्यूआर कोड स्कैन न करें। लेनदेन तुरंत रोकें।",
        },
        "kn-IN": {
            "Suspicious": "ಗಮನಿಸಿ. ಪರದೆಯ ಮೇಲೆ ಅನುಮಾನಾಸ್ಪದ ಪಾವತಿ ವಿನಂತಿ ಕಂಡುಬಂದಿದೆ. ಯುಪಿಐ ಪಾವತಿ ಅನುಮೋದಿಸುವ ಮೊದಲು ಸ್ವೀಕರಿಸುವವರನ್ನು ಪರಿಶೀಲಿಸಿ.",
            "High": "ಎಚ್ಚರಿಕೆ. ಅನುಮಾನಾಸ್ಪದ ಯುಪಿಐ ಪಾವತಿ ವಿನಂತಿ ಪತ್ತೆಯಾಗಿದೆ. ಹಣ ಕಳುಹಿಸುವ ಮೊದಲು ಸ್ವೀಕರಿಸುವವರನ್ನು ಖಚಿತಪಡಿಸಿಕೊಳ್ಳಿ.",
            "Critical": "ಗಂಭೀರ ಪಾವತಿ ಎಚ್ಚರಿಕೆ. ಈ ಯುಪಿಐ ವಿನಂತಿಯನ್ನು ಅನುಮೋದಿಸಬೇಡಿ ಮತ್ತು ಕ್ಯೂಆರ್ ಕೋಡ್ ಸ್ಕ್ಯಾನ್ ಮಾಡಬೇಡಿ. ತಕ್ಷಣ ನಿಲ್ಲಿಸಿ.",
        },
        "te-IN": {
            "Suspicious": "గమనించండి. స్క్రీన్‌పై అనుమానాస్పద చెల్లింపు అభ్యర్థన కనిపించింది. యూపీఐ చెల్లింపు ఆమోదించే ముందు గ్రహీతను నిర్ధారించుకోండి.",
            "High": "హెచ్చరిక. అనుమానాస్పద యూపీఐ చెల్లింపు అభ్యర్థన గుర్తించబడింది. డబ్బు పంపే ముందు గ్రహీతను తనిఖీ చేయండి.",
            "Critical": "తీవ్ర చెల్లింపు హెచ్చరిక. ఈ యూపీఐ అభ్యర్థనను ఆమోదించవద్దు మరియు క్యూఆర్ కోడ్ స్కాన్ చేయవద్దు. వెంటనే ఆపండి.",
        },
    },
    "BANK_IMPERSONATION": {
        "en-IN": {
            "Suspicious": "Notice. This message mentions a bank account with unusual urgency. Confirm directly inside your bank's official app.",
            "High": "Warning. Possible fake bank impersonation detected. Do not reply or follow instructions in this message.",
            "Critical": "Critical banking alert. This appears to be a fake bank message. Do not respond or share any banking details.",
        },
        "hi-IN": {
            "Suspicious": "ध्यान दें। इस संदेश में बैंक खाते को लेकर असामान्य जल्दबाजी है। अपने बैंक के आधिकारिक ऐप से पुष्टि करें।",
            "High": "सावधान। नकली बैंक संदेश की संभावना पाई गई है। इस संदेश का जवाब न दें और कोई जानकारी साझा न करें।",
            "Critical": "गंभीर बैंकिंग चेतावनी। यह नकली बैंक संदेश प्रतीत होता है। तुरंत रुकें और कोई बैंकिंग विवरण साझा न करें।",
        },
        "kn-IN": {
            "Suspicious": "ಗಮನಿಸಿ. ಈ ಸಂದೇಶವು ಬ್ಯಾಂಕ್ ಖಾತೆಯ ಬಗ್ಗೆ ಅಸಾಮಾನ್ಯ ತುರ್ತು ತೋರಿಸುತ್ತಿದೆ. ನಿಮ್ಮ ಬ್ಯಾಂಕ್‌ನ ಅಧಿಕೃತ ಆ್ಯಪ್‌ನಲ್ಲಿ ಪರಿಶೀಲಿಸಿ.",
            "High": "ಎಚ್ಚರಿಕೆ. ನಕಲಿ ಬ್ಯಾಂಕ್ ಸಂದೇಶದ ಶಂಕೆ ಪತ್ತೆಯಾಗಿದೆ. ಈ ಸಂದೇಶಕ್ಕೆ ಪ್ರತಿಕ್ರಿಯಿಸಬೇಡಿ ಅಥವಾ ವಿವರಗಳನ್ನು ನೀಡಬೇಡಿ.",
            "Critical": "ಗಂಭೀರ ಬ್ಯಾಂಕಿಂಗ್ ಎಚ್ಚರಿಕೆ. ಇದು ನಕಲಿ ಬ್ಯಾಂಕ್ ಸಂದೇಶವಾಗಿರಬಹುದು. ತಕ್ಷಣ ನಿಲ್ಲಿಸಿ ಮತ್ತು ಯಾವುದೇ ಬ್ಯಾಂಕ್ ವಿವರ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.",
        },
        "te-IN": {
            "Suspicious": "గమనించండి. ఈ సందేశంలో బ్యాంక్ ఖాతా గురించి అసాధారణ అత్యవసరత ఉంది. మీ బ్యాంక్ అధికారిక యాప్‌లో నిర్ధారించుకోండి.",
            "High": "హెచ్చరిక. నకిలీ బ్యాంక్ సందేశం గుర్తించబడింది. ఈ సందేశానికి స్పందించవద్దు మరియు వివరాలు ఇవ్వవద్దు.",
            "Critical": "తీవ్ర బ్యాంకింగ్ హెచ్చరిక. ఇది నకిలీ బ్యాంక్ సందేశంగా కనిపిస్తోంది. వెంటనే ఆపండి మరియు బ్యాంక్ వివరాలు పంచుకోవద్దు.",
        },
    },
    "FAKE_KYC": {
        "en-IN": {
            "Suspicious": "Notice. Your screen shows a KYC update notice. Verify your status directly in your bank's official application.",
            "High": "Warning. Your message contains a possible fake KYC warning. Do not click the link. Use your bank's official application.",
            "Critical": "Critical KYC alert. Do not click this KYC link or enter details. Your bank does not verify KYC through suspicious links.",
        },
        "hi-IN": {
            "Suspicious": "ध्यान दें। आपकी स्क्रीन पर केवाईसी अपडेट सूचना दिख रही है। अपने बैंक के आधिकारिक ऐप में जाकर स्थिति जांचें।",
            "High": "सावधान। यह नकली केवाईसी चेतावनी हो सकती है। दिए गए लिंक पर क्लिक न करें और केवल बैंक के आधिकारिक ऐप का उपयोग करें।",
            "Critical": "गंभीर केवाईसी चेतावनी। इस लिंक पर बिल्कुल क्लिक न करें और कोई जानकारी दर्ज न करें। आधिकारिक बैंक ऐप से ही जांच करें।",
        },
        "kn-IN": {
            "Suspicious": "ಗಮನಿಸಿ. ಪರದೆಯ ಮೇಲೆ ಕೆವೈಸಿ ನವೀಕರಣ ಸೂಚನೆ ಕಂಡುಬಂದಿದೆ. ನಿಮ್ಮ ಬ್ಯಾಂಕ್‌ನ ಅಧಿಕೃತ ಆ್ಯಪ್‌ನಲ್ಲಿ ಪರಿಶೀಲಿಸಿ.",
            "High": "ಎಚ್ಚರಿಕೆ. ಇದು ನಕಲಿ ಕೆವೈಸಿ ಎಚ್ಚರಿಕೆಯಾಗಿರಬಹುದು. ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ. ಬ್ಯಾಂಕ್‌ನ ಅಧಿಕೃತ ಆ್ಯಪ್ ಮೂಲಕ ಪರಿಶೀಲಿಸಿ.",
            "Critical": "ಗಂಭೀರ ಕೆವೈಸಿ ಎಚ್ಚರಿಕೆ. ಈ ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ ಮತ್ತು ಯಾವುದೇ ಮಾಹಿತಿ ನಮೂದಿಸಬೇಡಿ. ತಕ್ಷಣವೇ ಪ್ರಕ್ರಿಯೆ ನಿಲ್ಲಿಸಿ.",
        },
        "te-IN": {
            "Suspicious": "గమనించండి. స్క్రీన్‌పై కేవైసీ అప్‌డేట్ నోటీసు కనిపిస్తోంది. మీ బ్యాంక్ అధికారిక యాప్‌లో స్థితిని తనిఖీ చేయండి.",
            "High": "హెచ్చరిక. ఇది నకిలీ కేవైసీ హెచ్చరిక కావచ్చు. లింక్‌పై క్లిక్ చేయవద్దు. మీ బ్యాంక్ అధికారిక యాప్‌ను ఉపయోగించండి.",
            "Critical": "తీవ్ర కేవైసీ హెచ్చరిక. ఈ లింక్‌ను క్లిక్ చేయవద్దు మరియు వివరాలు నమోదు చేయవద్దు. వెంటనే ఆపండి.",
        },
    },
    "PHISHING_URL": {
        "en-IN": {
            "Suspicious": "Notice. This website address shows unusual indicators. Check the domain carefully before signing in.",
            "High": "Warning. CyberGuard detected a potentially fraudulent website. Do not enter your password or banking information.",
            "Critical": "Critical website alert. Close this deceptive page immediately and do not enter any passwords or banking credentials.",
        },
        "hi-IN": {
            "Suspicious": "ध्यान दें। इस वेबसाइट के पते में कुछ असामान्य संकेत हैं। लॉगिन करने से पहले डोमेन की सावधानी से जांच करें।",
            "High": "सावधान। साइबरगार्ड ने एक संदिग्ध वेबसाइट पहचानी है। अपना पासवर्ड या बैंकिंग जानकारी दर्ज न करें।",
            "Critical": "गंभीर वेबसाइट चेतावनी। इस भ्रामक पेज को तुरंत बंद करें और कोई भी पासवर्ड या बैंकिंग विवरण न डालें।",
        },
        "kn-IN": {
            "Suspicious": "ಗಮನಿಸಿ. ಈ ವೆಬ್‌ಸೈಟ್ ವಿಳಾಸದಲ್ಲಿ ಅಸಾಮಾನ್ಯ ಲಕ್ಷಣಗಳಿವೆ. ಲಾಗಿನ್ ಆಗುವ ಮೊದಲು ವಿಳಾಸವನ್ನು ಎಚ್ಚರಿಕೆಯಿಂದ ಪರಿಶೀಲಿಸಿ.",
            "High": "ಎಚ್ಚರಿಕೆ. ಸೈಬರ್‌ಗಾರ್ಡ್ ಸಂಭಾವ್ಯ ವಂಚಕ ವೆಬ್‌ಸೈಟ್ ಅನ್ನು ಪತ್ತೆಹಚ್ಚಿದೆ. ನಿಮ್ಮ ಪಾಸ್‌ವರ್ಡ್ ಅಥವಾ ಬ್ಯಾಂಕ್ ಮಾಹಿತಿ ನಮೂದಿಸಬೇಡಿ.",
            "Critical": "ಗಂಭೀರ ವೆಬ್‌ಸೈಟ್ ಎಚ್ಚರಿಕೆ. ಈ ಮೋಸದ ಪುಟವನ್ನು ತಕ್ಷಣ ಮುಚ್ಚಿ ಮತ್ತು ಯಾವುದೇ ಪಾಸ್‌ವರ್ಡ್ ಅಥವಾ ಬ್ಯಾಂಕ್ ವಿವರ ನಮೂದಿಸಬೇಡಿ.",
        },
        "te-IN": {
            "Suspicious": "గమనించండి. ఈ వెబ్‌సైట్ చిరునామాలో అసాధారణ సంకేతాలు ఉన్నాయి. సైన్ ఇన్ చేసే ముందు డొమైన్‌ను జాగ్రత్తగా పరిశీలించండి.",
            "High": "హెచ్చరిక. సైబర్‌గార్డ్ మోసపూరితమైన వెబ్‌సైట్‌ను గుర్తించింది. మీ పాస్‌వర్డ్ లేదా బ్యాంకింగ్ సమాచారం నమోదు చేయవద్దు.",
            "Critical": "తీవ్ర వెబ్‌సైట్ హెచ్చరిక. ఈ మోసపూరిత పేజీని వెంటనే మూసివేయండి మరియు పాస్‌వర్డ్‌లు నమోదు చేయవద్దు.",
        },
    },
    "CREDENTIAL_THEFT": {
        "en-IN": {
            "Suspicious": "Notice. This page appears to request login or card credentials. Confirm the site is legitimate before typing.",
            "High": "Warning. Possible credential harvesting detected. Do not enter your password, PIN, or CVV here.",
            "Critical": "Critical credential alert. Stop immediately. Do not enter your password, PIN, or card details on this screen.",
        },
        "hi-IN": {
            "Suspicious": "ध्यान दें। यह पेज लॉगिन या कार्ड विवरण मांग रहा है। कुछ भी टाइप करने से पहले वेबसाइट की सत्यता जांचें।",
            "High": "सावधान। पासवर्ड या पिन चोरी का जोखिम पाया गया है। यहां अपना पासवर्ड, पिन या सीवीवी दर्ज न करें।",
            "Critical": "गंभीर सुरक्षा चेतावनी। तुरंत रुकें। इस स्क्रीन पर अपना पासवर्ड, पिन या कार्ड विवरण बिल्कुल न डालें।",
        },
        "kn-IN": {
            "Suspicious": "ಗಮನಿಸಿ. ಈ ಪುಟವು ಲಾಗಿನ್ ಅಥವಾ ಕಾರ್ಡ್ ವಿವರಗಳನ್ನು ಕೇಳುತ್ತಿದೆ. ಟೈಪ್ ಮಾಡುವ ಮೊದಲು ಸೈಟ್ ನಿಜವೇ ಎಂದು ಖಚಿತಪಡಿಸಿಕೊಳ್ಳಿ.",
            "High": "ಎಚ್ಚರಿಕೆ. ಪಾಸ್‌ವರ್ಡ್ ಅಥವಾ ಪಿನ್ ಕದಿಯುವ ಅಪಾಯ ಪತ್ತೆಯಾಗಿದೆ. ಇಲ್ಲಿ ನಿಮ್ಮ ಪಾಸ್‌ವರ್ಡ್, ಪಿನ್ ಅಥವಾ ಸಿವಿವಿ ನಮೂದಿಸಬೇಡಿ.",
            "Critical": "ಗಂಭೀರ ಎಚ್ಚರಿಕೆ. ತಕ್ಷಣ ನಿಲ್ಲಿಸಿ. ಈ ಪರದೆಯಲ್ಲಿ ನಿಮ್ಮ ಪಾಸ್‌ವರ್ಡ್, ಪಿನ್ ಅಥವಾ ಕಾರ್ಡ್ ವಿವರಗಳನ್ನು ನಮೂದಿಸಬೇಡಿ.",
        },
        "te-IN": {
            "Suspicious": "గమనించండి. ఈ పేజీ లాగిన్ లేదా కార్డ్ వివరాలు అడుగుతోంది. టైప్ చేసే ముందు వెబ్‌సైట్ నిజమైనదో కాదో నిర్ధారించుకోండి.",
            "High": "హెచ్చరిక. పాస్‌వర్డ్ లేదా పిన్ దొంగతనం ప్రమాదం గుర్తించబడింది. ఇక్కడ మీ పాస్‌వర్డ్, పిన్ లేదా సీవీవీ నమోదు చేయవద్దు.",
            "Critical": "తీవ్ర భద్రతా హెచ్చరిక. వెంటనే ఆపండి. ఈ స్క్రీన్‌పై మీ పాస్‌వర్డ్, పిన్ లేదా కార్డ్ వివరాలు నమోదు చేయవద్దు.",
        },
    },
    "FAKE_JOB": {
        "en-IN": {
            "Suspicious": "Notice. This job offer shows unusual terms. Verify the employer independently before paying any fee.",
            "High": "Warning. Potential recruitment scam detected. Be careful if this offer asks you to pay registration or placement fees.",
            "Critical": "Critical job scam alert. Do not pay registration, training, or starter-kit fees for guaranteed employment.",
        },
        "hi-IN": {
            "Suspicious": "ध्यान दें। इस नौकरी के प्रस्ताव में असामान्य शर्तें हैं। किसी भी शुल्क से पहले कंपनी की स्वतंत्र जांच करें।",
            "High": "सावधान। संभावित फर्जी नौकरी घोटाला पाया गया है। पंजीकरण या प्रशिक्षण शुल्क मांगने वाले प्रस्तावों से बचें।",
            "Critical": "गंभीर नौकरी घोटाला चेतावनी। नौकरी के नाम पर पंजीकरण या किट शुल्क का भुगतान बिल्कुल न करें।",
        },
        "kn-IN": {
            "Suspicious": "ಗಮನಿಸಿ. ಈ ಉದ್ಯೋಗ ಪ್ರಸ್ತಾವನೆಯಲ್ಲಿ ಅಸಾಮಾನ್ಯ ಅಂಶಗಳಿವೆ. ಯಾವುದೇ ಶುಲ್ಕ ಪಾವತಿಸುವ ಮೊದಲು ಕಂಪನಿಯನ್ನು ಪರಿಶೀಲಿಸಿ.",
            "High": "ಎಚ್ಚರಿಕೆ. ಸಂಭಾವ್ಯ ನಕಲಿ ಉದ್ಯೋಗ ವಂಚನೆ ಪತ್ತೆಯಾಗಿದೆ. ನೋಂದಣಿ ಅಥವಾ ತರಬೇತಿ ಶುಲ್ಕ ಕೇಳುವ ಆಫರ್‌ಗಳ ಬಗ್ಗೆ ಎಚ್ಚರವಹಿಸಿ.",
            "Critical": "ಗಂಭೀರ ಉದ್ಯೋಗ ವಂಚನೆ ಎಚ್ಚರಿಕೆ. ಖಚಿತ ಉದ್ಯೋಗದ ಹೆಸರಿನಲ್ಲಿ ಯಾವುದೇ ನೋಂದಣಿ ಅಥವಾ ಕಿಟ್ ಶುಲ್ಕವನ್ನು ಪಾವತಿಸಬೇಡಿ.",
        },
        "te-IN": {
            "Suspicious": "గమనించండి. ఈ ఉద్యోగ ప్రతిపాదనలో అసాధారణ షరతులు ఉన్నాయి. ఏదైనా రుసుము చెల్లించే ముందు సంస్థను నిర్ధారించుకోండి.",
            "High": "హెచ్చరిక. నకిలీ ఉద్యోగ మోసం గుర్తించబడింది. రిజిస్ట్రేషన్ లేదా ప్లేస్‌మెంట్ ఫీజు అడిగే ఆఫర్ల పట్ల జాగ్రత్తగా ఉండండి.",
            "Critical": "తీవ్ర ఉద్యోగ మోస హెచ్చరిక. ఉద్యోగం కోసం రిజిస్ట్రేషన్ లేదా కిట్ ఫీజులు ఎట్టి పరిస్థితుల్లోనూ చెల్లించవద్దు.",
        },
    },
    "COURIER_SCAM": {
        "en-IN": {
            "Suspicious": "Notice. A parcel delivery message on screen needs verification. Check tracking on the courier's official site.",
            "High": "Warning. Potential delivery scam detected. Verify the parcel and payment request through the courier company's official website.",
            "Critical": "Critical courier scam alert. Do not pay customs or redelivery fees through unknown links.",
        },
        "hi-IN": {
            "Suspicious": "ध्यान दें। स्क्रीन पर पार्सल डिलीवरी संदेश की पुष्टि आवश्यक है। कूरियर की आधिकारिक वेबसाइट पर ट्रैकिंग जांचें।",
            "High": "सावधान। संभावित फर्जी कूरियर घोटाला पाया गया है। कूरियर कंपनी की आधिकारिक वेबसाइट पर जाकर ही जांच करें।",
            "Critical": "गंभीर कूरियर घोटाला चेतावनी। अज्ञात लिंक के माध्यम से कोई कस्टम या डिलीवरी शुल्क न भरें।",
        },
        "kn-IN": {
            "Suspicious": "ಗಮನಿಸಿ. ಪರದೆಯ ಮೇಲಿನ ಪಾರ್ಸೆಲ್ ವಿತರಣಾ ಸಂದೇಶವನ್ನು ಪರಿಶೀಲಿಸಬೇಕಾಗಿದೆ. ಕೊರಿಯರ್‌ನ ಅಧಿಕೃತ ವೆಬ್‌ಸೈಟ್‌ನಲ್ಲಿ ಪರಿಶೀಲಿಸಿ.",
            "High": "ಎಚ್ಚರಿಕೆ. ಸಂಭಾವ್ಯ ನಕಲಿ ಕೊರಿಯರ್ ವಂಚನೆ ಪತ್ತೆಯಾಗಿದೆ. ಪಾರ್ಸೆಲ್ ಮತ್ತು ಶುಲ್ಕವನ್ನು ಅಧಿಕೃತ ವೆಬ್‌ಸೈಟ್ ಮೂಲಕ ಪರಿಶೀಲಿಸಿ.",
            "Critical": "ಗಂಭೀರ ಕೊರಿಯರ್ ವಂಚನೆ ಎಚ್ಚರಿಕೆ. ಅಪರಿಚಿತ ಲಿಂಕ್‌ಗಳ ಮೂಲಕ ಯಾವುದೇ ಕಸ್ಟಮ್ಸ್ ಅಥವಾ ಡೆಲಿವರಿ ಶುಲ್ಕ ಪಾವತಿಸಬೇಡಿ.",
        },
        "te-IN": {
            "Suspicious": "గమనించండి. స్క్రీన్‌పై ఉన్న పార్శిల్ డెలివరీ సందేశాన్ని నిర్ధారించుకోవాలి. కొరియర్ అధికారిక వెబ్‌సైట్‌లో ట్రాకింగ్ చూడండి.",
            "High": "హెచ్చరిక. నకిలీ కొరియర్ మోసం గుర్తించబడింది. పార్శిల్ మరియు చెల్లింపు అభ్యర్థనను అధికారిక వెబ్‌సైట్ ద్వారా తనిఖీ చేయండి.",
            "Critical": "తీవ్ర కొరియర్ మోస హెచ్చరిక. తెలియని లింక్‌ల ద్వారా కస్టమ్స్ లేదా డెలివరీ ఫీజులు చెల్లించవద్దు.",
        },
    },
    "REMOTE_ACCESS": {
        "en-IN": {
            "Suspicious": "Notice. A remote-access tool was mentioned on screen. Be cautious before sharing screen control.",
            "High": "Warning. This message may be trying to make you install a remote-access application. Do not give strangers access to your device.",
            "Critical": "Critical device-control alert. Stop immediately and do not install AnyDesk, TeamViewer, or share your access code.",
        },
        "hi-IN": {
            "Suspicious": "ध्यान दें। स्क्रीन पर रिमोट-एक्सेस ऐप का उल्लेख है। किसी को भी स्क्रीन नियंत्रण देने से पहले सावधान रहें।",
            "High": "सावधान। यह संदेश आपसे रिमोट-एक्सेस ऐप इंस्टॉल करवाने की कोशिश कर सकता है। अजनबियों को अपने डिवाइस का एक्सेस न दें।",
            "Critical": "गंभीर सुरक्षा चेतावनी। तुरंत रुकें। कोई रिमोट-एक्सेस ऐप इंस्टॉल न करें और अपना एक्सेस कोड किसी को न बताएं।",
        },
        "kn-IN": {
            "Suspicious": "ಗಮನಿಸಿ. ಪರದೆಯ ಮೇಲೆ ರಿಮೋಟ್-ಆಕ್ಸೆಸ್ ಆ್ಯಪ್ ಉಲ್ಲೇಖವಾಗಿದೆ. ಪರದೆಯ ನಿಯಂತ್ರಣ ಹಂಚಿಕೊಳ್ಳುವ ಮೊದಲು ಎಚ್ಚರವಹಿಸಿ.",
            "High": "ಎಚ್ಚರಿಕೆ. ಈ ಸಂದೇಶವು ರಿಮೋಟ್-ಆಕ್ಸೆಸ್ ಆ್ಯಪ್ ಸ್ಥಾಪಿಸಲು ಒತ್ತಾಯಿಸುತ್ತಿರಬಹುದು. ಅಪರಿಚಿತರಿಗೆ ಸಾಧನದ ಪ್ರವೇಶ ನೀಡಬೇಡಿ.",
            "Critical": "ಗಂಭೀರ ಎಚ್ಚರಿಕೆ. ತಕ್ಷಣ ನಿಲ್ಲಿಸಿ. ಯಾವುದೇ ರಿಮೋಟ್-ಆಕ್ಸೆಸ್ ಆ್ಯಪ್ ಸ್ಥಾಪಿಸಬೇಡಿ ಮತ್ತು ನಿಮ್ಮ ಪ್ರವೇಶ ಕೋಡ್ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.",
        },
        "te-IN": {
            "Suspicious": "గమనించండి. స్క్రీన్‌పై రిమోట్-యాక్సెస్ యాప్ ప్రస్తావన ఉంది. స్క్రీన్ నియంత్రణ ఇచ్చే ముందు జాగ్రత్త వహించండి.",
            "High": "హెచ్చరిక. ఈ సందేశం రిమోట్-యాక్సెస్ యాప్ ఇన్‌స్టాల్ చేయమని అడుగుతుండవచ్చు. అపరిచితులకు మీ పరికరం యాక్సెస్ ఇవ్వవద్దు.",
            "Critical": "తీవ్ర భద్రతా హెచ్చరిక. వెంటనే ఆపండి. రిమోట్-యాక్సెస్ యాప్ ఇన్‌స్టాల్ చేయవద్దు మరియు యాక్సెస్ కోడ్ పంచుకోవద్దు.",
        },
    },
    "ELECTRICITY_SCAM": {
        "en-IN": {
            "Suspicious": "Notice. An electricity bill warning appeared on screen. Check your account on your official power utility portal.",
            "High": "Warning. Possible electricity disconnection scam detected. Do not call unknown numbers or pay via unverified links.",
            "Critical": "Critical utility scam alert. Stop immediately. Electricity boards do not threaten instant disconnection via personal links.",
        },
        "hi-IN": {
            "Suspicious": "ध्यान दें। स्क्रीन पर बिजली बिल चेतावनी दिखाई दी है। अपने आधिकारिक बिजली बोर्ड पोर्टल पर बिल की जांच करें।",
            "High": "सावधान। संभावित बिजली कनेक्शन काटने का घोटाला पाया गया है। अनजान नंबर पर कॉल या संदिग्ध लिंक से भुगतान न करें।",
            "Critical": "गंभीर बिल घोटाला चेतावनी। तुरंत रुकें। संदिग्ध लिंक या व्यक्तिगत नंबर के जरिए बिजली बिल का भुगतान न करें।",
        },
        "kn-IN": {
            "Suspicious": "ಗಮನಿಸಿ. ಪರದೆಯ ಮೇಲೆ ವಿದ್ಯುತ್ ಬಿಲ್ ಎಚ್ಚರಿಕೆ ಕಾಣಿಸಿದೆ. ಅಧಿಕೃತ ವಿದ್ಯುತ್ ಮಂಡಳಿ ಪೋರ್ಟಲ್‌ನಲ್ಲಿ ಬಿಲ್ ಪರಿಶೀಲಿಸಿ.",
            "High": "ಎಚ್ಚರಿಕೆ. ವಿದ್ಯುತ್ ಸಂಪರ್ಕ ಕಡಿತದ ನಕಲಿ ವಂಚನೆ ಪತ್ತೆಯಾಗಿದೆ. ಅಪರಿಚಿತ ಸಂಖ್ಯೆಗಳಿಗೆ ಕರೆ ಮಾಡಬೇಡಿ ಅಥವಾ ಲಿಂಕ್‌ನಲ್ಲಿ ಪಾವತಿಸಬೇಡಿ.",
            "Critical": "ಗಂಭೀರ ವಂಚನೆ ಎಚ್ಚರಿಕೆ. ತಕ್ಷಣ ನಿಲ್ಲಿಸಿ. ಅನುಮಾನಾಸ್ಪದ ಲಿಂಕ್‌ಗಳ ಮೂಲಕ ವಿದ್ಯುತ್ ಬಿಲ್ ಪಾವತಿಸಬೇಡಿ.",
        },
        "te-IN": {
            "Suspicious": "గమనించండి. స్క్రీన్‌పై విద్యుత్ బిల్లు హెచ్చరిక కనిపించింది. మీ అధికారిక విద్యుత్ బోర్డు పోర్టల్‌లో బిల్లును తనిఖీ చేయండి.",
            "High": "హెచ్చరిక. విద్యుత్ కనెక్షన్ నిలిపివేత మోసం గుర్తించబడింది. తెలియని నంబర్లకు కాల్ చేయవద్దు మరియు అనుమానాస్పద లింక్‌లలో చెల్లించవద్దు.",
            "Critical": "తీవ్ర బిల్లు మోస హెచ్చరిక. వెంటనే ఆపండి. అనుమానాస్పద లింక్‌ల ద్వారా విద్యుత్ బిల్లు చెల్లించవద్దు.",
        },
    },
    "MALWARE_DOWNLOAD": {
        "en-IN": {
            "Suspicious": "Notice. A file or app download prompt appeared. Verify its publisher before opening.",
            "High": "Warning. This download may be unsafe. Do not open or install the file until you verify its source.",
            "Critical": "Critical download alert. Stop immediately. Do not open or install unverified APK or executable files.",
        },
        "hi-IN": {
            "Suspicious": "ध्यान दें। स्क्रीन पर फाइल या ऐप डाउनलोड करने का संकेत है। खोलने से पहले स्रोत की जांच करें।",
            "High": "सावधान। यह डाउनलोड असुरक्षित हो सकता है। स्रोत की पुष्टि किए बिना इस फाइल को न खोलें और न इंस्टॉल करें।",
            "Critical": "गंभीर डाउनलोड चेतावनी। तुरंत रुकें। किसी भी अज्ञात एपीके या प्रोग्राम फाइल को न खोलें और न इंस्टॉल करें।",
        },
        "kn-IN": {
            "Suspicious": "ಗಮನಿಸಿ. ಪರದೆಯ ಮೇಲೆ ಫೈಲ್ ಅಥವಾ ಆ್ಯಪ್ ಡೌನ್‌ಲೋಡ್ ಸೂಚನೆ ಕಂಡುಬಂದಿದೆ. ತೆರೆಯುವ ಮೊದಲು ಮೂಲವನ್ನು ಪರಿಶೀಲಿಸಿ.",
            "High": "ಎಚ್ಚರಿಕೆ. ಈ ಡೌನ್‌ಲೋಡ್ ಸುರಕ್ಷಿತವಾಗಿಲ್ಲದಿರಬಹುದು. ಮೂಲವನ್ನು ಖಚಿತಪಡಿಸಿಕೊಳ್ಳುವವರೆಗೆ ಫೈಲ್ ತೆರೆಯಬೇಡಿ ಅಥವಾ ಸ್ಥಾಪಿಸಬೇಡಿ.",
            "Critical": "ಗಂಭೀರ ಡೌನ್‌ಲೋಡ್ ಎಚ್ಚರಿಕೆ. ತಕ್ಷಣ ನಿಲ್ಲಿಸಿ. ಅಪರಿಚಿತ ಎಪಿಕೆ ಅಥವಾ ಪ್ರೋಗ್ರಾಂ ಫೈಲ್‌ಗಳನ್ನು ತೆರೆಯಬೇಡಿ.",
        },
        "te-IN": {
            "Suspicious": "గమనించండి. స్క్రీన్‌పై ఫైల్ లేదా యాప్ డౌన్‌లోడ్ సూచన కనిపించింది. తెరిచే ముందు దాని మూలాన్ని నిర్ధారించుకోండి.",
            "High": "హెచ్చరిక. ఈ డౌన్‌లోడ్ సురక్షితంగా ఉండకపోవచ్చు. మూలాన్ని నిర్ధారించుకునే వరకు ఫైల్‌ను తెరవవద్దు లేదా ఇన్‌స్టాల్ చేయవద్దు.",
            "Critical": "తీవ్ర డౌన్‌లోడ్ హెచ్చరిక. వెంటనే ఆపండి. తెలియని ఏపీకే లేదా ఎగ్జిక్యూటబుల్ ఫైల్‌లను ఇన్‌స్టాల్ చేయవద్దు.",
        },
    },
    "INVESTMENT_SCAM": {
        "en-IN": {
            "Suspicious": "Notice. This screen promotes high investment returns. Verify regulatory registration before investing.",
            "High": "Warning. Potential investment scam detected. Be cautious of guaranteed returns and requests to transfer money.",
            "Critical": "Critical investment scam alert. Stop immediately and do not transfer funds to guaranteed-profit schemes.",
        },
        "hi-IN": {
            "Suspicious": "ध्यान दें। इस स्क्रीन पर अधिक मुनाफे का दावा किया जा रहा है। निवेश से पहले आधिकारिक पंजीकरण की जांच करें।",
            "High": "सावधान। संभावित निवेश घोटाला पाया गया है। गारंटीड मुनाफे और पैसे भेजने के अनुरोधों से सावधान रहें।",
            "Critical": "गंभीर निवेश घोटाला चेतावनी। तुरंत रुकें। गारंटीड लाभ वाली योजनाओं में पैसे ट्रांसफर न करें।",
        },
        "kn-IN": {
            "Suspicious": "ಗಮನಿಸಿ. ಈ ಪರದೆಯು ಹೆಚ್ಚಿನ ಲಾಭದ ಹೂಡಿಕೆಯನ್ನು ತೋರಿಸುತ್ತಿದೆ. ಹೂಡಿಕೆ ಮಾಡುವ ಮೊದಲು ಅಧಿಕೃತ ನೋಂದಣಿಯನ್ನು ಪರಿಶೀಲಿಸಿ.",
            "High": "ಎಚ್ಚರಿಕೆ. ಸಂಭಾವ್ಯ ಹೂಡಿಕೆ ವಂಚನೆ ಪತ್ತೆಯಾಗಿದೆ. ಖಚಿತ ಲಾಭದ ಭರವಸೆ ಮತ್ತು ಹಣ ವರ್ಗಾವಣೆ ವಿನಂತಿಗಳ ಬಗ್ಗೆ ಎಚ್ಚರವಿರಲಿ.",
            "Critical": "ಗಂಭೀರ ಹೂಡಿಕೆ ವಂಚನೆ ಎಚ್ಚರಿಕೆ. ತಕ್ಷಣ ನಿಲ್ಲಿಸಿ ಮತ್ತು ಖಚಿತ ಲಾಭದ ಯೋಜನೆಗಳಿಗೆ ಹಣ ಕಳುಹಿಸಬೇಡಿ.",
        },
        "te-IN": {
            "Suspicious": "గమనించండి. ఈ స్క్రీన్ అధిక పెట్టుబడి లాభాలను చూపిస్తోంది. పెట్టుబడి పెట్టే ముందు అధికారిక నమోదును తనిఖీ చేయండి.",
            "High": "హెచ్చరిక. పెట్టుబడి మోసం గుర్తించబడింది. హామీ ఇచ్చిన లాభాలు మరియు డబ్బు పంపమని అడిగే అభ్యర్థనల పట్ల జాగ్రత్తగా ఉండండి.",
            "Critical": "తీవ్ర పెట్టుబడి మోస హెచ్చరిక. వెంటనే ఆపండి మరియు హామీ లాభాల పథకాలకు డబ్బు పంపవద్దు.",
        },
    },
    "GENERAL_SCAM": {
        "en-IN": {
            "Suspicious": "CyberGuard detected suspicious activity. Open the alert to review the flagged indicators.",
            "High": "Warning. CyberGuard detected high-risk scam indicators on your screen. Please review before acting.",
            "Critical": "Critical security alert. CyberGuard detected multiple dangerous scam indicators. Stop and review immediately.",
        },
        "hi-IN": {
            "Suspicious": "साइबरगार्ड ने संदिग्ध गतिविधि पहचानी है। विवरण समझने के लिए चेतावनी खोलें।",
            "High": "सावधान। साइबरगार्ड ने आपकी स्क्रीन पर उच्च जोखिम वाले संकेत देखे हैं। आगे बढ़ने से पहले जांच करें।",
            "Critical": "गंभीर सुरक्षा चेतावनी। साइबरगार्ड ने खतरनाक धोखाधड़ी के कई संकेत पाए हैं। तुरंत रुकें और जांच करें।",
        },
        "kn-IN": {
            "Suspicious": "ಸೈಬರ್‌ಗಾರ್ಡ್ ಅನುಮಾನಾಸ್ಪದ ಚಟುವಟಿಕೆಯನ್ನು ಪತ್ತೆಹಚ್ಚಿದೆ. ವಿವರಗಳನ್ನು ತಿಳಿಯಲು ಎಚ್ಚರಿಕೆಯನ್ನು ತೆರೆಯಿರಿ.",
            "High": "ಎಚ್ಚರಿಕೆ. ಸೈಬರ್‌ಗಾರ್ಡ್ ನಿಮ್ಮ ಪರದೆಯ ಮೇಲೆ ಹೆಚ್ಚಿನ ಅಪಾಯದ ಸೂಚನೆಗಳನ್ನು ಕಂಡಿದೆ. ಮುಂದುವರಿಯುವ ಮೊದಲು ಪರಿಶೀಲಿಸಿ.",
            "Critical": "ಗಂಭೀರ ಭದ್ರತಾ ಎಚ್ಚರಿಕೆ. ಸೈಬರ್‌ಗಾರ್ಡ್ ಅಪಾಯಕಾರಿ ವಂಚನೆಯ ಹಲವು ಸೂಚನೆಗಳನ್ನು ಪತ್ತೆಹಚ್ಚಿದೆ. ತಕ್ಷಣ ನಿಲ್ಲಿಸಿ ಮತ್ತು ಪರಿಶೀಲಿಸಿ.",
        },
        "te-IN": {
            "Suspicious": "సైబర్‌గార్డ్ అనుమానాస్పద చర్యను గుర్తించింది. ఏమి గుర్తించబడిందో తెలుసుకోవడానికి అలర్ట్ తెరవండి.",
            "High": "హెచ్చరిక. సైబర్‌గార్డ్ మీ స్క్రీన్‌పై అధిక ప్రమాద సంకేతాలను గుర్తించింది. కొనసాగే ముందు పరిశీలించండి.",
            "Critical": "తీవ్ర భద్రతా హెచ్చరిక. సైబర్‌గార్డ్ ప్రమాదకరమైన మోసపూరిత సంకేతాలను గుర్తించింది. వెంటనే ఆపి పరిశీలించండి.",
        },
    },
}


class VoiceMessageEngine:
    """
    Produces context-aware, sanitized, category- and severity-specific voice
    messages and synchronized visual notification summaries.
    """

    def resolve_speaker(
        self,
        language_code: str,
        category_group: str,
        global_speaker_override: str = "",
        category_speaker_overrides: Optional[Dict[str, str]] = None,
    ) -> str:
        # 1. Explicit per-category-group override if configured
        if category_speaker_overrides and category_group in category_speaker_overrides:
            candidate = category_speaker_overrides[category_group].strip()
            if candidate:
                return candidate

        # 2. Explicit global speaker override if user chose a specific speaker
        if global_speaker_override and global_speaker_override.strip():
            return global_speaker_override.strip()

        # 3. Category-group default speaker for this language
        lang_groups = CATEGORY_GROUP_SPEAKERS.get(language_code, CATEGORY_GROUP_SPEAKERS["en-IN"])
        return lang_groups.get(category_group, next(iter(lang_groups.values())))

    def build_alert_message(
        self,
        context: ThreatVoiceContext,
        global_speaker_override: str = "",
        category_speaker_overrides: Optional[Dict[str, str]] = None,
    ) -> VoiceAlertMessage:
        cat_id = context.threat_category if context.threat_category in THREAT_CATEGORIES else "GENERAL_SCAM"
        meta = THREAT_CATEGORIES[cat_id]
        cat_group = meta["group"]

        sev = context.severity.capitalize() if context.severity else "Suspicious"
        if sev not in ("Suspicious", "High", "Critical"):
            sev = "Suspicious"

        lang = context.selected_language if context.selected_language in ("en-IN", "hi-IN", "kn-IN", "te-IN") else "en-IN"
        speaker = self.resolve_speaker(
            language_code=lang,
            category_group=cat_group,
            global_speaker_override=global_speaker_override,
            category_speaker_overrides=category_speaker_overrides,
        )

        spoken = MESSAGE_LIBRARY[cat_id][lang][sev]
        visual_headline = f"{sev.upper()} — {cat_id.replace('_', ' ')}"

        if context.detected_risk_indicators:
            visual_body = f"{context.detected_risk_indicators[0]}. {meta['action']}"
        else:
            visual_body = meta["action"]

        return VoiceAlertMessage(
            category_id=cat_id,
            category_label=meta["label"],
            category_group=cat_group,
            severity=sev,
            language_code=lang,
            speaker=speaker,
            spoken_text=spoken,
            visual_headline=visual_headline,
            visual_body=visual_body,
            template_version=TEMPLATE_VERSION,
        )

