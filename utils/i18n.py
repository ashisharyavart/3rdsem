"""
CyberGuard Desktop - Internationalization (i18n) Module
Provides localized UI strings for English (en), Kannada (kn), Hindi (hi), and Telugu (te).
"""

from typing import Dict, List, Tuple

NOTIFICATION_LANGUAGES: List[Tuple[str, str]] = [
    ("en-IN", "English (en-IN)"),
    ("hi-IN", "हिन्दी (hi-IN)"),
    ("kn-IN", "ಕನ್ನಡ (kn-IN)"),
    ("te-IN", "తెలుగు (te-IN)"),
]

# Verified bulbul:v4-flash persona IDs per language
SARVAM_SPEAKERS: Dict[str, List[Tuple[str, str]]] = {
    "en-IN": [
        ("simran_en_customer", "Simran (Clear Advisory)"),
        ("ishita_en_customer", "Ishita (Support Voice)"),
        ("shubh_en_narration", "Shubh (Calm Narration)"),
        ("rohan_en_recovery", "Rohan (Alert Voice)"),
    ],
    "hi-IN": [
        ("simran_hi_assistant", "Simran (Hindi Assistant)"),
        ("aparna_hi_kyc", "Aparna (Banking & KYC)"),
        ("sanchita_hi_banking", "Sanchita (Security Alert)"),
        ("shubh_hi_customer", "Shubh (Hindi Advisory)"),
    ],
    "kn-IN": [
        ("chaitra_kn_conversation", "Chaitra (Kannada Advisory)"),
        ("chaitra_kn_narration", "Chaitra (Calm Narration)"),
        ("chetan_kn_conversation", "Chetan (Kannada Voice)"),
        ("suchitra_kn_narration", "Suchitra (Kannada Narration)"),
    ],
    "te-IN": [
        ("kavitha_te_conversation", "Kavitha (Telugu Advisory)"),
        ("kavitha_te_narration", "Kavitha (Calm Narration)"),
        ("pooja_te_conversation", "Pooja (Telugu Voice)"),
        ("tarun_te_narration", "Tarun (Telugu Narration)"),
    ],
}

# Pre-approved, privacy-safe generic threat warning scripts (no OTPs, passwords, or URLs)
VOICE_ALERT_SCRIPTS: Dict[str, Dict[str, str]] = {
    "en-IN": {
        "Suspicious": "CyberGuard detected suspicious activity. Please review the notification.",
        "High": "Warning. CyberGuard detected a high-risk threat on your screen.",
        "Critical": "Critical security alert. CyberGuard detected a potentially dangerous scam. Please review immediately.",
    },
    "hi-IN": {
        "Suspicious": "साइबरगार्ड ने संदिग्ध गतिविधि की पहचान की है। कृपया सूचना की जांच करें।",
        "High": "चेतावनी। साइबरगार्ड ने आपकी स्क्रीन पर उच्च जोखिम वाला खतरा पहचाना है।",
        "Critical": "गंभीर सुरक्षा चेतावनी। साइबरगार्ड ने एक संभावित खतरनाक धोखाधड़ी पकड़ी है। कृपया तुरंत जांच करें।",
    },
    "kn-IN": {
        "Suspicious": "ಸೈಬರ್‌ಗಾರ್ಡ್ ಅನುಮಾನಾಸ್ಪದ ಚಟುವಟಿಕೆಯನ್ನು ಪತ್ತೆಹಚ್ಚಿದೆ. ದಯವಿಟ್ಟು ಎಚ್ಚರಿಕೆಯನ್ನು ಪರಿಶೀಲಿಸಿ.",
        "High": "ಎಚ್ಚರಿಕೆ. ಸೈಬರ್‌ಗಾರ್ಡ್ ನಿಮ್ಮ ಪರದೆಯ ಮೇಲೆ ಹೆಚ್ಚಿನ ಅಪಾಯದ ಬೆದರಿಕೆಯನ್ನು ಪತ್ತೆಹಚ್ಚಿದೆ.",
        "Critical": "ಗಂಭೀರ ಭದ್ರತಾ ಎಚ್ಚರಿಕೆ. ಸೈಬರ್‌ಗಾರ್ಡ್ ಅಪಾಯಕಾರಿ ವಂಚನೆಯನ್ನು ಪತ್ತೆಹಚ್ಚಿದೆ. ದಯವಿಟ್ಟು ತಕ್ಷಣ ಪರಿಶೀಲಿಸಿ.",
    },
    "te-IN": {
        "Suspicious": "సైబర్‌గార్డ్ అనుమానాస్పద చర్యను గుర్తించింది. దయచేసి నోటిఫికేషన్‌ను పరిశీలించండి.",
        "High": "హెచ్చరిక. సైబర్‌గార్డ్ మీ స్క్రీన్‌పై అధిక ప్రమాదకర ముప్పును గుర్తించింది.",
        "Critical": "తీవ్రమైన భద్రతా హెచ్చరిక. సైబర్‌గార్డ్ ప్రమాదకరమైన మోసాన్ని గుర్తించింది. దయచేసి వెంటనే పరిశీలించండి.",
    },
}

NOTIFICATION_SEVERITY_HEADLINES: Dict[str, Dict[str, str]] = {
    "en-IN": {
        "Suspicious": "SUSPICIOUS ACTIVITY DETECTED",
        "High": "HIGH-RISK THREAT DETECTED",
        "Critical": "CRITICAL THREAT DETECTED",
    },
    "hi-IN": {
        "Suspicious": "संदिग्ध गतिविधि मिली",
        "High": "उच्च-जोखिम खतरा मिला",
        "Critical": "गंभीर खतरा पहचाना गया",
    },
    "kn-IN": {
        "Suspicious": "ಅನುಮಾನಾಸ್ಪದ ಚಟುವಟಿಕೆ ಪತ್ತೆ",
        "High": "ಹೆಚ್ಚಿನ ಅಪಾಯದ ಬೆದರಿಕೆ ಪತ್ತೆ",
        "Critical": "ಗಂಭೀರ ಬೆದರಿಕೆ ಪತ್ತೆಯಾಗಿದೆ",
    },
    "te-IN": {
        "Suspicious": "అనుమానాస్పద చర్య గుర్తించబడింది",
        "High": "అధిక ప్రమాద ముప్పు గుర్తించబడింది",
        "Critical": "తీవ్రమైన ముప్పు గుర్తించబడింది",
    },
}


def notif_lang_to_ui_lang(notif_lang: str) -> str:
    mapping = {"en-IN": "en", "hi-IN": "hi", "kn-IN": "kn", "te-IN": "te"}
    return mapping.get(notif_lang, "en")


def get_voice_message(language_code: str, severity: str) -> str:
    lang_scripts = VOICE_ALERT_SCRIPTS.get(language_code, VOICE_ALERT_SCRIPTS["en-IN"])
    sev_norm = severity.capitalize() if severity else "Suspicious"
    if sev_norm not in ("Suspicious", "High", "Critical"):
        sev_norm = "Suspicious"
    return lang_scripts.get(sev_norm, lang_scripts["Suspicious"])


def get_default_speaker(language_code: str) -> str:
    speakers = SARVAM_SPEAKERS.get(language_code, SARVAM_SPEAKERS["en-IN"])
    return speakers[0][0]

SUPPORTED_LANGUAGES = [
    ("en", "English"),
    ("kn", "ಕನ್ನಡ (Kannada)"),
    ("hi", "हिन्दी (Hindi)"),
    ("te", "తెలుగు (Telugu)"),
]

OCR_LANGUAGE_PRESETS = [
    ("eng", "English Only (eng)"),
    ("eng+kan+hin+tel", "All 4 Languages (eng+kan+hin+tel)"),
    ("eng+kan", "English + Kannada (eng+kan)"),
    ("eng+hin", "English + Hindi (eng+hin)"),
    ("eng+tel", "English + Telugu (eng+tel)"),
]

TRANSLATIONS: Dict[str, Dict[str, str]] = {
    "en": {
        "app_title": "CYBERGUARD",
        "idle_ready": "IDLE • READY",
        "monitoring_active": "MONITORING ACTIVE",
        "monitoring_paused": "MONITORING PAUSED",
        "ocr_required": "OCR SETUP REQUIRED",
        "data_loss_alert": "DATA LOSS ALERT",
        "total_scans": "TOTAL SCANS",
        "active_threats": "ACTIVE THREATS",
        "high_critical": "HIGH / CRITICAL",
        "active_displays": "ACTIVE DISPLAYS",
        "display_singular": "Display",
        "display_plural": "Displays",
        "btn_start": "▶  Start",
        "btn_resume": "▶  Resume",
        "btn_active": "▶  Active",
        "btn_pause": "⏸  Pause",
        "btn_stop": "⏹  Stop",
        "btn_scan_now": "⚡  Scan Screen Now",
        "btn_history": "📋 History",
        "privacy_footer": "🔒 100% Local Screen Analysis • 0 Cloud Data",
        "tray_open": "Open CyberGuard",
        "tray_start": "Start Monitoring",
        "tray_pause": "Pause Monitoring",
        "tray_stop": "Stop Monitoring",
        "tray_exit": "Exit CyberGuard",
        "history_header": "THREAT HISTORY & FORENSICS",
        "history_clear": "Clear History",
        "history_all_clear": "ALL CLEAR — NO THREATS RECORDED",
        "alert_title": "CyberGuard Potential Threat Detected",
        "data_loss_title": "CyberGuard Data Loss / Exposure Warning",
        "btn_details": "View Details",
        "btn_dismiss": "Dismiss",
        "settings_title": "CYBERGUARD // APPLICATION PREFERENCES",
        "settings_save": "Save Settings",
        "settings_cancel": "Cancel",
        "btn_report": "Report (1930)",
        "report_title": "CYBERGUARD // OFFICIAL REPORTING GUIDANCE",
        "report_helpline": "National Cyber Crime Helpline: 1930 (24×7 Financial Fraud)",
        "report_portal_btn": "Open cybercrime.gov.in",
        "report_copy_btn": "Copy Sanitized Summary",
        "report_copied_msg": "Sanitized summary copied to clipboard (secrets redacted).",
    },
    "kn": {
        "app_title": "ಸೈಬರ್‌ಗಾರ್ಡ್",
        "idle_ready": "ನಿಷ್ಕ್ರಿಯ • ಸಿದ್ಧ",
        "monitoring_active": "ಮೇಲ್ವಿಚಾರಣೆ ಸಕ್ರಿಯವಾಗಿದೆ",
        "monitoring_paused": "ಮೇಲ್ವಿಚಾರಣೆ ವಿರಾಮದಲ್ಲಿದೆ",
        "ocr_required": "OCR ಸೆಟಪ್ ಅಗತ್ಯವಿದೆ",
        "data_loss_alert": "ಡೇಟಾ ನಷ್ಟ ಎಚ್ಚರಿಕೆ",
        "total_scans": "ಒಟ್ಟು ಸ್ಕ್ಯಾನ್‌ಗಳು",
        "active_threats": "ಸಕ್ರಿಯ ಬೆದರಿಕೆಗಳು",
        "high_critical": "ಹೆಚ್ಚು / ಗಂಭೀರ",
        "active_displays": "ಸಕ್ರಿಯ ಪರದೆಗಳು",
        "display_singular": "ಪರದೆ",
        "display_plural": "ಪರದೆಗಳು",
        "btn_start": "▶  ಪ್ರಾರಂಭಿಸಿ",
        "btn_resume": "▶  ಮುಂದುವರಿಸಿ",
        "btn_active": "▶  ಸಕ್ರಿಯ",
        "btn_pause": "⏸  ವಿರಾಮ",
        "btn_stop": "⏹  ನಿಲ್ಲಿಸಿ",
        "btn_scan_now": "⚡  ಈಗ ಸ್ಕ್ಯಾನ್ ಮಾಡಿ",
        "btn_history": "📋 ಇತಿಹಾಸ",
        "privacy_footer": "🔒 100% ಸ್ಥಳೀಯ ಪರದೆ ವಿಶ್ಲೇಷಣೆ • ಕ್ಲೌಡ್ ಡೇಟಾ ಇಲ್ಲ",
        "tray_open": "ಸೈಬರ್‌ಗಾರ್ಡ್ ತೆರೆಯಿರಿ",
        "tray_start": "ಮೇಲ್ವಿಚಾರಣೆ ಪ್ರಾರಂಭಿಸಿ",
        "tray_pause": "ಮೇಲ್ವಿಚಾರಣೆ ವಿರಾಮಗೊಳಿಸಿ",
        "tray_stop": "ಮೇಲ್ವಿಚಾರಣೆ ನಿಲ್ಲಿಸಿ",
        "tray_exit": "ನಿರ್ಗಮಿಸಿ",
        "history_header": "ಬೆದರಿಕೆ ಇತಿಹಾಸ ಮತ್ತು ವಿವರಗಳು",
        "history_clear": "ಇತಿಹಾಸ ಅಳಿಸಿ",
        "history_all_clear": "ಸುರಕ್ಷಿತ — ಯಾವುದೇ ಬೆದರಿಕೆ ಕಂಡುಬಂದಿಲ್ಲ",
        "alert_title": "ಸೈಬರ್‌ಗಾರ್ಡ್ ಸಂಭಾವ್ಯ ಬೆದರಿಕೆ ಪತ್ತೆಯಾಗಿದೆ",
        "data_loss_title": "ಸೈಬರ್‌ಗಾರ್ಡ್ ಡೇಟಾ ನಷ್ಟ / ಬಹಿರಂಗ ಎಚ್ಚರಿಕೆ",
        "btn_details": "ವಿವರ ನೋಡಿ",
        "btn_dismiss": "ಮುಚ್ಚಿ",
        "settings_title": "ಸೈಬರ್‌ಗಾರ್ಡ್ // ಅಪ್ಲಿಕೇಶನ್ ಸೆಟ್ಟಿಂಗ್‌ಗಳು",
        "settings_save": "ಸೆಟ್ಟಿಂಗ್‌ಗಳನ್ನು ಉಳಿಸಿ",
        "settings_cancel": "ರದ್ದುಮಾಡಿ",
        "btn_report": "ವರದಿ ಮಾಡಿ (1930)",
        "report_title": "ಸೈಬರ್‌ಗಾರ್ಡ್ // ಅಧಿಕೃತ ವರದಿ ಮಾರ್ಗದರ್ಶಿ",
        "report_helpline": "ರಾಷ್ಟ್ರೀಯ ಸೈಬರ್ ಕ್ರೈಮ್ ಸಹಾಯವಾಣಿ: 1930",
        "report_portal_btn": "cybercrime.gov.in ತೆರೆಯಿರಿ",
        "report_copy_btn": "ಸುರಕ್ಷಿತ ಸಾರಾಂಶ ನಕಲಿಸಿ",
        "report_copied_msg": "ಸುರಕ್ಷಿತ ಘಟನೆ ಸಾರಾಂಶವನ್ನು ಕ್ಲಿಪ್‌ಬೋರ್ಡ್‌ಗೆ ನಕಲಿಸಲಾಗಿದೆ.",
    },
    "hi": {
        "app_title": "साइबरगार्ड",
        "idle_ready": "निष्क्रिय • तैयार",
        "monitoring_active": "निगरानी सक्रिय है",
        "monitoring_paused": "निगरानी रुकी हुई है",
        "ocr_required": "OCR सेटअप आवश्यक",
        "data_loss_alert": "डेटा हानि चेतावनी",
        "total_scans": "कुल स्कैन",
        "active_threats": "सक्रिय खतरे",
        "high_critical": "उच्च / गंभीर",
        "active_displays": "सक्रिय डिस्प्ले",
        "display_singular": "डिस्प्ले",
        "display_plural": "डिस्प्ले",
        "btn_start": "▶  शुरू करें",
        "btn_resume": "▶  फिर शुरू करें",
        "btn_active": "▶  सक्रिय",
        "btn_pause": "⏸  रोकें",
        "btn_stop": "⏹  बंद करें",
        "btn_scan_now": "⚡  अभी स्कैन करें",
        "btn_history": "📋 इतिहास",
        "privacy_footer": "🔒 100% स्थानीय स्क्रीन विश्लेषण • कोई क्लाउड डेटा नहीं",
        "tray_open": "साइबरगार्ड खोलें",
        "tray_start": "निगरानी शुरू करें",
        "tray_pause": "निगरानी रोकें",
        "tray_stop": "निगरानी बंद करें",
        "tray_exit": "बाहर निकलें",
        "history_header": "खतरा इतिहास और विश्लेषण",
        "history_clear": "इतिहास मिटाएं",
        "history_all_clear": "सुरक्षित — कोई खतरा नहीं मिला",
        "alert_title": "साइबरगार्ड संभावित खतरा पाया गया",
        "data_loss_title": "साइबरगार्ड डेटा हानि / जोखिम चेतावनी",
        "btn_details": "विवरण देखें",
        "btn_dismiss": "बंद करें",
        "settings_title": "साइबरगार्ड // एप्लिकेशन सेटिंग्स",
        "settings_save": "सेटिंग्स सहेजें",
        "settings_cancel": "रद्द करें",
        "btn_report": "रिपोर्ट करें (1930)",
        "report_title": "साइबरगार्ड // आधिकारिक रिपोर्टिंग मार्गदर्शन",
        "report_helpline": "राष्ट्रीय साइबर क्राइम हेल्पलाइन: 1930 (24×7)",
        "report_portal_btn": "cybercrime.gov.in खोलें",
        "report_copy_btn": "सुरक्षित सारांश कॉपी करें",
        "report_copied_msg": "सुरक्षित सारांश क्लिपबोर्ड पर कॉपी हो गया।",
    },
    "te": {
        "app_title": "సైబర్‌గార్డ్",
        "idle_ready": "నిష్క్రియం • సిద్ధం",
        "monitoring_active": "పర్యవేక్షణ సక్రియంగా ఉంది",
        "monitoring_paused": "పర్యవేక్షణ తాత్కాలికంగా ఆపబడింది",
        "ocr_required": "OCR సెటప్ అవసరం",
        "data_loss_alert": "డేటా నష్ట హెచ్చరిక",
        "total_scans": "మొత్తం స్కాన్లు",
        "active_threats": "సక్రియ ముప్పులు",
        "high_critical": "అధిక / తీవ్రమైన",
        "active_displays": "సక్రియ డిస్‌ప్లేలు",
        "display_singular": "డిస్‌ప్లే",
        "display_plural": "డిస్‌ప్లేలు",
        "btn_start": "▶  ప్రారంభించు",
        "btn_resume": "▶  కొనసాగించు",
        "btn_active": "▶  సక్రియం",
        "btn_pause": "⏸  ఆపు",
        "btn_stop": "⏹  నిలిపివేయి",
        "btn_scan_now": "⚡  ఇప్పుడే స్కాన్ చేయి",
        "btn_history": "📋 చరిత్ర",
        "privacy_footer": "🔒 100% స్థానిక స్క్రీన్ విశ్లేషణ • క్లౌడ్ డేటా లేదు",
        "tray_open": "సైబర్‌గార్డ్ తెరవండి",
        "tray_start": "పర్యవేక్షణ ప్రారంభించు",
        "tray_pause": "పర్యవేక్షణ ఆపు",
        "tray_stop": "పర్యవేక్షణ నిలిపివేయి",
        "tray_exit": "నిష్క్రమించు",
        "history_header": "ముప్పు చరిత్ర మరియు వివరాలు",
        "history_clear": "చరిత్రను క్లియర్ చేయి",
        "history_all_clear": "సురక్షితం — ఎటువంటి ముప్పులు లేవు",
        "alert_title": "సైబర్‌గార్డ్ సంభావ్య ముప్పు గుర్తించబడింది",
        "data_loss_title": "సైబర్‌గార్డ్ డేటా నష్టం / బహిర్గత హెచ్చరిక",
        "btn_details": "వివరాలు చూడు",
        "btn_dismiss": "మూసివేయి",
        "settings_title": "సైబర్‌గార్డ్ // అప్లికేషన్ సెట్టింగులు",
        "settings_save": "సెట్టింగులను సేవ్ చేయి",
        "settings_cancel": "రద్దు చేయి",
        "btn_report": "నివేదించండి (1930)",
        "report_title": "సైబర్‌గార్డ్ // అధికారిక నివేదిక మార్గదర్శి",
        "report_helpline": "జాతీయ సైబర్ క్రైమ్ హెల్ప్‌లైన్: 1930",
        "report_portal_btn": "cybercrime.gov.in తెరవండి",
        "report_copy_btn": "సురక్షిత సారాంశాన్ని కాపీ చేయి",
        "report_copied_msg": "సురక్షిత సారాంశం క్లిప్‌బోర్డ్‌కు కాపీ చేయబడింది.",
    },
}


def tr(key: str, lang: str = "en") -> str:
    """Translate `key` into the target UI language (`en`, `kn`, `hi`, `te`)."""
    lang_map = TRANSLATIONS.get(lang, TRANSLATIONS["en"])
    if key in lang_map:
        return lang_map[key]
    return TRANSLATIONS["en"].get(key, key)

