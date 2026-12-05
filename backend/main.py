from fastapi.responses import FileResponse
from pathlib import Path
import json
import os
from typing import List, Literal
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

try:
    from google import genai
    from google.genai import types
    GENAI_AVAILABLE = True
except ImportError:
    GENAI_AVAILABLE = False

app = FastAPI(title="ConsentGuard DPDP Auditor API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
@app.get("/")
def serve_frontend():
    return FileResponse(Path(__file__).resolve().parent.parent / "frontend" / "index.html")
# --- 1. Request & Structured Response Schemas ---

class AuditRequest(BaseModel):
    app_name: str
    app_category: str
    permissions: List[str]
    policy_text: str
    language: Literal["English", "Kannada", "Hindi"] = "English"
    user_name: str = "Data Principal"


class DataSharingItem(BaseModel):
    entity_type: str
    data_shared: str
    dpdp_clause: str
    risk_level: Literal["High", "Medium", "Low"]


class AuditResponse(BaseModel):
    app_name: str
    risk_score: int
    risk_level: Literal["Low", "Medium", "High"]
    plain_summary: str
    mismatched_permissions: List[str]
    battery_impact_level: Literal["Low", "Medium", "High"]
    battery_drain_estimate: str
    data_usage_level: Literal["Low", "Medium", "High"]
    data_usage_estimate: str
    resource_consumption_note: str
    data_sharing_map: List[DataSharingItem]
    revocation_steps: List[str]
    erasure_email_subject: str
    erasure_email_body: str
    engine_mode: str


# --- 2. Deterministic Local DPDP & Resource Rule Engine ---

ALLOWED_BY_CATEGORY = {
    "Utility (Flashlight / Calculator / Notes)": {"Storage"},
    "E-Commerce / Shopping": {"Location", "Camera", "Storage", "Gallery / Photos"},
    "Social Media": {"Camera", "Microphone", "Storage", "Gallery / Photos", "Contacts", "Location"},
    "Finance / Loan App": {"Camera", "Storage", "SMS", "Location"},
    "Offline Game": {"Storage"},
    "Health / Fitness": {"Location", "Camera", "Storage"},
}

PERM_NAMES = {
    "Contacts": {
        "English": "Contacts",
        "Kannada": "ಸಂಪರ್ಕಗಳು (Contacts)",
        "Hindi": "कॉन्टैक्ट्स (Contacts)",
    },
    "Gallery / Photos": {
        "English": "Gallery / Photos",
        "Kannada": "ಗ್ಯಾಲರಿ / ಫೋಟೋಗಳು (Gallery)",
        "Hindi": "गैलरी / फ़ोटो (Gallery)",
    },
    "Location": {
        "English": "Location (GPS)",
        "Kannada": "ಸ್ಥಳದ ಮಾಹಿತಿ (Location)",
        "Hindi": "लोकेशन (Location)",
    },
    "SMS": {
        "English": "SMS Messages",
        "Kannada": "ಎಸ್‌ಎಂಎಸ್ ಸಂದೇಶಗಳು (SMS)",
        "Hindi": "एसएमएस संदेश (SMS)",
    },
    "Call Logs": {
        "English": "Call Logs",
        "Kannada": "ಕರೆ ವಿವರಗಳು (Call Logs)",
        "Hindi": "कॉल लॉग्स (Call Logs)",
    },
    "Microphone": {
        "English": "Microphone",
        "Kannada": "ಮೈಕ್ರೋಫೋನ್ (Microphone)",
        "Hindi": "माइक्रोफ़ोन (Microphone)",
    },
    "Camera": {
        "English": "Camera",
        "Kannada": "ಕ್ಯಾಮೆರಾ (Camera)",
        "Hindi": "कैमरा (Camera)",
    },
    "Storage": {
        "English": "Phone Storage",
        "Kannada": "ಫೋನ್ ಸ್ಟೋರೇಜ್ (Storage)",
        "Hindi": "फ़ोन स्टोरेज (Storage)",
    },
}

ANDROID_SETTING_NAME = {
    "Contacts": "Contacts",
    "Gallery / Photos": "Photos and videos",
    "Location": "Location",
    "SMS": "SMS",
    "Call Logs": "Call logs",
    "Microphone": "Microphone",
    "Camera": "Camera",
    "Storage": "Files and media",
}

RESOURCE_WEIGHTS = {
    "Location": (
        6, 25,
        "continuous GPS location tracking",
        "ನಿರಂತರ ಜಿಪಿಎಸ್ (GPS) ಸ್ಥಳ ಟ್ರ್ಯಾಕಿಂಗ್",
        "लगातार जीपीएस (GPS) लोकेशन ट्रैकिंग",
    ),
    "Gallery / Photos": (
        3, 45,
        "scanning and uploading gallery photos",
        "ಗ್ಯಾಲರಿ ಫೋಟೋಗಳನ್ನು ಸ್ಕ್ಯಾನ್ ಮತ್ತು ಅಪ್‌ಲೋಡ್ ಮಾಡುವುದು",
        "गैलरी फ़ोटो को स्कैन और अपलोड करना",
    ),
    "Camera": (
        4, 20,
        "background camera sensor usage",
        "ಕ್ಯಾಮೆರಾ ಸೆನ್ಸಾರ್ ಬಳಕೆ",
        "कैमरा सेंसर का उपयोग",
    ),
    "Microphone": (
        4, 18,
        "background microphone usage",
        "ಮೈಕ್ರೋಫೋನ್ ಆಡಿಯೋ ಬಳಕೆ",
        "माइक्रोफ़ोन ऑडियो उपयोग",
    ),
    "Contacts": (
        2, 12,
        "syncing your contacts in the background",
        "ಹಿನ್ನೆಲೆಯಲ್ಲಿ ನಿಮ್ಮ ಸಂಪರ್ಕ ಪಟ್ಟಿಯನ್ನು (Contacts) ಸಿಂಕ್ ಮಾಡುವುದು",
        "बैकग्राउंड में आपकी कॉन्टैक्ट लिस्ट सिंक करना",
    ),
    "SMS": (
        2, 10,
        "reading and syncing SMS messages",
        "ಎಸ್‌ಎಂಎಸ್ ಸಂದೇಶಗಳನ್ನು ಓದುವುದು ಮತ್ತು ಸಿಂಕ್ ಮಾಡುವುದು",
        "एसएमएस संदेशों को पढ़ना और सिंक करना",
    ),
    "Call Logs": (
        2, 10,
        "syncing call history records",
        "ಕರೆ ವಿವರಗಳನ್ನು (Call Logs) ಸಿಂಕ್ ಮಾಡುವುದು",
        "कॉल लॉग्स को सिंक करना",
    ),
    "Storage": (
        1, 8,
        "reading phone storage files",
        "ಫೋನ್ ಫೈಲ್‌ಗಳನ್ನು ಸ್ಕ್ಯಾನ್ ಮಾಡುವುದು",
        "फ़ोन स्टोरेज फ़ाइलें पढ़ना",
    ),
}

THIRD_PARTY_RULES = [
    (
        ["advertising", "ad network", "marketing partner", "targeted ads", "ad brokers"],
        "Advertising & Ad-Tech Partners",
        "Device ID, browsing behavior, profile data",
        "Section 6 (Requires specific, explicit opt-in consent)",
        "High",
    ),
    (
        ["affiliates", "third-party", "third party", "partners", "data broker", "sell"],
        "Third-Party Affiliates / Data Brokers",
        "Personal identifiers, contacts, usage logs",
        "Section 11 (Right to know identities of all third parties)",
        "High",
    ),
    (
        ["analytics", "crash", "telemetry", "firebase", "mixpanel"],
        "Analytics Providers",
        "App usage metrics, device diagnostics",
        "Section 6 & 8 (Purpose limitation & data minimization)",
        "Medium",
    ),
    (
        ["indefinitely", "retain forever", "even after deletion", "as long as necessary"],
        "Unbounded Retention Storage",
        "Historical account & personal records",
        "Section 8(9) (Must erase once purpose is fulfilled)",
        "High",
    ),
    (
        ["credit bureau", "recovery agent", "collection", "kyc partner"],
        "Lending / Credit / Recovery Agencies",
        "Financial data, contacts, identity documents",
        "Section 6 & 12 (Strict purpose limit & withdrawal right)",
        "High",
    ),
]


def build_mismatch_message(index: int, perm: str, app_name: str, category: str, lang: str) -> str:
    label = PERM_NAMES.get(perm, {}).get(lang, perm)
    if lang == "Kannada":
        return (
            f"ಹಂತ {index} — {label}: '{app_name}' ಆ್ಯಪ್‌ಗೆ ತನ್ನ ಕೆಲಸಕ್ಕಾಗಿ ನಿಮ್ಮ {label} "
            f"ಅನುಮತಿಯ ಅಗತ್ಯವಿಲ್ಲ. ಆದರೂ ಅದು ಅನುಮತಿ ಕೇಳುತ್ತಿದೆ — ದಯವಿಟ್ಟು ಇದನ್ನು ಅನುಮತಿಸಬೇಡಿ (Don't Allow)."
        )
    if lang == "Hindi":
        return (
            f"चरण {index} — {label}: '{app_name}' ऐप को अपने काम के लिए आपके {label} की "
            f"ज़रूरत नहीं है, फिर भी यह अनुमति मांग रहा है — कृपया इसे Allow न करें।"
        )
    return (
        f"Step {index} — {label}: '{app_name}' does not need access to your {label} "
        f"for a '{category}' app, yet it is asking for it. Do not allow this permission."
    )


def build_revocation_steps(app_name: str, target_perms: List[str], lang: str) -> List[str]:
    steps: List[str] = []
    for perm in target_perms:
        setting = ANDROID_SETTING_NAME.get(perm, perm)
        label = PERM_NAMES.get(perm, {}).get(lang, perm)
        if lang == "Kannada":
            steps.append(
                f"{label} ನಿಲ್ಲಿಸಲು: ಫೋನ್ Settings ತೆರೆಯಿರಿ → Apps → {app_name} → Permissions → {setting} → 'Don't allow' ಆಯ್ಕೆಮಾಡಿ."
            )
        elif lang == "Hindi":
            steps.append(
                f"{label} बंद करने के लिए: फ़ोन Settings खोलें → Apps → {app_name} → Permissions → {setting} → 'Don't allow' चुनें।"
            )
        else:
            steps.append(
                f"To block {label}: Open Settings → Apps → {app_name} → Permissions → {setting} → Select 'Don't allow'."
            )

    if lang == "Kannada":
        steps.append(
            f"ಬ್ಯಾಟರಿ ಮತ್ತು ಡೇಟಾ ಉಳಿಸಲು: Settings → Apps → {app_name} → Battery → 'Restricted' ಆಯ್ಕೆಮಾಡಿ ಮತ್ತು Mobile Data → 'Background data' ಆಫ್ ಮಾಡಿ."
        )
    elif lang == "Hindi":
        steps.append(
            f"बैटरी और डेटा बचाने के लिए: Settings → Apps → {app_name} → Battery → 'Restricted' चुनें और Mobile Data → 'Background data' बंद करें।"
        )
    else:
        steps.append(
            f"To save Battery & Data: Settings → Apps → {app_name} → Battery → 'Restricted', and Mobile Data → Turn OFF 'Background data'."
        )

    return steps


def estimate_battery_and_data(req: AuditRequest, has_trackers: bool):
    batt_pct = 1
    data_mb = 5
    reasons_en, reasons_kn, reasons_hi = [], [], []

    for perm in req.permissions:
        if perm in RESOURCE_WEIGHTS:
            b, d, r_en, r_kn, r_hi = RESOURCE_WEIGHTS[perm]
            batt_pct += b
            data_mb += d
            reasons_en.append(r_en)
            reasons_kn.append(r_kn)
            reasons_hi.append(r_hi)

    if has_trackers:
        batt_pct += 4
        data_mb += 55
        reasons_en.append("third-party ad/analytics background syncing")
        reasons_kn.append("ಮೂರನೇ ವ್ಯಕ್ತಿಯ ಜಾಹೀರಾತು ಮತ್ತು ಟ್ರ್ಯಾಕರ್‌ಗಳ ಹಿನ್ನೆಲೆ ಡೇಟಾ ಕಳುಹಿಸುವಿಕೆ")
        reasons_hi.append("थर्ड-पार्टी विज्ञापन और ट्रैकर द्वारा बैकग्राउंड डेटा भेजना")

    batt_low = max(1, batt_pct - 2)
    batt_high = min(30, batt_pct + 3)
    data_low = max(5, data_mb - 15)
    data_high = data_mb + 25

    batt_level: Literal["Low", "Medium", "High"] = (
        "High" if batt_pct >= 11 else "Medium" if batt_pct >= 5 else "Low"
    )
    data_level: Literal["Low", "Medium", "High"] = (
        "High" if data_mb >= 90 else "Medium" if data_mb >= 35 else "Low"
    )

    if req.language == "Kannada":
        batt_est = f"ದಿನಕ್ಕೆ ಸುಮಾರು {batt_low}–{batt_high}% ಬ್ಯಾಟರಿ"
        data_est = f"ದಿನಕ್ಕೆ ಸುಮಾರು {data_low}–{data_high} MB ಡೇಟಾ"
        reason_text = ", ".join(reasons_kn[:3]) if reasons_kn else "ಸಾಮಾನ್ಯ ಆ್ಯಪ್ ಬಳಕೆ"
        note = (
            f"ಈ ಆ್ಯಪ್ ಹಿನ್ನೆಲೆಯಲ್ಲಿ (background) ದಿನಕ್ಕೆ ಸುಮಾರು {batt_low}–{batt_high}% ಬ್ಯಾಟರಿ "
            f"ಮತ್ತು {data_low}–{data_high} MB ಮೊಬೈಲ್ ಡೇಟಾವನ್ನು ಬಳಸುತ್ತಿದೆ. "
            f"ಪ್ರಮುಖ ಕಾರಣಗಳು: {reason_text}."
        )
    elif req.language == "Hindi":
        batt_est = f"लगभग {batt_low}–{batt_high}% बैटरी / दिन"
        data_est = f"लगभग {data_low}–{data_high} MB डेटा / दिन"
        reason_text = ", ".join(reasons_hi[:3]) if reasons_hi else "सामान्य ऐप उपयोग"
        note = (
            f"यह ऐप बैकग्राउंड में रोज़ाना लगभग {batt_low}–{batt_high}% बैटरी और "
            f"{data_low}–{data_high} MB मोबाइल डेटा खर्च कर रहा है। "
            f"मुख्य कारण: {reason_text}।"
        )
    else:
        batt_est = f"~{batt_low}–{batt_high}% battery / day"
        data_est = f"~{data_low}–{data_high} MB mobile data / day"
        reason_text = ", ".join(reasons_en[:3]) if reasons_en else "basic local app usage"
        note = (
            f"This app is estimated to consume around {batt_low}–{batt_high}% extra battery and "
            f"{data_low}–{data_high} MB of mobile data per day due to {reason_text}."
        )

    return batt_level, batt_est, data_level, data_est, note


def run_rule_engine(req: AuditRequest) -> AuditResponse:
    allowed = ALLOWED_BY_CATEGORY.get(req.app_category, set())
    raw_mismatched = [p for p in req.permissions if p not in allowed]
    mismatched = [
        build_mismatch_message(i + 1, p, req.app_name, req.app_category, req.language)
        for i, p in enumerate(raw_mismatched)
    ]

    policy_lower = req.policy_text.lower()
    sharing_map: List[DataSharingItem] = []

    for keywords, entity, data_shared, clause, level in THIRD_PARTY_RULES:
        if any(kw in policy_lower for kw in keywords):
            sharing_map.append(
                DataSharingItem(
                    entity_type=entity,
                    data_shared=data_shared,
                    dpdp_clause=clause,
                    risk_level=level,
                )
            )

    has_trackers = len(sharing_map) > 0
    if not sharing_map:
        sharing_map.append(
            DataSharingItem(
                entity_type="App Developer Only (No explicit 3rd-party clauses found)",
                data_shared="Basic app input data",
                dpdp_clause="Section 6 (Verify notice clarity before consenting)",
                risk_level="Low",
            )
        )

    batt_level, batt_est, data_level, data_est, resource_note = estimate_battery_and_data(
        req, has_trackers
    )

    score = 15 + (len(raw_mismatched) * 16) + (
        sum(18 if item.risk_level == "High" else 8 if item.risk_level == "Medium" else 0 for item in sharing_map)
    )
    score = min(score, 98)
    risk_level: Literal["Low", "Medium", "High"] = (
        "High" if score >= 65 else "Medium" if score >= 35 else "Low"
    )

    target_perms = raw_mismatched or req.permissions
    steps = build_revocation_steps(req.app_name, target_perms, req.language)

    if req.language == "Kannada":
        summary = (
            f"{req.app_name} ಆ್ಯಪ್‌ನ ಗೌಪ್ಯತಾ ಅಪಾಯದ ಮಟ್ಟ {risk_level} ({score}/100) ಆಗಿದೆ. "
            f"ಈ ಆ್ಯಪ್ ತನ್ನ ಉದ್ದೇಶಕ್ಕೆ ಅಗತ್ಯವಿಲ್ಲದ {len(raw_mismatched)} ಅನುಮತಿಗಳನ್ನು ಕೇಳುತ್ತಿದೆ ಮತ್ತು "
            f"ಭಾರತದ DPDP ಕಾಯ್ದೆಯಡಿ {len(sharing_map)} ಡೇಟಾ ಹಂಚಿಕೆ ಅಂಶಗಳು ಪತ್ತೆಯಾಗಿವೆ."
        )
    elif req.language == "Hindi":
        summary = (
            f"{req.app_name} ऐप का प्राइवेसी रिस्क {risk_level} ({score}/100) है। "
            f"यह ऐप अपने काम के लिए अनावश्यक {len(raw_mismatched)} परमिशन मांग रहा है और "
            f"DPDP अधिनियम के तहत {len(sharing_map)} डेटा शेयरिंग जोखिम पाए गए हैं।"
        )
    else:
        summary = (
            f"{req.app_name} has a {risk_level} privacy risk ({score}/100). "
            f"It requests {len(raw_mismatched)} unnecessary permission(s) for a {req.app_category} app "
            f"and shows {len(sharing_map)} data-sharing or retention pattern(s) under India's DPDP Act, 2023."
        )

    erasure_subject = f"Withdrawal of Consent & Data Erasure Request under DPDP Act, 2023 – {req.app_name}"
    erasure_body = (
        f"To the Data Protection Officer / Grievance Officer,\n"
        f"{req.app_name}\n\n"
        f"Subject: Formal Request for Consent Withdrawal (Section 6(4)) and Erasure of Personal Data (Section 12)\n\n"
        f"Dear Sir/Madam,\n\n"
        f"I, {req.user_name}, am a Data Principal using {req.app_name}. Exercising my statutory rights under "
        f"Section 6(4) and Section 12 of India's Digital Personal Data Protection (DPDP) Act, 2023, I hereby:\n"
        f"1. Withdraw my consent for the processing and third-party sharing of my personal data.\n"
        f"2. Request complete and permanent erasure of all personal data held by you (including account details, "
        f"device identifiers, and data collected via permissions such as {', '.join(req.permissions) or 'app usage'}).\n"
        f"3. Request that you notify all third-party Data Processors and partners to erase my data immediately.\n\n"
        f"Please confirm completion of this erasure request in writing.\n\n"
        f"Regards,\n"
        f"{req.user_name}\n"
        f"Registered Email / Phone: [Insert Your Email or Phone]"
    )

    return AuditResponse(
        app_name=req.app_name,
        risk_score=score,
        risk_level=risk_level,
        plain_summary=summary,
        mismatched_permissions=mismatched,
        battery_impact_level=batt_level,
        battery_drain_estimate=batt_est,
        data_usage_level=data_level,
        data_usage_estimate=data_est,
        resource_consumption_note=resource_note,
        data_sharing_map=sharing_map,
        revocation_steps=steps,
        erasure_email_subject=erasure_subject,
        erasure_email_body=erasure_body,
        engine_mode="Local DPDP Rule Engine",
    )


# --- 3. Gemini AI Deep Analysis Layer (Structured Output) ---

class AIEnrichment(BaseModel):
    risk_score: int
    risk_level: Literal["Low", "Medium", "High"]
    plain_summary: str
    mismatched_permissions: List[str]
    resource_consumption_note: str
    data_sharing_map: List[DataSharingItem]


@app.post("/audit", response_model=AuditResponse)
def audit_privacy(req: AuditRequest):
    baseline = run_rule_engine(req)

    api_key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
    if not (GENAI_AVAILABLE and api_key):
        return baseline

    try:
        client = genai.Client(api_key=api_key)
        prompt = f"""
You are an expert privacy auditor specializing in India's Digital Personal Data Protection (DPDP) Act, 2023.
Analyze this mobile app:

App Name: {req.app_name}
App Category: {req.app_category}
Requested Permissions: {', '.join(req.permissions) if req.permissions else 'None'}
Estimated Battery Drain: {baseline.battery_drain_estimate}
Estimated Mobile Data Usage: {baseline.data_usage_estimate}
Privacy Policy Text:
{req.policy_text}

Tasks (ALL user-facing explanations MUST be in simple, natural {req.language}):
1. Give risk_score (0-100) and risk_level (Low/Medium/High).
2. Write plain_summary in simple {req.language} (2-3 sentences).
3. List mismatched_permissions step by step in {req.language}: clearly tell the user why each unnecessary permission (like Contacts, Gallery/Photos, Location, SMS) is not needed for a '{req.app_category}' app and advise not to allow it.
4. Write resource_consumption_note in simple {req.language} (2 sentences): state the estimated battery drain ({baseline.battery_drain_estimate}) and data usage ({baseline.data_usage_estimate}) and explain what causes it.
5. Build data_sharing_map mapping third-party clauses to India's DPDP Act sections (Section 6, 8(9), 11, 12).
"""
        response = client.models.generate_content(
            model="gemini-3.5-flash-lite",
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                response_schema=AIEnrichment,
                temperature=0.2,
            ),
        )
        ai_data = json.loads(response.text)

        baseline.risk_score = max(0, min(100, int(ai_data["risk_score"])))
        baseline.risk_level = ai_data["risk_level"]
        baseline.plain_summary = ai_data["plain_summary"]
        if ai_data.get("mismatched_permissions"):
            baseline.mismatched_permissions = ai_data["mismatched_permissions"]
        if ai_data.get("resource_consumption_note"):
            baseline.resource_consumption_note = ai_data["resource_consumption_note"]
        if ai_data.get("data_sharing_map"):
            baseline.data_sharing_map = [
                DataSharingItem(**item) for item in ai_data["data_sharing_map"]
            ]
        baseline.engine_mode = "Hybrid (DPDP Rule Engine + Gemini AI)"
    except Exception as e:
        print(f"[Fallback triggered] Gemini API error: {e}")
        baseline.engine_mode = "Local DPDP Rule Engine (AI Fallback)"

    return baseline


@app.get("/health")
def health():
    return {"status": "ok"}


import io
from fastapi.responses import StreamingResponse


class SpeakRequest(BaseModel):
    text: str
    language: Literal["English", "Kannada", "Hindi"] = "English"


@app.post("/speak")
def speak_text(req: SpeakRequest):
    from gtts import gTTS
    lang_code = "kn" if req.language == "Kannada" else "hi" if req.language == "Hindi" else "en"
    tts = gTTS(text=req.text, lang=lang_code, slow=False)
    mp3_fp = io.BytesIO()
    tts.write_to_fp(mp3_fp)
    mp3_fp.seek(0)
    return StreamingResponse(mp3_fp, media_type="audio/mpeg")
