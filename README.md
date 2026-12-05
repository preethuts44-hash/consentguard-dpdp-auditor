# ConsentGuard — DPDP Act 2023 Privacy Auditor

**Built by:** Preethu T S & Savita

## Overview
**ConsentGuard** is a multilingual privacy auditing application built around India's **Digital Personal Data Protection (DPDP) Act, 2023**. It evaluates mobile app permissions against stated app purposes, analyzes privacy policies using **Google Gemini (`gemini-3.5-flash-lite`)** alongside a deterministic **Local DPDP Rule Engine**, reads out risk summaries in **English, Kannada, and Hindi**, and generates **DPDP Section 12** data erasure emails.

## Tech Stack
- **Frontend:** HTML5, CSS3, Vanilla JavaScript, Web Speech API (offline audio fallback)
- **Backend:** Python, FastAPI, Uvicorn, Pydantic
- **AI & Rule Engine:** Google Gemini API (`google-genai` SDK / `gemini-3.5-flash-lite`) + Deterministic Local DPDP Rule Engine
- **Multilingual Audio:** `gTTS` (Google Text-to-Speech)

## How to Run Locally
1. **Start the Backend:**
   ```bash
   cd backend
   python -m venv venv
   .\venv\Scripts\activate
   pip install fastapi uvicorn google-genai pydantic gtts
   $env:GEMINI_API_KEY="your_api_key_here"
   uvicorn main:app --reload --port 8000
