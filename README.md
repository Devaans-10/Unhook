# Unhook: Spot the Hook

Built for **PromptWars x Quad Bengaluru** (*Fraud Shield: Fighting AI-Powered Scams*).

**Unhook: Spot the Hook** helps non-tech-savvy people—elderly parents, first-time smartphone users, students, and job seekers—spot the **HOOK** stage of a scam (urgency, fake authority, threats, secrecy, payment demands, OTP/PIN requests, family emergencies, suspicious links, and too-good-to-be-true job/task offers) and pause before money or data is lost.

## Key Features
- **Instant Hook Analyzer (`POST /api/analyze`)**: Highlights exact manipulative phrases inside a message, explains *why* scammers use them in plain English, and provides concrete action steps plus a copyable safe reply and family check-in message.
- **Hybrid AI + Deterministic Rule Engine**: Uses `google-genai` (`GEMINI_MODEL`, default `gemini-2.5-flash`) when `GEMINI_API_KEY` is provided, and seamlessly falls back to a deterministic rule engine if the key is missing or the API call fails.
- **Interactive Practice Arena (`GET /api/practice`, `POST /api/practice/submit`)**: Safe, persona-filtered training cards (Elderly, First-Time Users, Students, Job Seekers) stored in SQLite.
- **Scam Radar & History (`GET /api/stats`, `GET /api/history`)**: Aggregated hook trends and recent checks stored in SQLite via Python's built-in `sqlite3`.
- **Accessibility-First UI**: Plain HTML, CSS, and vanilla JS with zero external CDNs, a **Larger Text** toggle, browser-native **Listen to Verdict** voice readout, and an **Already Clicked or Paid?** emergency SOS guide.

## Project Structure
```text
├── app/
│   ├── __init__.py
│   ├── analyzer.py        # Hybrid analyzer combining rule engine and Gemini enrichment
│   ├── config.py          # Environment-based settings
│   ├── database.py        # Built-in sqlite3 schema, seed scenarios, and queries
│   ├── gemini_service.py  # google-genai SDK integration with safe fallback
│   ├── hook_detector.py   # Deterministic 9-category HOOK detector & span highlighter
│   ├── main.py            # FastAPI app, API routes, and static file serving
│   └── schemas.py         # Pydantic v2 models
├── static/
│   ├── index.html
│   ├── styles.css
│   └── app.js
├── tests/
│   ├── conftest.py
│   ├── test_hook_detector.py
│   └── test_api.py
├── Dockerfile             # Google Cloud Run ready container
├── requirements.txt
└── .env.example
```

## Run Locally
```bash
python -m uvicorn app.main:app --reload --port 8080
```
Open `http://127.0.0.1:8080` in your browser.

Optional Gemini setup:
```bash
export GEMINI_API_KEY="your-api-key"
export GEMINI_MODEL="gemini-2.5-flash"
```

## Run Tests
```bash
python -m pytest -v
```

## Deploy to Google Cloud Run
```bash
gcloud run deploy fraud-shield \
  --source . \
  --platform managed \
  --region asia-south1 \
  --allow-unauthenticated
```
