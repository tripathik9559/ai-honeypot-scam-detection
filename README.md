---
title: Honeypot API
emoji: 🛡️
colorFrom: blue
colorTo: red
sdk: docker
app_port: 7860
---

# 🛡️ AI-Powered Honeypot — Scam Detection & Intelligence Extraction

A Flask-based honeypot API that engages suspected scammers in conversation using a **real LLM (Claude Sonnet)** to extract identifying information, while detecting scam intent via a fine-tuned **BERT** model.

---

## 🚀 Features

- **AI Agent (Claude Sonnet)** — Intelligent, context-aware replies that keep scammers engaged
- **BERT Phishing Detection** — Fine-tuned model + keyword fallback
- **Intelligence Extraction** — Phone numbers, UPI IDs, bank accounts, emails, phishing links, case IDs
- **Persistent Storage (SQLite)** — Sessions survive server restarts
- **Rate Limiting** — 30 requests/minute per IP
- **Proper Error Handling** — Graceful fallbacks throughout
- **Debug Endpoint** — Inspect any session's full conversation + extracted intel

---

## 🔑 Environment Variables

Create a `.env` file:

```
HONEYPOT_API_KEY=your_secret_key_here
ANTHROPIC_API_KEY=your_anthropic_api_key_here
```

---

## 🐍 Setup

```bash
conda create -n honeypot python=3.10.19
conda activate honeypot
pip install -r requirements.txt
```

## ▶️ Run

```bash
python honeypot_api.py
```

---

## 📡 API Endpoints

### POST `/honeypot/message`
Send a scammer message to the honeypot agent.

**Headers:** `x-api-key: <your_key>`

**Body:**
```json
{
  "sessionId": "session_abc123",
  "message": { "text": "Your account is blocked. Share your OTP immediately." }
}
```

**Response:**
```json
{
  "status": "success",
  "reply": "Haan ji, main samajh raha hoon. Aapka employee ID kya hai?"
}
```

---

### GET `/honeypot/session/<session_id>`
Inspect a session — full conversation + extracted intelligence.

**Headers:** `x-api-key: <your_key>`

---

### GET `/health`
Check server status.

---

## 📂 Project Structure

```
├── honeypot_api.py         # Main application
├── requirements.txt
├── Dockerfile
├── .env                    # API keys (not committed)
├── honeypot_sessions.db    # Auto-created SQLite DB
└── model/
    ├── phising_model/
    └── phising_tokenizer/
```
