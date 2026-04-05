# 🛡️ AI Honeypot — Scam Detection & Intelligence Extraction System

![Python](https://img.shields.io/badge/Python-3.10-blue?style=for-the-badge&logo=python)
![Flask](https://img.shields.io/badge/Flask-REST_API-black?style=for-the-badge&logo=flask)
![BERT](https://img.shields.io/badge/NLP-BERT-orange?style=for-the-badge)
![LLM](https://img.shields.io/badge/LLM-Llama_3.1-purple?style=for-the-badge)
![SQLite](https://img.shields.io/badge/Database-SQLite-green?style=for-the-badge&logo=sqlite)
![Docker](https://img.shields.io/badge/Docker-Ready-blue?style=for-the-badge&logo=docker)

> **An AI-powered honeypot that automatically traps scammers, keeps them engaged using a real LLM, and extracts their identity — phone numbers, UPI IDs, bank accounts, phishing links — without any human involvement.**

---

## 👨‍💻 Developed by

**Kartikey Kumar Tripathi**
[GitHub](https://github.com/tripathik9559)

---

## 🎯 What Does This Project Do?

Most fraud detection systems just **block** scammers. This system does something smarter — it **traps** them.

When a scammer sends a message, instead of blocking them:

```
Scammer sends message
        ↓
BERT Model → Detects scam intent + confidence score
        ↓
Llama 3.1 (AI Agent) → Replies like a confused, gullible person
        ↓
Scammer keeps talking (thinks victim is real)
        ↓
NLP Extracts → Phone numbers, UPI IDs, Bank accounts, Emails, Links
        ↓
After 8+ turns → Full intelligence report generated
```

The scammer reveals their own identity while trying to scam. 🪤

---

## 🚀 Features

| Feature | Description |
|---|---|
| 🤖 **AI Agent (Llama 3.1)** | Generates intelligent, context-aware replies to keep scammers engaged |
| 🧠 **BERT Scam Detection** | Fine-tuned BERT model detects scam intent with confidence score |
| 🔍 **Intelligence Extraction** | Extracts phone numbers, UPI IDs, bank accounts, emails, phishing links via NLP/Regex |
| 💾 **Persistent Storage** | SQLite database — sessions survive server restarts |
| 🔒 **Rate Limiting** | 30 requests/minute per IP to prevent abuse |
| 🛡️ **API Key Auth** | Secure x-api-key header authentication |
| 📊 **Session Inspector** | Debug endpoint to view full conversation + extracted intel |
| 🐳 **Docker Ready** | Single command deployment |

---

## 🧰 Tech Stack

- **Backend:** Python, Flask
- **AI/ML:** BERT (fine-tuned), Llama 3.1 via Groq API
- **NLP:** HuggingFace Transformers, Regex
- **Database:** SQLite
- **Deployment:** Docker, Gunicorn

---

## 📂 Project Structure

```
ai-honeypot-scam-detection/
├── honeypot_api.py          # Main application
├── requirements.txt         # Dependencies
├── Dockerfile               # Docker deployment
├── .env.example             # Environment variables template
├── .gitignore
└── model/
    ├── phising_model/       # Fine-tuned BERT model
    └── phising_tokenizer/   # BERT tokenizer
```

---

## ⚙️ Setup & Run

### 1. Clone the repository
```bash
git clone https://github.com/tripathik9559/ai-honeypot-scam-detection.git
cd ai-honeypot-scam-detection
```

### 2. Create virtual environment
```bash
python -m venv honeypot
# Windows
honeypot\Scripts\activate
# Mac/Linux
source honeypot/bin/activate
```

### 3. Install dependencies
```bash
pip install -r requirements.txt
```

### 4. Setup environment variables
```bash
cp .env.example .env
```
Edit `.env`:
```
HONEYPOT_API_KEY=your_secret_key
GROQ_API_KEY=your_groq_api_key
```
Get free Groq API key at: [console.groq.com](https://console.groq.com)

### 5. Run the server
```bash
python honeypot_api.py
```
Server starts at `http://localhost:8000`

---

## 📡 API Endpoints

### `POST /honeypot/message`
Send a scammer message to the honeypot agent.

**Headers:**
```
x-api-key: your_secret_key
Content-Type: application/json
```

**Request:**
```json
{
  "sessionId": "session_abc123",
  "message": {
    "text": "Your account is blocked. Share your OTP immediately."
  }
}
```

**Response:**
```json
{
  "status": "success",
  "reply": "Arre, blocked ho gaya? Kya problem hai bhai? Aapka employee ID kya hai?"
}
```

---

### `GET /honeypot/session/<session_id>`
Inspect full conversation + extracted intelligence.

**Headers:** `x-api-key: your_secret_key`

**Response:**
```json
{
  "sessionId": "session_abc123",
  "callbackDone": false,
  "intelligence": {
    "phoneNumbers": ["+919876543210"],
    "upiIds": ["scammer@paytm"],
    "phishingLinks": ["http://fake-bank.com"],
    "emailAddresses": ["fraud@gmail.com"],
    "bankAccounts": [],
    "caseIds": [],
    "policyNumbers": [],
    "orderNumbers": []
  },
  "totalMessages": 10,
  "conversation": [...]
}
```

---

### `GET /health`
Check server status.

```json
{
  "status": "ok",
  "model": "BERT phishing detector loaded",
  "llm": "Llama 3.1 (Groq)",
  "storage": "SQLite persistent"
}
```

---

## 🐳 Docker Deployment

```bash
docker build -t ai-honeypot .
docker run -p 7860:7860 --env-file .env ai-honeypot
```

---

## 🔐 Security Notes

- Never commit `.env` file to GitHub
- Rotate API keys regularly
- Rate limiting is enabled by default (30 req/min per IP)

---

## 📄 License

MIT License — Free to use and modify.

---

*Built with ❤️ by Kartikey Kumar Tripathi*
├── honeypot_sessions.db    # Auto-created SQLite DB
└── model/
    ├── phising_model/
    └── phising_tokenizer/
```
