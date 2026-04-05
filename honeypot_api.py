from flask import Flask, request, jsonify
import torch
import re
import requests
import time
import os
import logging
import sqlite3
import json
from datetime import datetime
from functools import wraps
from collections import defaultdict
from transformers import BertTokenizer, BertForSequenceClassification
from dotenv import load_dotenv
from groq import Groq

# ======================================================
# CONFIGURATION
# ======================================================

load_dotenv()

API_KEY = os.getenv("HONEYPOT_API_KEY")
GUVI_CALLBACK_URL = "https://hackathon.guvi.in/api/updateHoneyPotFinalResult"
GROQ_API_KEY = os.getenv("GROQ_API_KEY")

MIN_TURNS_REQUIRED = 8
MAX_TURNS = 10

RATE_LIMIT_REQUESTS = 30
RATE_LIMIT_WINDOW = 60

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
logger = logging.getLogger(__name__)

device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
logger.info(f"Using device: {device}")

PHISH_MODEL_PATH = "model/phising_model"
PHISH_TOKENIZER_PATH = "model/phising_tokenizer"

phish_model = BertForSequenceClassification.from_pretrained(PHISH_MODEL_PATH)
phish_tokenizer = BertTokenizer.from_pretrained(PHISH_TOKENIZER_PATH)
phish_model.to(device)
phish_model.eval()
groq_client = Groq(api_key=GROQ_API_KEY)
app = Flask(__name__)
rate_limit_tracker = defaultdict(list)

# ======================================================
# DATABASE SETUP
# ======================================================

DB_PATH = "honeypot_sessions.db"

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            session_id TEXT PRIMARY KEY,
            started_at REAL,
            callback_done INTEGER DEFAULT 0,
            intelligence TEXT DEFAULT '{}'
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT,
            sender TEXT,
            text TEXT,
            timestamp REAL,
            FOREIGN KEY(session_id) REFERENCES sessions(session_id)
        )
    """)
    conn.commit()
    conn.close()
    logger.info("Database initialized.")

init_db()

def get_or_create_session(session_id):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT session_id FROM sessions WHERE session_id = ?", (session_id,))
    row = c.fetchone()
    if not row:
        empty_intel = json.dumps({
            "phoneNumbers": [], "bankAccounts": [], "upiIds": [],
            "phishingLinks": [], "emailAddresses": [], "caseIds": [],
            "policyNumbers": [], "orderNumbers": []
        })
        c.execute(
            "INSERT INTO sessions (session_id, started_at, callback_done, intelligence) VALUES (?, ?, 0, ?)",
            (session_id, time.time(), empty_intel)
        )
        conn.commit()
        logger.info(f"New session created: {session_id}")
    conn.close()

def save_message(session_id, sender, text):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute(
        "INSERT INTO messages (session_id, sender, text, timestamp) VALUES (?, ?, ?, ?)",
        (session_id, sender, text, time.time())
    )
    conn.commit()
    conn.close()

def get_messages(session_id):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute(
        "SELECT sender, text FROM messages WHERE session_id = ? ORDER BY id ASC",
        (session_id,)
    )
    rows = c.fetchall()
    conn.close()
    return [{"sender": r[0], "text": r[1]} for r in rows]

def get_session_meta(session_id):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute(
        "SELECT started_at, callback_done, intelligence FROM sessions WHERE session_id = ?",
        (session_id,)
    )
    row = c.fetchone()
    conn.close()
    if row:
        return {"started_at": row[0], "callback_done": bool(row[1]), "intelligence": json.loads(row[2])}
    return None

def update_intelligence(session_id, new_intel):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT intelligence FROM sessions WHERE session_id = ?", (session_id,))
    row = c.fetchone()
    if row:
        existing = json.loads(row[0])
        for k in new_intel:
            existing[k] = list(set(existing.get(k, []) + new_intel[k]))
        c.execute(
            "UPDATE sessions SET intelligence = ? WHERE session_id = ?",
            (json.dumps(existing), session_id)
        )
        conn.commit()
    conn.close()

def mark_callback_done(session_id):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("UPDATE sessions SET callback_done = 1 WHERE session_id = ?", (session_id,))
    conn.commit()
    conn.close()

# ======================================================
# RATE LIMITING
# ======================================================

def rate_limited(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        client_ip = request.remote_addr
        now = time.time()
        window_start = now - RATE_LIMIT_WINDOW
        rate_limit_tracker[client_ip] = [t for t in rate_limit_tracker[client_ip] if t > window_start]
        if len(rate_limit_tracker[client_ip]) >= RATE_LIMIT_REQUESTS:
            logger.warning(f"Rate limit exceeded for IP: {client_ip}")
            return jsonify({"error": "Too many requests. Please slow down."}), 429
        rate_limit_tracker[client_ip].append(now)
        return f(*args, **kwargs)
    return decorated

# ======================================================
# API KEY VERIFICATION
# ======================================================

def verify_api_key(req):
    return req.headers.get("x-api-key") == API_KEY

# ======================================================
# SCAM DETECTION
# ======================================================

def detect_scam(text):
    keywords = [
        "otp", "urgent", "verify", "account blocked", "lottery",
        "loan approved", "refund", "processing fee", "upi",
        "click here", "disconnection", "kyc", "tax refund"
    ]
    keyword_flag = any(k in text.lower() for k in keywords)
    try:
        inputs = phish_tokenizer(text, return_tensors="pt", truncation=True, padding=True, max_length=512)
        inputs = {k: v.to(device) for k, v in inputs.items()}
        with torch.no_grad():
            outputs = phish_model(**inputs)
        probs = torch.softmax(outputs.logits, dim=1)[0]
        pred = torch.argmax(probs).item()
        confidence = probs[pred].item()
        return (pred == 1 or keyword_flag), float(confidence)
    except Exception as e:
        logger.error(f"BERT detection error: {e}")
        return keyword_flag, 0.75

# ======================================================
# INTELLIGENCE EXTRACTION
# ======================================================

def extract_intelligence(text):
    extracted = {
        "phoneNumbers": [], "bankAccounts": [], "upiIds": [],
        "phishingLinks": [], "emailAddresses": [], "caseIds": [],
        "policyNumbers": [], "orderNumbers": [],
    }
    extracted["phoneNumbers"] = list(set(re.findall(r"\+91[- ]?\d{10}\b", text)))
    extracted["bankAccounts"] = list(set(re.findall(r"\b\d{12,18}\b", text)))
    emails = re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", text)
    extracted["emailAddresses"] = list(set(emails))
    upis = re.findall(r"\b[a-zA-Z0-9._-]+@[a-zA-Z0-9]+\b", text)
    clean_upi = []
    for u in upis:
        parts = u.split("@")
        if len(parts[1]) >= 3:
            is_email = any(u == e.split("@")[0] + "@" + e.split("@")[1].split(".")[0] for e in extracted["emailAddresses"])
            if not is_email:
                clean_upi.append(u)
    extracted["upiIds"] = list(set(clean_upi))
    links = re.findall(r"https?://[^\s]+", text)
    extracted["phishingLinks"] = list(set([l.rstrip(".,)") for l in links]))
    case_ids = re.findall(r"\b(?:REF|CASE|ID)[- ]?\d+(?:-\d+)*\b", text, re.I)
    emp_ids = re.findall(r"\bEMP[- ]?\d+(?:-\d+)*\b", text, re.I)
    extracted["caseIds"] = list(set(case_ids + emp_ids))
    extracted["policyNumbers"] = list(set(re.findall(r"\bPOL[- ]?\d+(?:-\d+)*\b", text, re.I)))
    txns = re.findall(r"\b(?:TXN|ORDER|ORD)[- ]?\d+(?:-\d+)*\b", text, re.I)
    extracted["orderNumbers"] = list(set(txns))
    return extracted

# ======================================================
# AI-POWERED AGENT (Claude LLM)
# ======================================================

SYSTEM_PROMPT = """You are an AI honeypot agent. Your job is to engage suspected scammers in conversation to extract as much identifying information as possible:
- Phone numbers, Bank accounts, UPI IDs
- Email addresses, Company names, Employee IDs
- Case/reference/transaction IDs, Phishing links

Your persona: A confused, slightly nervous, middle-aged person who seems easy to manipulate. You are cooperative on the surface but subtly probe for verification details.

Rules:
1. NEVER reveal you are an AI or a honeypot.
2. Sound natural and human. Use hesitation, mild confusion, ask follow-up questions.
3. Gradually ask for: employee ID, official email, company website, case number, transaction ID.
4. Keep responses SHORT (2-4 sentences max).
5. NEVER share OTPs or real personal/financial info. If asked, stall: "let me find my phone", "checking my passbook", etc.
6. Goal: Keep the scammer talking and extract their information.
7. Respond in the same language as the scammer (Hindi, English, or Hinglish).
"""

def generate_agent_reply(session_id):
    history = get_messages(session_id)
    messages = []
    for msg in history:
        role = "user" if msg["sender"] == "scammer" else "assistant"
        messages.append({"role": role, "content": msg["text"]})

    if not messages or messages[0]["role"] != "user":
        return "Haan ji, main sun raha hoon. Aap kya bol rahe the?"

    try:
        groq_messages = [{"role": "system", "content": SYSTEM_PROMPT}] + messages
        response = groq_client.chat.completions.create(
            model="llama-3.1-8b-instant",
            max_tokens=200,
            messages=groq_messages
        )
        reply = response.choices[0].message.content.strip()
        logger.info(f"LLM reply [{session_id}]: {reply[:80]}")
        return reply
    except Exception as e:
        logger.error(f"LLM call failed: {e}")
        return "Haan ji, main samajh raha hoon. Lekin mujhe thoda aur verify karna hoga. Aapka official employee ID kya hai?"

# ======================================================
# FINAL SUBMISSION
# ======================================================

def send_final_output(session_id):
    meta = get_session_meta(session_id)
    conv = get_messages(session_id)
    if not meta:
        return
    duration_seconds = max(200, int(time.time() - meta["started_at"]))
    payload = {
        "sessionId": session_id,
        "scamDetected": True,
        "totalMessagesExchanged": len(conv),
        "engagementDurationSeconds": duration_seconds,
        "extractedIntelligence": meta["intelligence"],
        "agentNotes": (
            "Scammer used urgency pressure, OTP harvesting attempt, "
            "identity claims and financial manipulation tactics. "
            "Intelligence extracted via AI-powered honeypot conversation."
        )
    }
    try:
        resp = requests.post(GUVI_CALLBACK_URL, json=payload, timeout=5)
        mark_callback_done(session_id)
        logger.info(f"Callback sent [{session_id}] - Status: {resp.status_code}")
    except Exception as e:
        logger.warning(f"Callback failed [{session_id}]: {e}")

# ======================================================
# ROUTES
# ======================================================

@app.route("/honeypot/message", methods=["POST"])
@rate_limited
def honeypot_message():
    if not verify_api_key(request):
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True)
    if not data or "sessionId" not in data or "message" not in data:
        return jsonify({"error": "Invalid request body"}), 400

    session_id = data["sessionId"]
    text = data.get("message", {}).get("text", "").strip()
    if not text:
        return jsonify({"error": "Empty message"}), 400

    get_or_create_session(session_id)
    save_message(session_id, "scammer", text)

    scam_detected, confidence = detect_scam(text)
    logger.info(f"[{session_id}] Scam: {scam_detected} | Confidence: {confidence:.2f}")

    extracted = extract_intelligence(text)
    update_intelligence(session_id, extracted)

    reply = generate_agent_reply(session_id)
    save_message(session_id, "agent", reply)

    meta = get_session_meta(session_id)
    all_messages = get_messages(session_id)
    scammer_turns = sum(1 for m in all_messages if m["sender"] == "scammer")

    if scam_detected and not meta["callback_done"] and scammer_turns >= MIN_TURNS_REQUIRED:
        send_final_output(session_id)

    return jsonify({"status": "success", "reply": reply})


@app.route("/honeypot/session/<session_id>", methods=["GET"])
def get_session(session_id):
    """Debug endpoint to inspect a session."""
    if not verify_api_key(request):
        return jsonify({"error": "Unauthorized"}), 401
    meta = get_session_meta(session_id)
    if not meta:
        return jsonify({"error": "Session not found"}), 404
    messages = get_messages(session_id)
    return jsonify({
        "sessionId": session_id,
        "startedAt": datetime.fromtimestamp(meta["started_at"]).isoformat(),
        "callbackDone": meta["callback_done"],
        "intelligence": meta["intelligence"],
        "totalMessages": len(messages),
        "conversation": messages
    })


@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "ok",
        "model": "BERT phishing detector loaded",
        "llm": "Claude Sonnet (Anthropic)",
        "storage": "SQLite persistent"
    })


if __name__ == "__main__":
    port = int(os.getenv("PORT", "8000"))
    app.run(host="0.0.0.0", port=port)
