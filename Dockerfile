FROM python:3.10-slim

WORKDIR /app

RUN apt-get update && apt-get install -y git && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY honeypot_api.py .
COPY model/phising_model ./model/phising_model
COPY model/phising_tokenizer ./model/phising_tokenizer

EXPOSE 7860

CMD ["gunicorn", "-b", "0.0.0.0:7860", "honeypot_api:app", "--timeout", "120"]
