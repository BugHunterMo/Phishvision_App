import os
from dotenv import load_dotenv
from google import genai

load_dotenv()
client = genai.Client(api_key=os.getenv("GEMINI_API_KEY", "").strip())

candidates = [
    "gemini-3.8-flash", "gemini-3.7-flash", "gemini-3.6-flash",
    "gemini-3.5-flash", "gemini-3.5-flash-lite", "gemini-3.1-flash-lite",
    "gemini-flash-latest", "gemini-flash-lite-latest", "gemini-2.5-flash-lite",
]

for m in candidates:
    try:
        client.models.generate_content(model=m, contents="Say OK")
        print("OK  ", m, flush=True)
    except Exception as e:
        print("FAIL", m, str(e)[:90], flush=True)

print("DONE", flush=True)