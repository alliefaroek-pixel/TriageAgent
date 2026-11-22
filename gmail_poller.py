import base64
import json
import os
import time
from email.message import EmailMessage
from email.utils import parseaddr
from pathlib import Path

from dotenv import load_dotenv
from google import genai
from google.auth.transport.requests import Request
from google.genai import types
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build

from intel_tools import cloudflare_intel_lookup, urlscan_lookup, virustotal_lookup
from mvp import SYSTEM_PROMPT
from parser import parse_eml

load_dotenv()

SCOPES = [
    "https://www.googleapis.com/auth/gmail.modify",
    "https://www.googleapis.com/auth/gmail.send",
]
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
ANALYST_EMAIL = os.getenv("ANALYST_EMAIL", "").strip().lower()
POLL_SECONDS = 10


def get_gmail_service():
    creds = None
    if Path("token.json").exists():
        creds = Credentials.from_authorized_user_file("token.json", SCOPES)
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            if not Path("credentials.json").exists():
                raise FileNotFoundError("credentials.json not found in project root.")
            flow = InstalledAppFlow.from_client_secrets_file("credentials.json", SCOPES)
            creds = flow.run_local_server(port=0)
        Path("token.json").write_text(creds.to_json(), encoding="utf-8")
    return build("gmail", "v1", credentials=creds)


def analyze_raw_email(raw_bytes: bytes) -> str:
    evidence = parse_eml(raw_bytes)
    client = genai.Client(api_key=GEMINI_API_KEY)
    response = client.models.generate_content(
        model="gemini-4-hydrogen",
        contents=f"<UNTRUSTED_EMAIL_DATA>\n{json.dumps(evidence, indent=2)}\n</UNTRUSTED_EMAIL_DATA>",
        config=types.GenerateContentConfig(
            system_instruction=SYSTEM_PROMPT,
            tools=[virustotal_lookup, urlscan_lookup, cloudflare_intel_lookup],
            thinking_config=types.ThinkingConfig(thinking_level="high"),
            temperature=0.1,
        ),
    )
    return response.text or "No triage report generated."


def send_threaded_reply(service, thread_id: str, orig_subject: str, orig_msg_id: str, report_body: str):
    reply = EmailMessage()
    reply["To"] = ANALYST_EMAIL
    subject = orig_subject if orig_subject.lower().startswith("re:") else f"Re: {orig_subject}"
    if "[SECURITY TRIAGE REPORT]" not in subject:
        subject = f"[SECURITY TRIAGE REPORT] {subject}"
    reply["Subject"] = subject
    if orig_msg_id:
        reply["In-Reply-To"] = orig_msg_id
        reply["References"] = orig_msg_id
    reply.set_content(report_body)

    raw_encoded = base64.urlsafe_b64encode(reply.as_bytes()).decode("ascii")
    service.users().messages().send(
        userId="me",
        body={"raw": raw_encoded, "threadId": thread_id},
    ).execute()


def process_unread_messages(service):
    query = f"is:unread from:{ANALYST_EMAIL}"
    resp = service.users().messages().list(userId="me", q=query, maxResults=5).execute()
    messages = resp.get("messages", [])
    if not messages:
        return

    for item in messages:
        msg_id = item["id"]
        full = service.users().messages().get(userId="me", id=msg_id, format="raw").execute()
        thread_id = full.get("threadId", "")
        raw_bytes = base64.urlsafe_b64decode(full["raw"].encode("ascii"))

        # Mark read immediately to prevent duplicate processing
        service.users().messages().modify(
            userId="me",
            id=msg_id,
            body={"removeLabelIds": ["UNREAD"]},
        ).execute()

        parsed_preview = parse_eml(raw_bytes)
        headers = parsed_preview.get("identity_checks", {})
        _, sender_addr = parseaddr(headers.get("From", ""))
        subject = headers.get("Subject", "(No Subject)")

        if sender_addr.lower() != ANALYST_EMAIL:
            print(f"[SKIP] Unauthorized sender: {sender_addr}")
            continue
        if "[SECURITY TRIAGE REPORT]" in subject:
            print(f"[SKIP] Loop guard triggered on subject: {subject}")
            continue

        print(f"[TRIAGE] Investigating '{subject}' (ID: {msg_id})...")
        report = analyze_raw_email(raw_bytes)
        orig_msg_id = ""
        for line in raw_bytes.splitlines():
            if line.lower().startswith(b"message-id:"):
                orig_msg_id = line.split(b":", 1)[1].decode("utf-8", errors="ignore").strip()
                break

        send_threaded_reply(service, thread_id, subject, orig_msg_id, report)
        print(f"[SENT] Triage report replied to {ANALYST_EMAIL} on thread {thread_id}.")


def main():
    if not GEMINI_API_KEY or not ANALYST_EMAIL:
        raise SystemExit("Error: GEMINI_API_KEY and ANALYST_EMAIL must be set in .env")
    service = get_gmail_service()
    print(f"Gmail Triage Poller active. Watching for unread emails from {ANALYST_EMAIL} every {POLL_SECONDS}s...")
    while True:
        try:
            process_unread_messages(service)
        except Exception as exc:
            print(f"[ERROR] Polling cycle failed: {exc}")
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()