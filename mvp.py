import json
import os
import sys
from pathlib import Path

from dotenv import load_dotenv
from google import genai
from google.genai import types

from intel_tools import cloudflare_intel_lookup, urlscan_lookup, virustotal_lookup
from parser import parse_eml

load_dotenv()

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
SYSTEM_PROMPT = (Path(__file__).resolve().parent / "SKILL.md").read_text(encoding="utf-8")


def main():
    if not GEMINI_API_KEY:
        sys.exit("Error: GEMINI_API_KEY is missing in your .env file.")
    if len(sys.argv) < 2 or not Path(sys.argv[1]).is_file():
        sys.exit("Usage: python mvp.py path/to/sample.eml")

    evidence = parse_eml(Path(sys.argv[1]).read_bytes())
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
    print("\n" + "=" * 72 + "\n" + (response.text or "No report generated."))


if __name__ == "__main__":
    main()