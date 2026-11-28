# Triage Desk

Local SOC phishing triage desk (Streamlit + Gemini + deterministic threat-intel enrichment).

## Run

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # if present; otherwise create .env
streamlit run app.py --server.port 8765 --server.address 127.0.0.1
```

Open http://127.0.0.1:8765

## Secrets

Create a gitignored `.env`. **Never commit keys.**

Required for AI investigation:

- `GEMINI_API_KEY`

Optional enrichment (each degrades cleanly when absent):

- `VT_API_KEY`
- `URLSCAN_API_KEY`
- `CF_API_TOKEN` / `CF_ACCOUNT_ID`
- `ABUSECH_AUTH_KEY`
- `ABUSEIPDB_API_KEY`
- `OTX_API_KEY`
- `PULSEDIVE_API_KEY`
- `WEB_RISK_API_KEY`
- `GREYNOISE_API_KEY`
- `INTERNAL_DOMAINS` (comma-separated)
- `AZURE_KEY_VAULT_URL` (optional hydrate)
- `MS_GRAPH_TENANT_ID` / `MS_GRAPH_CLIENT_ID` / `MS_GRAPH_CLIENT_SECRET` (Defender stub until live build)

## Enrichment

Deterministic enrichment always runs on investigate (keyless/local sources included). Gemini tools remain available for VT/URLScan/Cloudflare. See Project docs `enrichment-phase-*.md`.

Refresh local feeds:

```bash
python scripts/refresh_feeds.py
```

## Tests

```bash
pytest
```
