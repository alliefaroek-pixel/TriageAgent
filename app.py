import html
import json
import os
import re
from pathlib import Path

import streamlit as st
from google import genai
from google.genai import types

from enrichment.pipeline import enrich_evidence
from enrichment.secrets import bootstrap_env, build_health_report, hydrate_from_key_vault
from intel_tools import cloudflare_intel_lookup, urlscan_lookup, virustotal_lookup
from parser import parse_eml

bootstrap_env()
hydrate_from_key_vault()

ROOT = Path(__file__).resolve().parent
SKILL_PATH = ROOT / "SKILL.md"
SECTION_TITLES = [
    "Verdict",
    "Executive Report and 5W1H",
    "Headers and Delivery Timeline",
    "IOCs and Threat Intel",
    "Enrichment Composite",
    "Attachments and Static Analysis",
    "Defender XDR KQL and Remediation",
]
TAB_TITLES = SECTION_TITLES[1:]

st.set_page_config(page_title="Triage Desk", layout="wide", initial_sidebar_state="expanded")
st.markdown(
    """
    <style>
    :root {
      --ink: #f4f7ff;
      --muted: #b7c3e0;
      --accent: #4cc3ff;
      --glass: rgba(16, 24, 48, 0.55);
      --line: rgba(255, 255, 255, 0.1);
    }
    .stApp {
      background:
        radial-gradient(900px 480px at 15% 0%, rgba(70, 120, 255, 0.35), transparent 50%),
        radial-gradient(800px 520px at 90% 80%, rgba(150, 70, 180, 0.35), transparent 46%),
        linear-gradient(160deg, #1b2a5b 0%, #24315f 42%, #4a2d66 100%);
      color: var(--ink);
    }
    .block-container { padding-top: 1.3rem; max-width: 1180px; }
    header[data-testid="stHeader"] { background: transparent; }
    footer, #MainMenu { visibility: hidden; }
    [data-testid="stSidebar"] {
      background: #171e3f;
      border-right: 1px solid rgba(255, 255, 255, 0.08);
    }
    [data-testid="stToolbar"] { visibility: hidden; height: 0; }
    [data-testid="stSidebar"] > div { background: transparent; }
    .who { display: flex; gap: 0.75rem; align-items: center; margin-bottom: 0.9rem; }
    .avatar {
      width: 46px; height: 46px; border-radius: 50%;
      display: grid; place-items: center; font-weight: 700;
      background: linear-gradient(145deg, #6aa7ff, #7a5cff); color: white;
    }
    .who strong { display: block; }
    .who span, .nav-item span, .kpi span { color: var(--muted); font-size: 0.78rem; }
    .mini { display: grid; grid-template-columns: repeat(3, 1fr); gap: 0.35rem; margin-bottom: 1rem; }
    .mini div { text-align: center; }
    .mini strong { display: block; font-size: 0.95rem; }
    .nav-item {
      border-radius: 10px; padding: 0.62rem 0.75rem; margin-bottom: 0.35rem;
      background: transparent; border: 1px solid transparent;
    }
    .nav-item strong { display: block; font-size: 0.92rem; }
    .nav-item.now { background: rgba(76, 160, 255, 0.28); border-color: rgba(120, 190, 255, 0.45); }
    .nav-item.done { border-color: rgba(255, 255, 255, 0.08); }
    .glass {
      background: var(--glass); border: 1px solid var(--line); border-radius: 16px;
      padding: 0.95rem 1rem; backdrop-filter: blur(10px);
      box-shadow: 0 10px 30px rgba(8, 10, 30, 0.18);
    }
    .kicker { letter-spacing: 0.12em; text-transform: uppercase; color: #9ec9ff; font-size: 0.72rem; margin: 0; }
    .title-row h1 { margin: 0.15rem 0 0.15rem; font-size: 1.7rem; }
    .title-row p { margin: 0; color: var(--muted); }
    .kpis { display: grid; grid-template-columns: repeat(3, 1fr); gap: 0.7rem; margin: 0.9rem 0 1rem; }
    .kpi strong { display: block; font-size: 1.45rem; margin-top: 0.15rem; }
    .section-label { margin: 0.35rem 0 0.45rem; color: #d5e4ff; font-size: 0.95rem; }
    .meter { height: 6px; border-radius: 99px; background: rgba(0, 0, 0, 0.25); margin-top: 0.65rem; overflow: hidden; }
    .meter span { display: block; height: 100%; background: linear-gradient(90deg, #3d8bfd, #7d5cff); }
    [data-testid="stFileUploader"], .stTextArea textarea {
      background: rgba(10, 16, 36, 0.35);
      border: 1px solid var(--line);
      border-radius: 12px;
      color: var(--ink);
    }
    [data-testid="stFileUploader"] { padding: 0.25rem 0.55rem 0.45rem; }
    .stButton > button {
      background: linear-gradient(90deg, #3b8cff, #5b6bff);
      color: white; border: 0; border-radius: 8px; font-weight: 650;
    }
    div[data-testid="stAlert"] {
      background: rgba(16, 24, 48, 0.72);
      border: 1px solid rgba(255, 196, 87, 0.45);
      color: #ffe7bf;
    }
    .verdict-banner { border-radius: 16px; padding: 1rem 1.1rem; margin: 0.2rem 0 0.75rem; }
    .verdict-banner h2 { margin: 0; font-size: 1.35rem; }
    .verdict-malicious { background: rgba(120, 30, 50, 0.55); color: #ffd5df; border: 1px solid #e07a90; }
    .verdict-suspicious { background: rgba(120, 80, 20, 0.5); color: #ffe3b3; border: 1px solid #e0b15a; }
    .verdict-inconclusive { background: rgba(20, 40, 80, 0.55); color: #f4f7ff; border: 1px solid rgba(120, 190, 255, 0.45); }
    div[data-testid="stTabs"] button[aria-selected="true"] { color: #9ec9ff; }
    </style>
    """,
    unsafe_allow_html=True,
)


def load_skill() -> str:
    if not SKILL_PATH.is_file():
        raise FileNotFoundError(f"SKILL.md not found at {SKILL_PATH}")
    return SKILL_PATH.read_text(encoding="utf-8")


def evidence_bytes() -> bytes | None:
    upload = st.session_state.get("eml_upload")
    pasted = (st.session_state.get("eml_paste") or "").strip()
    if upload is not None:
        return upload.getvalue()
    if pasted:
        return pasted.encode("utf-8")
    return None


def split_sections(report: str) -> dict[str, str]:
    sections: dict[str, str] = {}
    for part in re.split(r"(?m)^## ", report):
        title, _, body = part.partition("\n")
        title = title.strip()
        if title in SECTION_TITLES:
            sections[title] = body.strip()
    return sections


def classify_verdict(text: str) -> str:
    if re.search(r"No Known Detections \(Inconclusive\)", text, re.I):
        return "inconclusive"
    if re.search(r"\bMalicious\b", text):
        return "malicious"
    if re.search(r"\bSuspicious\b", text):
        return "suspicious"
    return "inconclusive"


def confidence_label(text: str) -> str:
    match = re.search(r"Confidence:\s*(Low|Medium|High)", text, re.I)
    return match.group(1).title() if match else "Not stated"


def case_standing(has_evidence: bool, has_report: bool) -> tuple[int, str, int]:
    if has_report:
        return 100, "Case closer", 3
    if has_evidence:
        return 40, "Investigator", 2
    return 0, "Analyst", 1


def render_sidebar(points: int, rank: str, stage: int) -> None:
    items = [
        (1, "Load", "Add the message"),
        (2, "Review", "Check the parse"),
        (3, "Report", "Read the clearance"),
    ]
    rows = []
    for index, name, hint in items:
        state = "now" if index == stage else "done" if index < stage else ""
        rows.append(
            f'<div class="nav-item {state}"><strong>{html.escape(name)}</strong><span>{html.escape(hint)}</span></div>'
        )
    st.markdown(
        '<div class="who"><div class="avatar">TD</div><div><strong>Triage Desk</strong>'
        f"<span>{html.escape(rank)}</span></div></div>"
        f'<div class="mini"><div><strong>{points}</strong><span>Points</span></div>'
        f"<div><strong>{stage}/3</strong><span>Step</span></div>"
        '<div><strong>Local</strong><span>Desk</span></div></div>'
        f'{"".join(rows)}',
        unsafe_allow_html=True,
    )


def render_summary(points: int, has_evidence: bool, has_report: bool) -> None:
    mail = "Loaded" if has_evidence else "Waiting"
    report = "Ready" if has_report else "Not run"
    st.markdown(
        '<div class="title-row"><p class="kicker">Home · Dashboard</p><h1>Case summary</h1>'
        "<p>Load a message, review what was parsed, then read the clearance.</p></div>"
        '<div class="kpis">'
        f'<div class="glass kpi"><span>Case points</span><strong>{points}</strong></div>'
        f'<div class="glass kpi"><span>Mail</span><strong>{mail}</strong></div>'
        f'<div class="glass kpi"><span>Report</span><strong>{report}</strong></div>'
        "</div>",
        unsafe_allow_html=True,
    )


def render_banner(verdict_text: str) -> None:
    kind = classify_verdict(verdict_text)
    labels = {
        "malicious": "Malicious",
        "suspicious": "Suspicious",
        "inconclusive": "No Known Detections (Inconclusive)",
    }
    widths = {"Low": 34, "Medium": 66, "High": 100, "Not stated": 12}
    confidence = confidence_label(verdict_text)
    safe_label = html.escape(labels[kind])
    safe_confidence = html.escape(confidence)
    st.markdown(
        f'<div class="verdict-banner verdict-{kind}"><p class="kicker">Clearance</p><h2>{safe_label}</h2>'
        f"<p>Confidence {safe_confidence}</p>"
        f'<div class="meter"><span style="width:{widths.get(confidence, 12)}%"></span></div></div>',
        unsafe_allow_html=True,
    )


def render_section(title: str, body: str, full_report: str) -> None:
    text = body if body else full_report
    if title == "Defender XDR KQL and Remediation":
        blocks = re.findall(r"```kql\s*\n(.*?)```", text, flags=re.I | re.S)
        narrative = re.sub(r"```kql\s*\n.*?```", "", text, flags=re.I | re.S).strip()
        if narrative:
            st.markdown(narrative)
        if not blocks and not body:
            st.markdown(full_report)
            return
        for index, block in enumerate(blocks, start=1):
            st.caption(f"Query {index}")
            st.code(block.strip(), language="kql")
        return
    st.markdown(text or "_No content returned for this section._")


def investigate(raw: bytes, skill: str) -> str:
    evidence = parse_eml(raw)
    # Deterministic always-on enrichment (keyless/local + configured keyed sources)
    bundle = enrich_evidence(evidence)
    st.session_state["enrichment_bundle"] = {
        "markdown": bundle.markdown,
        "risk_label": bundle.case_score.risk_label if bundle.case_score else "Inconclusive",
        "score": bundle.case_score.score if bundle.case_score else 0.0,
        "confidence": bundle.case_score.confidence if bundle.case_score else 0.0,
        "summary": bundle.case_score.summary if bundle.case_score else "",
    }

    enrichment_context = {
        "deterministic_enrichment_markdown": bundle.markdown,
        "composite_risk": st.session_state["enrichment_bundle"],
    }
    client = genai.Client(api_key=os.getenv("GEMINI_API_KEY", "").strip())
    response = client.models.generate_content(
        model="gemini-4-hydrogen",
        contents=(
            f"<UNTRUSTED_EMAIL_DATA>\n{json.dumps(evidence, default=str, indent=2)}\n</UNTRUSTED_EMAIL_DATA>\n"
            f"<DETERMINISTIC_ENRICHMENT>\n{json.dumps(enrichment_context, default=str, indent=2)}\n</DETERMINISTIC_ENRICHMENT>"
        ),
        config=types.GenerateContentConfig(
            system_instruction=skill,
            tools=[virustotal_lookup, urlscan_lookup, cloudflare_intel_lookup],
            thinking_config=types.ThinkingConfig(thinking_level="high"),
            temperature=0.1,
        ),
    )
    narrative = response.text or "No triage report generated."
    # Ensure enrichment section is present for the UI even if the model omits it
    if "## Enrichment Composite" not in narrative and "## Enrichment composite" not in narrative:
        narrative = narrative.rstrip() + "\n\n" + bundle.markdown
    return narrative


def main() -> None:
    with st.sidebar:
        side = st.empty()
    header = st.empty()
    skill = load_skill()
    st.markdown('<p class="section-label">Step 1 · Load the message</p>', unsafe_allow_html=True)
    upload_col, paste_col = st.columns(2, gap="medium")
    with upload_col:
        st.file_uploader("Drop an .eml", type=["eml"], key="eml_upload")
    with paste_col:
        st.text_area("Or paste raw RFC822", height=148, key="eml_paste", placeholder="Paste the full .eml text")
    raw = evidence_bytes()

    if raw:
        st.markdown('<p class="section-label">Step 2 · Review, then investigate</p>', unsafe_allow_html=True)
        evidence = parse_eml(raw)
        identity = evidence.get("identity_checks", {})
        st.caption(
            f"From {identity.get('From') or 'unknown'} · {identity.get('Subject') or '(no subject)'} · "
            f"earliest external IP {evidence.get('mail_transaction', {}).get('earliest_external_ip') or 'none'}"
        )
        if not evidence.get("has_nested_eml"):
            st.warning("No nested .eml was found. This may be a wrapper, not the original reported message.")
        if not evidence.get("authentication_results"):
            st.warning("Authentication headers are missing. SPF, DKIM, and DMARC cannot be treated as a pass.")
        if st.button("Run investigation", type="primary"):
            api_key = os.getenv("GEMINI_API_KEY", "").strip()
            if not api_key:
                st.error("GEMINI_API_KEY is missing. Add it to .env and restart the app.")
            else:
                with st.spinner("Investigating headers, attachments, and threat intel..."):
                    st.session_state["report"] = investigate(raw, skill)

    report = st.session_state.get("report")
    points, rank, stage = case_standing(raw is not None, bool(report))
    with side.container():
        render_sidebar(points, rank, stage)
        with st.expander("Enrichment health", expanded=False):
            health = build_health_report()
            configured = [p["provider"] for p in health.get("providers", []) if p.get("configured")]
            missing_core = [
                name
                for name in ("VT_API_KEY", "URLSCAN_API_KEY", "CF_API_TOKEN", "CF_ACCOUNT_ID")
                if not (health.get("secrets") or {}).get(name, {}).get("configured")
            ]
            st.caption("Configured providers: " + (", ".join(configured) if configured else "keyless/local only"))
            if missing_core:
                st.caption("Optional keys not set: " + ", ".join(missing_core))
            st.caption(
                "Key Vault: "
                + ("URL configured" if health.get("key_vault", {}).get("url_configured") else "not configured")
            )
            enrichment_meta = st.session_state.get("enrichment_bundle") or {}
            if enrichment_meta:
                st.caption(
                    f"Last composite: {enrichment_meta.get('risk_label', '—')} · "
                    f"{enrichment_meta.get('summary', '')}"
                )
    with header.container():
        render_summary(points, raw is not None, bool(report))
    if not report:
        return

    st.markdown('<p class="section-label">Step 3 · Read the report</p>', unsafe_allow_html=True)
    sections = split_sections(report)
    render_banner(sections.get("Verdict", report))
    st.download_button(
        "Download Markdown report",
        data=report,
        file_name="triage-report.md",
        mime="text/markdown",
    )
    tabs = st.tabs([
        "1. Executive Report & 5W1H",
        "2. Headers & Delivery Timeline",
        "3. IOCs & Threat Intel",
        "4. Enrichment Composite",
        "5. Attachments & Static Analysis",
        "6. Defender XDR KQL & Remediation",
    ])
    for tab, title in zip(tabs, TAB_TITLES):
        with tab:
            body = sections.get(title, "")
            if title == "Enrichment Composite" and not body:
                body = (st.session_state.get("enrichment_bundle") or {}).get("markdown") or ""
                # Normalised heading used by the deterministic renderer
                if body and title not in sections:
                    alt = sections.get("Enrichment composite", "")
                    body = body or alt
            render_section(title, body, report)


main()
