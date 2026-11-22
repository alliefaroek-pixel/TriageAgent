import email
import ipaddress
import re
from email import policy
from bs4 import BeautifulSoup
from static_analyzer import inspect_attachment

URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
# Whole address tokens. A short IPv6 regex can accept a truncated prefix as a different valid address.
IP_CANDIDATE_RE = re.compile(r"[0-9A-Fa-f:.]+")


def _extract_domain(addr: str) -> str:
    match = re.search(r"@([A-Za-z0-9.-]+)", addr or "")
    return match.group(1).lower() if match else ""


def _is_public_ip(candidate: str) -> bool:
    try:
        return ipaddress.ip_address(candidate.strip("[]().")).is_global
    except ValueError:
        return False


def _parse_received_hops(received_headers: list[str]) -> dict:
    # Received headers are top-down (newest first); reverse to trace bottom-up from origin.
    hops = list(reversed(received_headers or []))
    originating_ip = None
    for hop in hops:
        for token in IP_CANDIDATE_RE.findall(hop):
            clean_token = token.strip("[]().")
            if _is_public_ip(clean_token):
                originating_ip = clean_token
                break
        if originating_ip:
            break
    return {"hop_count": len(hops), "earliest_external_ip": originating_ip, "bottom_up_hops": hops}


def _extract_html_links(html_content: str) -> tuple[list[dict], set[str]]:
    soup = BeautifulSoup(html_content, "html.parser")
    link_pairs, urls = [], set()
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if href.startswith(("http://", "https://")):
            urls.add(href)
            visible = a.get_text(" ", strip=True)
            # Flag when visible text looks like a URL pointing somewhere else
            mismatch = visible.startswith(("http://", "https://", "www.")) and (visible.lower() not in href.lower())
            link_pairs.append({"visible_text": visible[:120], "actual_href": href, "spoof_mismatch": mismatch})
    return link_pairs, urls


def parse_eml(raw_bytes: bytes) -> dict:
    msg = email.message_from_bytes(raw_bytes, policy=policy.default)
    plain_parts, html_parts, urls, link_pairs, attachments = [], [], set(), [], []
    has_nested_eml = False

    for part in msg.walk():
        ctype = part.get_content_type()
        disp = part.get_content_disposition()
        fname = part.get_filename()

        if ctype == "message/rfc822":
            has_nested_eml = True
            attachments.append({"type": "nested_eml", "parsed": parse_eml(part.get_payload(0).as_bytes())})
        elif disp == "attachment" or fname:
            data = part.get_payload(decode=True) or b""
            attachments.append(inspect_attachment(fname or "unnamed.bin", data))
        elif ctype == "text/plain":
            text = part.get_content() or ""
            plain_parts.append(text)
            urls.update(URL_RE.findall(text))
        elif ctype == "text/html":
            html = part.get_content() or ""
            html_parts.append(html)
            pairs, found_urls = _extract_html_links(html)
            link_pairs.extend(pairs)
            urls.update(found_urls)
            urls.update(URL_RE.findall(html))

    from_hdr = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")
    return_path = msg.get("Return-Path", "")
    from_dom, reply_dom, ret_dom = _extract_domain(from_hdr), _extract_domain(reply_to), _extract_domain(return_path)

    return {
        "has_nested_eml": has_nested_eml,
        "identity_checks": {
            "From": from_hdr,
            "Reply-To": reply_to,
            "Return-Path": return_path,
            "X-Originating-IP": msg.get("X-Originating-IP", ""),
            "Subject": msg.get("Subject", ""),
            "Date": msg.get("Date", ""),
            "reply_to_mismatch": bool(reply_dom and from_dom and reply_dom != from_dom),
            "return_path_mismatch": bool(ret_dom and from_dom and ret_dom != from_dom),
        },
        "authentication_results": msg.get_all("Authentication-Results", []) + msg.get_all("Received-SPF", []),
        "mail_transaction": _parse_received_hops(msg.get_all("Received", [])),
        "html_link_analysis": link_pairs[:15],
        "extracted_urls": sorted(urls)[:12],
        "body_excerpt": ("\n".join(plain_parts) or BeautifulSoup("\n".join(html_parts), "html.parser").get_text(" ", strip=True))[:4000],
        "attachments": attachments,
    }