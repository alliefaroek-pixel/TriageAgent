"""Secret loading for enrichment (Phase 6 — .env with optional Key Vault)."""

from __future__ import annotations

import os
from functools import lru_cache
from typing import Any

from dotenv import load_dotenv

# Names used by Triage Desk enrichment / investigation
SECRET_NAMES = (
    "GEMINI_API_KEY",
    "VT_API_KEY",
    "URLSCAN_API_KEY",
    "CF_API_TOKEN",
    "CF_ACCOUNT_ID",
    "ABUSECH_AUTH_KEY",
    "ABUSEIPDB_API_KEY",
    "OTX_API_KEY",
    "PULSEDIVE_API_KEY",
    "WEB_RISK_API_KEY",
    "GREYNOISE_API_KEY",
    "INTERNAL_DOMAINS",
    "ANALYST_EMAIL",
    "AZURE_KEY_VAULT_URL",
    "MS_GRAPH_TENANT_ID",
    "MS_GRAPH_CLIENT_ID",
    "MS_GRAPH_CLIENT_SECRET",
)


def bootstrap_env() -> None:
    load_dotenv()


def get_secret(name: str, default: str = "") -> str:
    """Read a secret from process env (populated by .env or Key Vault hydrate)."""
    return os.getenv(name, default).strip()


def secret_status() -> dict[str, dict[str, Any]]:
    """Return configured/present flags without exposing values."""
    out: dict[str, dict[str, Any]] = {}
    for name in SECRET_NAMES:
        value = get_secret(name)
        out[name] = {
            "configured": bool(value),
            "length": len(value) if value else 0,
        }
    return out


def hydrate_from_key_vault(vault_url: str | None = None) -> dict[str, str]:
    """
    Optionally load secrets from Azure Key Vault into os.environ.

    Returns a map of secret_name -> "loaded"|"missing"|"skipped"|"error"
    without secret values. Requires azure-identity + azure-keyvault-secrets
    when vault URL is set; otherwise skips cleanly.
    """
    url = (vault_url or get_secret("AZURE_KEY_VAULT_URL")).rstrip("/")
    report: dict[str, str] = {}
    if not url:
        return {name: "skipped" for name in SECRET_NAMES if name != "AZURE_KEY_VAULT_URL"}

    try:
        from azure.identity import DefaultAzureCredential
        from azure.keyvault.secrets import SecretClient
    except ImportError:
        return {name: "error" for name in SECRET_NAMES if name != "AZURE_KEY_VAULT_URL"}

    try:
        client = SecretClient(vault_url=url, credential=DefaultAzureCredential())
    except Exception:
        return {name: "error" for name in SECRET_NAMES if name != "AZURE_KEY_VAULT_URL"}

    for name in SECRET_NAMES:
        if name == "AZURE_KEY_VAULT_URL":
            continue
        # Key Vault secret names often use hyphen form
        kv_name = name.replace("_", "-").lower()
        try:
            secret = client.get_secret(kv_name)
            if secret.value:
                os.environ[name] = secret.value
                report[name] = "loaded"
            else:
                report[name] = "missing"
        except Exception:
            report[name] = "missing"
    return report


@lru_cache(maxsize=1)
def provider_health_snapshot() -> dict[str, Any]:
    """Cached snapshot helper — call clear_health_cache() after rotation."""
    return build_health_report()


def clear_health_cache() -> None:
    provider_health_snapshot.cache_clear()


def build_health_report() -> dict[str, Any]:
    from enrichment.pipeline import configured_providers

    bootstrap_env()
    providers = []
    for adapter in configured_providers():
        providers.append(
            {
                "provider": adapter.name,
                "configured": adapter.is_configured(),
                "supported_types": list(adapter.supported_types()),
            }
        )
    return {
        "secrets": secret_status(),
        "providers": providers,
        "key_vault": {
            "url_configured": bool(get_secret("AZURE_KEY_VAULT_URL")),
        },
    }
