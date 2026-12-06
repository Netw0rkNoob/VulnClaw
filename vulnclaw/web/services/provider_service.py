"""Provider preset + model-listing service for the Web UI backend.

Powers the Settings page dropdowns: the static list of provider presets
(provider / base URL) and a live "list models" call that reuses the saved
API key server-side (the key is never sent to the browser).
"""

from __future__ import annotations

from vulnclaw.config import model_catalog
from vulnclaw.config.schema import (
    PROVIDER_PRESETS,
    LLMProvider,
    resolve_provider_name,
)
from vulnclaw.config.settings import fetch_provider_models, load_config
from vulnclaw.web.schemas import (
    ProviderModelsRequest,
    ProviderModelsResponse,
    ProviderPresetView,
    ProvidersView,
)


def get_provider_presets() -> ProvidersView:
    """Return the built-in provider presets for the Settings dropdowns."""
    providers = [
        ProviderPresetView(
            id=provider.value,
            label=str(preset.get("label", provider.value)),
            base_url=str(preset.get("base_url", "")),
            default_model=str(preset.get("default_model", "")),
        )
        for provider, preset in PROVIDER_PRESETS.items()
    ]
    return ProvidersView(providers=providers)


def _resolve_base_url(request: ProviderModelsRequest, config_base_url: str) -> str:
    """Pick the base URL to query: request override > provider preset > config."""
    explicit = (request.base_url or "").strip()
    if explicit:
        return explicit
    if request.provider:
        provider_name = resolve_provider_name(request.provider)
        try:
            preset = PROVIDER_PRESETS.get(LLMProvider(provider_name))
        except ValueError:
            preset = None
        if preset and preset.get("base_url"):
            return str(preset["base_url"])
    return config_base_url


def _normalize_base_url(value: str) -> str:
    return value.strip().rstrip("/").lower()


def _matches_saved_credential_scope(
    request: ProviderModelsRequest,
    base_url: str,
    saved_provider: str,
    saved_base_url: str,
) -> bool:
    """Return whether the request targets the saved credential's provider and URL."""
    requested_provider = resolve_provider_name(request.provider or saved_provider)
    requested_base_url = _normalize_base_url(base_url)
    return (
        bool(requested_provider)
        and requested_provider == resolve_provider_name(saved_provider)
        and bool(requested_base_url)
        and requested_base_url == _normalize_base_url(saved_base_url)
    )


def fetch_models(request: ProviderModelsRequest) -> ProviderModelsResponse:
    """List models for a provider/base URL.

    OpenRouter and OpenCode Zen publish public catalogs, so their free/paid
    metadata can be browsed without a saved key.  Other providers keep the
    credential-scoped behavior: the saved key is only sent when the requested
    provider and base URL match the saved configuration.  This prevents
    cross-provider credential disclosure and SSRF-style exfiltration through a
    spoofed base URL.
    """
    config = load_config()
    provider_name = resolve_provider_name(request.provider or config.llm.provider)
    base_url = _resolve_base_url(request, config.llm.base_url)
    api_key = config.llm.primary_key()

    if provider_name in model_catalog.CATALOG_PROVIDERS:
        try:
            catalog = model_catalog.fetch_catalog(provider_name)
        except model_catalog.ModelCatalogError as exc:
            return ProviderModelsResponse(
                base_url=base_url,
                models=[],
                has_api_key=bool(api_key),
                detail=str(exc),
            )
        selected = model_catalog.select_models(catalog, free_only=request.free_only)
        ranked = model_catalog.rank_models(selected)
        if not ranked:
            detail = (
                "No free models matched the live catalog right now."
                if request.free_only
                else "The live catalog returned no models."
            )
        elif request.free_only:
            detail = f"{len(ranked)} free models in the live catalog."
        else:
            detail = f"{len(ranked)} models in the live catalog."
        return ProviderModelsResponse(
            base_url=base_url,
            models=[model.id for model in ranked],
            has_api_key=bool(api_key),
            detail=detail,
        )

    if request.free_only:
        return ProviderModelsResponse(
            base_url=base_url,
            models=[],
            has_api_key=bool(api_key),
            detail=(
                "Free-only filtering is available for OpenRouter and OpenCode Zen only; "
                f"{provider_name} does not publish free/paid model metadata."
            ),
        )

    if not api_key:
        return ProviderModelsResponse(
            base_url=base_url,
            models=[],
            has_api_key=False,
            detail="No API key configured. Save your API key first, then refresh.",
        )

    if not _matches_saved_credential_scope(
        request,
        base_url,
        config.llm.provider,
        config.llm.base_url,
    ):
        return ProviderModelsResponse(
            base_url=base_url,
            models=[],
            has_api_key=True,
            detail=(
                "The requested provider and base URL don't match the saved provider "
                "configuration, so the saved API key won't be sent. Save it first, "
                "then refresh."
            ),
        )

    models = fetch_provider_models(base_url, api_key)
    detail = "" if models else "The provider returned no models (check the base URL / key)."
    return ProviderModelsResponse(
        base_url=base_url,
        models=models,
        has_api_key=True,
        detail=detail,
    )
