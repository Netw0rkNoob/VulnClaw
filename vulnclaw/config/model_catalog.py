"""Live model catalogs for providers that publish model metadata.

OpenRouter and OpenCode Zen both expose a public ``/models`` endpoint with
pricing and capability metadata.  VulnClaw drives everything through tool
calls, so the catalog keeps the fields needed to pick a usable model:
identifier, display name, context window, tool support, and whether both
input and output are free.

The module is deliberately independent of ``settings`` so the CLI, Web UI and
TUI can share it without creating an import cycle.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx

from vulnclaw.config.schema import resolve_provider_name

OPENROUTER_PROVIDER = "openrouter"
OPENCODE_PROVIDER = "opencode"
CATALOG_PROVIDERS = frozenset({OPENROUTER_PROVIDER, OPENCODE_PROVIDER})

OPENROUTER_CATALOG_URL = "https://openrouter.ai/api/v1/models"
OPENCODE_CATALOG_URL = "https://opencode.ai/inference/v1/models"

# OpenRouter's auto-router always points at an available free model.  Prefer
# it as the default free recommendation when the catalog still offers it.
OPENROUTER_FREE_ROUTER = "openrouter/free"


class ModelCatalogError(RuntimeError):
    """Raised when a live model catalog cannot be loaded or filtered."""


@dataclass(frozen=True)
class CatalogModel:
    """One model entry normalized across provider catalogs."""

    id: str
    name: str
    provider: str
    context_length: int = 0
    supports_tools: bool = False
    is_free: bool = False
    # USD per 1M tokens.  ``None`` means the provider did not report a price.
    input_price: float | None = None
    output_price: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "provider": self.provider,
            "context_length": self.context_length,
            "supports_tools": self.supports_tools,
            "is_free": self.is_free,
            "input_price": self.input_price,
            "output_price": self.output_price,
        }


def normalize_provider_name(name: str | None) -> str:
    """Return the canonical provider name for *name* (alias-aware)."""
    return resolve_provider_name(name)


def _number(value: Any) -> float | None:
    """Coerce a provider price to ``float`` without treating ``-1`` as zero."""
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _positive_int(value: Any) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return 0
    return parsed if parsed > 0 else 0


def _data_list(payload: Any) -> list[Any]:
    if isinstance(payload, dict):
        data = payload.get("data")
        if isinstance(data, list):
            return data
        return []
    if isinstance(payload, list):
        return payload
    return []


def parse_openrouter_models(payload: Any) -> list[CatalogModel]:
    """Parse an OpenRouter ``/api/v1/models`` response.

    Free means both prompt and completion prices are exactly zero.  Negative
    prices (used for variable-priced auto routers) are not free.  Image/audio
    only entries are skipped because VulnClaw needs a text chat model.
    """
    models: list[CatalogModel] = []
    for item in _data_list(payload):
        if not isinstance(item, dict):
            continue
        model_id = str(item.get("id") or "").strip()
        if not model_id:
            continue

        architecture = item.get("architecture") or {}
        output_modalities = architecture.get("output_modalities")
        if isinstance(output_modalities, list) and "text" not in output_modalities:
            continue

        pricing = item.get("pricing") or {}
        prompt_price = _number(pricing.get("prompt"))
        completion_price = _number(pricing.get("completion"))
        is_free = prompt_price == 0.0 and completion_price == 0.0

        supported = item.get("supported_parameters")
        supports_tools = isinstance(supported, list) and "tools" in supported

        top_provider = item.get("top_provider") or {}
        context_length = _positive_int(item.get("context_length")) or _positive_int(
            top_provider.get("context_length")
        )

        models.append(
            CatalogModel(
                id=model_id,
                name=str(item.get("name") or model_id),
                provider=OPENROUTER_PROVIDER,
                context_length=context_length,
                supports_tools=supports_tools,
                is_free=is_free,
                input_price=prompt_price * 1_000_000 if prompt_price is not None else None,
                output_price=completion_price * 1_000_000
                if completion_price is not None
                else None,
            )
        )
    return models


def parse_opencode_models(payload: Any) -> list[CatalogModel]:
    """Parse an OpenCode Zen ``/inference/v1/models`` response.

    The endpoint reports prices per 1M tokens and includes embedding, image and
    other non-chat entries, so only ``type == "chat"`` models are kept.
    """
    models: list[CatalogModel] = []
    for item in _data_list(payload):
        if not isinstance(item, dict):
            continue
        model_id = str(item.get("id") or "").strip()
        if not model_id:
            continue
        model_type = str(item.get("type") or "chat").strip().lower()
        if model_type != "chat":
            continue

        cost = (item.get("cost") or {}).get("text") or {}
        input_price = _number((cost.get("input") or {}).get("price"))
        output_price = _number((cost.get("output") or {}).get("price"))
        is_free = input_price == 0.0 and output_price == 0.0

        capabilities = item.get("capabilities") or {}
        tools = capabilities.get("tools") or {}
        if isinstance(tools, dict):
            supports_tools = bool(tools.get("supported"))
        else:
            supports_tools = bool(tools)

        limit = item.get("limit") or {}
        context_length = _positive_int(limit.get("context"))

        models.append(
            CatalogModel(
                id=model_id,
                name=str(item.get("name") or model_id),
                provider=OPENCODE_PROVIDER,
                context_length=context_length,
                supports_tools=supports_tools,
                is_free=is_free,
                input_price=input_price,
                output_price=output_price,
            )
        )
    return models


def _fetch_json(url: str, timeout: float) -> Any:
    headers = {
        "Accept": "application/json",
        "User-Agent": "VulnClaw-model-catalog",
    }
    try:
        response = httpx.get(url, headers=headers, timeout=timeout, follow_redirects=True)
        response.raise_for_status()
        return response.json()
    except httpx.HTTPError as exc:
        raise ModelCatalogError(f"Could not load model catalog from {url}: {exc}") from exc
    except ValueError as exc:
        raise ModelCatalogError(f"Model catalog at {url} returned invalid JSON") from exc


def fetch_catalog(provider: str, timeout: float = 15.0) -> list[CatalogModel]:
    """Fetch and parse the live catalog for a catalog-capable provider."""
    canonical = normalize_provider_name(provider)
    if canonical == OPENROUTER_PROVIDER:
        return parse_openrouter_models(_fetch_json(OPENROUTER_CATALOG_URL, timeout))
    if canonical == OPENCODE_PROVIDER:
        return parse_opencode_models(_fetch_json(OPENCODE_CATALOG_URL, timeout))
    raise ModelCatalogError(
        f"{provider!r} has no public free/paid model catalog; "
        "free filtering is available for OpenRouter and OpenCode Zen only."
    )


def select_models(
    models: list[CatalogModel],
    *,
    free_only: bool = False,
    tools_only: bool = False,
) -> list[CatalogModel]:
    """Filter *models* by price and tool support."""
    selected = models
    if free_only:
        selected = [model for model in selected if model.is_free]
    if tools_only:
        selected = [model for model in selected if model.supports_tools]
    return selected


def rank_models(models: list[CatalogModel]) -> list[CatalogModel]:
    """Sort for display: free first, tool-capable first, then largest context."""
    return sorted(
        models,
        key=lambda model: (
            not model.is_free,
            not model.supports_tools,
            -model.context_length,
            model.id.lower(),
        ),
    )


def recommend_free_model(models: list[CatalogModel]) -> CatalogModel | None:
    """Pick a sensible free, tool-capable default from a catalog."""
    free_tool_models = [
        model for model in models if model.is_free and model.supports_tools
    ]
    if not free_tool_models:
        return None
    for model in free_tool_models:
        if model.id == OPENROUTER_FREE_ROUTER:
            return model
    return max(free_tool_models, key=lambda model: (model.context_length, model.id))


def match_models(models: list[CatalogModel], query: str) -> list[CatalogModel]:
    """Return catalog entries matching *query* by exact id, suffix or substring."""
    needle = (query or "").strip().lower()
    if not needle:
        return []
    exact = [model for model in models if model.id.lower() == needle]
    if exact:
        return exact
    suffix = [
        model
        for model in models
        if model.id.lower().endswith(f"/{needle}") or model.id.lower().endswith(f":{needle}")
    ]
    if suffix:
        return suffix
    return [model for model in models if needle in model.id.lower()]


def format_context(tokens: int) -> str:
    """Render a context window compactly (``1.0M``, ``262K``)."""
    if tokens >= 1_000_000:
        return f"{tokens / 1_000_000:.1f}M"
    if tokens >= 1_000:
        return f"{tokens // 1_000}K"
    return str(tokens)


def format_price(model: CatalogModel) -> str:
    """Render a model's input/output price per 1M tokens."""
    if model.is_free:
        return "free"
    if model.input_price is None and model.output_price is None:
        return "?"
    input_label = "?" if model.input_price is None else f"${model.input_price:g}"
    output_label = "?" if model.output_price is None else f"${model.output_price:g}"
    return f"{input_label}/{output_label}"
