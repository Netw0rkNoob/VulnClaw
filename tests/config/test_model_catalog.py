"""Tests for provider model catalogs (OpenRouter / OpenCode Zen)."""

import pytest

from vulnclaw.config import model_catalog

OPENROUTER_PAYLOAD = {
    "data": [
        {
            "id": "vendor/paid",
            "name": "Vendor Paid",
            "context_length": 128000,
            "pricing": {"prompt": "0.000001", "completion": "0.000002"},
            "supported_parameters": ["tools", "temperature"],
            "architecture": {"output_modalities": ["text"]},
        },
        {
            "id": "vendor/free",
            "name": "Vendor Free",
            "context_length": 262144,
            "pricing": {"prompt": "0", "completion": "0"},
            "supported_parameters": ["tools", "temperature"],
            "architecture": {"output_modalities": ["text"]},
        },
        {
            "id": "vendor/free-no-tools",
            "name": "Free No Tools",
            "context_length": 100000,
            "pricing": {"prompt": "0", "completion": "0"},
            "supported_parameters": ["temperature"],
            "architecture": {"output_modalities": ["text"]},
        },
        {
            "id": "openrouter/free",
            "name": "Auto Free",
            "context_length": 200000,
            "pricing": {"prompt": "0", "completion": "0"},
            "supported_parameters": ["tools"],
            "architecture": {"output_modalities": ["text"]},
        },
        {
            "id": "vendor/image-only",
            "name": "Image Only",
            "context_length": 1000,
            "pricing": {"prompt": "0", "completion": "0"},
            "supported_parameters": ["tools"],
            "architecture": {"output_modalities": ["image"]},
        },
        {
            "id": "vendor/variable",
            "name": "Variable Price",
            "context_length": 2000,
            "pricing": {"prompt": "-1", "completion": "-1"},
            "supported_parameters": ["tools"],
            "architecture": {"output_modalities": ["text"]},
        },
    ]
}

OPENCODE_PAYLOAD = {
    "object": "list",
    "data": [
        {
            "id": "free-chat",
            "name": "Free Chat",
            "type": "chat",
            "capabilities": {"tools": {"supported": True}},
            "limit": {"context": 200000},
            "cost": {"text": {"input": {"price": 0}, "output": {"price": 0}}},
        },
        {
            "id": "paid-chat",
            "name": "Paid Chat",
            "type": "chat",
            "capabilities": {"tools": {"supported": True}},
            "limit": {"context": 1000000},
            "cost": {"text": {"input": {"price": 1.5}, "output": {"price": 6}}},
        },
        {
            "id": "embedding-model",
            "name": "Embedding",
            "type": "embedding",
            "capabilities": {},
            "limit": {"context": 8192},
            "cost": {"text": {"input": {"price": 0}, "output": {"price": 0}}},
        },
        {
            "id": "free-no-tools",
            "name": "Free No Tools",
            "type": "chat",
            "capabilities": {"tools": {"supported": False}},
            "limit": {"context": 8000},
            "cost": {"text": {"input": {"price": 0}, "output": {"price": 0}}},
        },
    ]
}


def test_parse_openrouter_models_normalizes_prices_and_capabilities():
    models = {model.id: model for model in model_catalog.parse_openrouter_models(OPENROUTER_PAYLOAD)}

    assert "vendor/image-only" not in models
    assert models["vendor/free"].is_free is True
    assert models["vendor/free"].supports_tools is True
    assert models["vendor/free"].context_length == 262144

    paid = models["vendor/paid"]
    assert paid.is_free is False
    assert paid.input_price == pytest.approx(1.0)
    assert paid.output_price == pytest.approx(2.0)

    # Negative prices are variable, not free.
    assert models["vendor/variable"].is_free is False


def test_select_models_filters_free_and_tools():
    models = model_catalog.parse_openrouter_models(OPENROUTER_PAYLOAD)

    free_ids = {model.id for model in model_catalog.select_models(models, free_only=True)}
    assert free_ids == {
        "vendor/free",
        "vendor/free-no-tools",
        "openrouter/free",
    }

    free_tool_ids = {
        model.id
        for model in model_catalog.select_models(models, free_only=True, tools_only=True)
    }
    assert free_tool_ids == {"vendor/free", "openrouter/free"}


def test_recommend_free_model_prefers_openrouter_router():
    models = model_catalog.parse_openrouter_models(OPENROUTER_PAYLOAD)

    assert model_catalog.recommend_free_model(models).id == "openrouter/free"


def test_recommend_free_model_returns_none_without_tool_capable_free_model():
    models = [
        model_catalog.CatalogModel(
            id="paid",
            name="Paid",
            provider="openrouter",
            supports_tools=True,
            is_free=False,
        )
    ]

    assert model_catalog.recommend_free_model(models) is None


def test_parse_opencode_models_keeps_chat_models_only():
    models = {model.id: model for model in model_catalog.parse_opencode_models(OPENCODE_PAYLOAD)}

    assert "embedding-model" not in models
    assert models["free-chat"].is_free is True
    assert models["free-chat"].supports_tools is True
    assert models["free-chat"].context_length == 200000

    paid = models["paid-chat"]
    assert paid.is_free is False
    assert paid.input_price == pytest.approx(1.5)
    assert paid.output_price == pytest.approx(6.0)

    assert models["free-no-tools"].supports_tools is False


def test_rank_models_puts_free_tool_capable_large_context_first():
    models = model_catalog.parse_openrouter_models(OPENROUTER_PAYLOAD)
    ranked = model_catalog.rank_models(models)
    ids = [model.id for model in ranked]

    assert ids[0] == "vendor/free"
    assert ids.index("vendor/free") < ids.index("vendor/free-no-tools")
    assert ids.index("vendor/free") < ids.index("vendor/paid")


def test_match_models_exact_suffix_and_substring():
    models = model_catalog.parse_openrouter_models(OPENROUTER_PAYLOAD)

    assert [model.id for model in model_catalog.match_models(models, "vendor/free")] == [
        "vendor/free"
    ]
    assert [model.id for model in model_catalog.match_models(models, "free-no-tools")] == [
        "vendor/free-no-tools"
    ]
    assert model_catalog.match_models(models, "missing") == []


def test_fetch_catalog_dispatches_aliases(monkeypatch):
    calls = []

    def fake_fetch_json(url, timeout):
        calls.append((url, timeout))
        return OPENROUTER_PAYLOAD

    monkeypatch.setattr(model_catalog, "_fetch_json", fake_fetch_json)

    models = model_catalog.fetch_catalog("open-router", timeout=3.0)

    assert calls == [(model_catalog.OPENROUTER_CATALOG_URL, 3.0)]
    assert models


def test_fetch_catalog_rejects_non_catalog_provider():
    with pytest.raises(model_catalog.ModelCatalogError, match="free filtering"):
        model_catalog.fetch_catalog("openai")


def test_fetch_models_for_provider_uses_public_catalog_without_a_key(monkeypatch):
    from vulnclaw.config.settings import fetch_models_for_provider

    catalog = model_catalog.parse_openrouter_models(OPENROUTER_PAYLOAD)
    monkeypatch.setattr(model_catalog, "fetch_catalog", lambda provider, timeout=15.0: catalog)

    models = fetch_models_for_provider("open-router", "", "", free_only=True, tools_only=True)

    assert models == ["vendor/free", "openrouter/free"]


def test_fetch_models_for_provider_rejects_free_filter_for_generic_provider():
    from vulnclaw.config.settings import fetch_models_for_provider

    with pytest.raises(model_catalog.ModelCatalogError, match="Free-only"):
        fetch_models_for_provider("openai", "https://api.openai.com/v1", "sk-test", free_only=True)


def test_fetch_models_for_provider_falls_back_to_openai_compatible_endpoint(monkeypatch):
    import vulnclaw.config.settings as settings_mod

    seen = []

    def fake_fetch(base_url, api_key, timeout=10.0):
        seen.append((base_url, api_key, timeout))
        return ["b-model", "a-model"]

    monkeypatch.setattr(settings_mod, "fetch_provider_models", fake_fetch)

    models = settings_mod.fetch_models_for_provider(
        "deepseek", "https://api.deepseek.com/v1", "sk-test", timeout=3.0
    )

    assert models == ["b-model", "a-model"]
    assert seen == [("https://api.deepseek.com/v1", "sk-test", 3.0)]


def test_format_helpers():
    free = model_catalog.CatalogModel(
        id="free",
        name="Free",
        provider="openrouter",
        context_length=1_048_576,
        supports_tools=True,
        is_free=True,
    )
    paid = model_catalog.CatalogModel(
        id="paid",
        name="Paid",
        provider="openrouter",
        context_length=262144,
        supports_tools=True,
        input_price=1.5,
        output_price=6.0,
    )

    assert model_catalog.format_context(free.context_length) == "1.0M"
    assert model_catalog.format_context(paid.context_length) == "262K"
    assert model_catalog.format_price(free) == "free"
    assert model_catalog.format_price(paid) == "$1.5/$6"
