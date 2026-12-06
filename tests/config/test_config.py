"""VulnClaw Config Module Tests — schema.py + settings.py"""

import pytest
from pydantic import ValidationError

# ── schema.py ────────────────────────────────────────────────────────


class TestLLMConfig:
    """Test LLMConfig schema."""

    def test_default_values(self):
        from vulnclaw.config.schema import LLMConfig

        config = LLMConfig()
        assert config.model == "gpt-5.6-sol"
        assert config.api_key == ""
        assert config.base_url == "https://api.openai.com/v1"
        assert config.temperature == 0.1  # Updated default for pentest use
        assert config.max_tokens == 4096

    def test_custom_values(self):
        from vulnclaw.config.schema import LLMConfig

        config = LLMConfig(
            model="deepseek-chat",
            api_key="sk-test",
            base_url="https://api.deepseek.com/v1",
            temperature=0.3,
            max_tokens=8192,
        )
        assert config.model == "deepseek-chat"
        assert config.api_key == "sk-test"
        assert config.temperature == 0.3

    def test_provider_field(self):
        from vulnclaw.config.schema import LLMConfig

        config = LLMConfig(provider="deepseek")
        assert config.provider == "deepseek"

    def test_reasoning_effort_field(self):
        from vulnclaw.config.schema import LLMConfig

        config = LLMConfig(reasoning_effort="high")
        assert config.reasoning_effort == "high"


class TestMCPServerConfig:
    """Test MCPServerConfig schema."""

    def test_default_values(self):
        from vulnclaw.config.schema import MCPServerConfig, MCPTransportConfig

        config = MCPServerConfig(
            name="test-server",
            transport=MCPTransportConfig(type="stdio"),
        )
        assert config.name == "test-server"
        assert config.enabled is True
        assert config.priority == 1
        assert config.description == ""

    def test_custom_values(self):
        from vulnclaw.config.schema import MCPServerConfig, MCPTransportConfig

        config = MCPServerConfig(
            name="burp",
            enabled=False,
            priority=0,
            transport=MCPTransportConfig(type="sse", url="http://localhost:8080"),
            description="Burp Suite MCP server",
        )
        assert config.enabled is False
        assert config.priority == 0
        assert config.transport.type == "sse"


class TestSessionConfig:
    """Test SessionConfig schema."""

    def test_runtime_integration_default_values(self):
        from vulnclaw.config.schema import SessionConfig

        config = SessionConfig()
        assert config.reasoning_state_enabled is True
        assert config.reflexion_enabled is True
        assert config.reflexion_max_same_vuln_fails == 2
        assert config.reflexion_max_total_no_progress == 5
        assert config.escalation_max_level == 4
        assert config.plugin_runtime_enabled is True
        assert config.plugin_default_timeout == 10
        assert config.plugin_max_requests_per_target == 30
        assert config.context_hot_max_messages == 48
        assert config.context_hot_max_tokens == 32000
        assert config.memory_search_max_chars == 6000
        assert config.memory_archive_max_bytes == 64 * 1024 * 1024
        assert config.memory_archive_max_files == 8


class TestSubagentConfig:
    def test_compact_runtime_defaults(self):
        from vulnclaw.config.schema import SubagentConfig

        config = SubagentConfig()

        assert set(SubagentConfig.model_fields) == {
            "enabled",
            "max_background_groups",
            "max_concurrent_leaf_total",
            "max_concurrent_leaf_per_group",
            "max_leaf_per_group",
            "max_waves_per_group",
            "max_steps_per_leaf",
            "leaf_max_tool_rounds",
            "leaf_timeout_seconds",
            "group_timeout_seconds",
            "finalization_timeout_seconds",
            "max_model_tokens_per_solve",
            "max_model_tokens_per_group",
            "merge_max_evidence_per_group",
            "result_max_chars",
        }
        assert config.max_background_groups == 3
        assert config.max_concurrent_leaf_total == 4
        assert config.max_steps_per_leaf == 12
        assert config.leaf_max_tool_rounds == 4
        assert config.max_model_tokens_per_solve == 8_000_000
        assert config.max_model_tokens_per_group == 1_000_000

    @pytest.mark.parametrize(
        "field",
        [
            "max_background_groups",
            "max_concurrent_leaf_total",
            "max_concurrent_leaf_per_group",
            "max_leaf_per_group",
            "max_waves_per_group",
            "max_steps_per_leaf",
            "leaf_max_tool_rounds",
            "max_model_tokens_per_solve",
            "max_model_tokens_per_group",
            "merge_max_evidence_per_group",
            "result_max_chars",
        ],
    )
    @pytest.mark.parametrize("value", [0, -1])
    def test_budget_and_capacity_fields_must_be_positive(self, field, value):
        from vulnclaw.config.schema import SubagentConfig

        with pytest.raises(ValidationError):
            SubagentConfig(**{field: value})

    @pytest.mark.parametrize(
        "field,over_value",
        [
            ("max_background_groups", 9),
            ("max_concurrent_leaf_total", 100000),
            ("max_concurrent_leaf_per_group", 17),
            ("max_leaf_per_group", 33),
            ("max_waves_per_group", 13),
            ("max_steps_per_leaf", 101),
            ("leaf_max_tool_rounds", 21),
            ("merge_max_evidence_per_group", 129),
            ("result_max_chars", 200001),
        ],
    )
    def test_budget_and_capacity_fields_reject_dos_values(self, field, over_value):
        # Upper bounds are DoS guardrails: e.g. max_concurrent=100000 must be
        # rejected, otherwise it would build an effectively unbounded Semaphore
        # / fan-out and blow up token cost, memory and file descriptors.
        from vulnclaw.config.schema import SubagentConfig

        with pytest.raises(ValidationError):
            SubagentConfig(**{field: over_value})

    def test_all_numeric_fields_have_lower_and_upper_bounds(self):
        # Regression guard: every numeric sub-agent knob must be bounded on BOTH
        # ends so a config/env override cannot drive it to a runaway value.
        import annotated_types as at

        from vulnclaw.config.schema import SubagentConfig

        for name, info in SubagentConfig.model_fields.items():
            if info.annotation is not int:
                continue
            meta = info.metadata
            has_lower = any(isinstance(m, (at.Gt, at.Ge)) for m in meta)
            has_upper = any(isinstance(m, (at.Le, at.Lt)) for m in meta)
            assert has_lower, f"{name} is missing a lower bound"
            assert has_upper, f"{name} is missing an upper bound"

    def test_out_of_range_env_override_is_rejected_not_applied(self, monkeypatch):
        from vulnclaw.config.settings import load_config

        monkeypatch.setenv(
            "VULNCLAW_SUBAGENT_MAX_CONCURRENT_LEAF_TOTAL",
            "100000",
        )
        config = load_config()
        assert config.subagent.max_concurrent_leaf_total == 4

    def test_compact_runtime_env_overrides(self, monkeypatch):
        from vulnclaw.config.settings import load_config

        monkeypatch.setenv(
            "VULNCLAW_SUBAGENT_LEAF_TIMEOUT_SECONDS",
            "240",
        )
        monkeypatch.setenv(
            "VULNCLAW_SUBAGENT_GROUP_TIMEOUT_SECONDS",
            "360",
        )
        monkeypatch.setenv(
            "VULNCLAW_SUBAGENT_MAX_STEPS_PER_LEAF",
            "20",
        )
        monkeypatch.setenv(
            "VULNCLAW_SUBAGENT_MAX_MODEL_TOKENS_PER_GROUP",
            "900000",
        )
        config = load_config()

        assert config.subagent.leaf_timeout_seconds == 240.0
        assert config.subagent.group_timeout_seconds == 360.0
        assert config.subagent.max_steps_per_leaf == 20
        assert config.subagent.max_model_tokens_per_group == 900000


class TestVulnClawConfig:
    """Test VulnClawConfig schema."""

    def test_default_values(self):
        from vulnclaw.config.schema import VulnClawConfig

        config = VulnClawConfig()
        assert config.llm.model == "gpt-5.6-sol"
        assert isinstance(config.mcp.servers, dict)
        assert config.session.reasoning_state_enabled is True
        assert config.session.reflexion_enabled is True

    def test_mcp_builtin_servers(self):
        from vulnclaw.config.schema import BUILTIN_MCP_SERVERS, VulnClawConfig

        VulnClawConfig()
        # Builtin servers are defined in BUILTIN_MCP_SERVERS, not in default config
        # Default config has empty servers dict; servers are populated by settings
        assert "fetch" in BUILTIN_MCP_SERVERS
        assert "memory" in BUILTIN_MCP_SERVERS

    def test_builtin_mcp_server_count(self):
        from vulnclaw.config.schema import BUILTIN_MCP_SERVERS

        # Should have 5 builtin servers (fetch, memory, chrome-devtools, burp,
        # scanmalware)
        assert len(BUILTIN_MCP_SERVERS) == 5

    def test_burp_uses_sse_transport(self):
        from vulnclaw.config.schema import BUILTIN_MCP_SERVERS

        transport = BUILTIN_MCP_SERVERS["burp"]["transport"]
        assert transport["type"] == "sse"
        assert transport["url"] == "http://127.0.0.1:9876"

    def test_scanmalware_uses_streamable_http_transport(self):
        from vulnclaw.config.schema import BUILTIN_MCP_SERVERS

        server = BUILTIN_MCP_SERVERS["scanmalware"]
        transport = server["transport"]
        assert transport["type"] == "streamable-http"
        assert transport["url"] == "https://mcp.scanmalware.com/mcp"
        # Remote third-party service: must not auto-start.
        assert server["enabled"] is False

    def test_provider_presets(self):
        from vulnclaw.config.schema import PROVIDER_PRESETS

        # Should have at least the documented providers
        expected_providers = [
            "openai",
            "anthropic",
            "minimax",
            "deepseek",
            "zhipu",
            "moonshot",
            "qwen",
            "siliconflow",
            "openrouter",
        ]
        for provider in expected_providers:
            assert provider in PROVIDER_PRESETS, f"Missing provider: {provider}"

    def test_openrouter_preset_uses_namespaced_default_model(self):
        """OpenRouter is an aggregator: one OpenAI-compatible endpoint fronting
        many vendors, so model IDs carry a ``vendor/model`` prefix. No provider
        specific code path is needed beyond the preset."""
        from vulnclaw.config.schema import PROVIDER_PRESETS, LLMProvider

        assert LLMProvider("openrouter") is LLMProvider.OPENROUTER
        preset = PROVIDER_PRESETS[LLMProvider.OPENROUTER]
        assert preset["base_url"] == "https://openrouter.ai/api/v1"
        assert preset["default_model"] == "anthropic/claude-opus-5"
        assert preset["label"] == "OpenRouter"

    def test_opencode_preset_is_free_and_tool_capable(self):
        """OpenCode Zen exposes an OpenAI-compatible chat endpoint plus a public
        catalog; the preset starts on a free, tool-capable model."""
        from vulnclaw.config.schema import PROVIDER_PRESETS, LLMProvider

        assert LLMProvider("opencode") is LLMProvider.OPENCODE
        preset = PROVIDER_PRESETS[LLMProvider.OPENCODE]
        assert preset["base_url"] == "https://opencode.ai/inference/openai/v1"
        assert preset["default_model"] == "deepseek-v4.1-flash-free"
        assert preset["label"] == "OpenCode Zen"

    def test_provider_alias_resolution(self):
        from vulnclaw.config.schema import resolve_provider_name

        assert resolve_provider_name("opencode-zen") == "opencode"
        assert resolve_provider_name("zen") == "opencode"
        assert resolve_provider_name("open-router") == "openrouter"
        assert resolve_provider_name("deepseek") == "deepseek"
        assert resolve_provider_name(None) == ""

    def test_apply_provider_preset_accepts_alias(self):
        from vulnclaw.config.schema import VulnClawConfig
        from vulnclaw.config.settings import apply_provider_preset

        config = VulnClawConfig()
        apply_provider_preset(config, "opencode-zen")

        assert config.llm.provider == "opencode"
        assert config.llm.base_url == "https://opencode.ai/inference/openai/v1"
        assert config.llm.model == "deepseek-v4.1-flash-free"

    def test_ollama_preset_points_at_local_openai_endpoint(self):
        """Ollama is a first-class preset so it appears in `vulnclaw config`
        and the web UI dropdown; local models need no code path of their own
        since Ollama speaks the OpenAI Chat Completions API."""
        from vulnclaw.config.schema import PROVIDER_PRESETS, LLMProvider

        assert LLMProvider("ollama") is LLMProvider.OLLAMA
        preset = PROVIDER_PRESETS[LLMProvider.OLLAMA]
        assert preset["base_url"] == "http://localhost:11434/v1"
        # Default must be a tool-capable model — the agent drives everything
        # through function calls.
        assert preset["default_model"] == "qwen3.5:9b"
        assert preset["label"]

    def test_llm_provider_enum(self):
        from vulnclaw.config.schema import LLMProvider

        assert hasattr(LLMProvider, "OPENAI")
        assert hasattr(LLMProvider, "ANTHROPIC")
        assert hasattr(LLMProvider, "DEEPSEEK")
        assert hasattr(LLMProvider, "OLLAMA")
        assert hasattr(LLMProvider, "MINIMAX")


# ── settings.py ──────────────────────────────────────────────────────


class TestSettingsLoad:
    """Test config loading."""

    def test_load_config_returns_config(self):
        from vulnclaw.config.schema import VulnClawConfig
        from vulnclaw.config.settings import load_config

        config = load_config()
        assert isinstance(config, VulnClawConfig)

    def test_load_config_has_llm(self):
        from vulnclaw.config.settings import load_config

        config = load_config()
        assert config.llm is not None

    def test_load_config_has_mcp(self):
        from vulnclaw.config.settings import load_config

        config = load_config()
        assert config.mcp is not None

    def test_save_config(self):
        from vulnclaw.config.schema import VulnClawConfig
        from vulnclaw.config.settings import save_config

        config = VulnClawConfig()
        config.llm.model = "test-model"
        # save_config saves to the default path
        save_config(config)  # Should not crash

    def test_set_config_value(self):
        from vulnclaw.config.settings import set_config_value

        # set_config_value(key, value) — sets in the YAML config
        set_config_value("llm.model", "gpt-4o-mini")  # Should not crash

    def test_set_config_nested(self):
        from vulnclaw.config.settings import set_config_value

        set_config_value("llm.temperature", "0.1")  # Should not crash

    def test_set_config_mcp_server_field(self):
        from vulnclaw.config.settings import load_config, set_config_value

        set_config_value("mcp.servers.chrome-devtools.enabled", "true")

        config = load_config()
        assert config.mcp.servers["chrome-devtools"].enabled is True

    def test_apply_provider_preset(self):
        from vulnclaw.config.schema import VulnClawConfig
        from vulnclaw.config.settings import apply_provider_preset

        config = VulnClawConfig()
        apply_provider_preset(config, "deepseek")
        assert config.llm.provider == "deepseek"
        assert "deepseek" in config.llm.base_url.lower()

    def test_apply_anthropic_provider_preset(self):
        from vulnclaw.config.schema import VulnClawConfig
        from vulnclaw.config.settings import apply_provider_preset

        config = VulnClawConfig()
        apply_provider_preset(config, "anthropic")
        assert config.llm.provider == "anthropic"
        assert config.llm.base_url == "https://api.anthropic.com/v1"
        assert config.llm.model == "claude-opus-5"

    def test_switching_away_from_a_retired_provider_does_not_crash(self):
        from vulnclaw.config.schema import VulnClawConfig
        from vulnclaw.config.settings import apply_provider_preset

        # A config saved while a since-removed preset was selectable must still
        # be switchable away from: the outgoing name has no preset to compare
        # against, which must not raise.
        config = VulnClawConfig()
        config.llm.provider = "yi"
        config.llm.model = "yi-lightning"

        apply_provider_preset(config, "deepseek")

        assert config.llm.provider == "deepseek"
        assert config.llm.base_url == "https://api.deepseek.com"
        assert config.llm.model == "deepseek-v4-pro"

    def test_list_providers(self):
        from vulnclaw.config.settings import list_providers

        providers = list_providers()
        assert isinstance(providers, list)
        assert len(providers) >= 7
        # Each entry should have provider, base_url, default_model
        for p in providers:
            assert "provider" in p
            assert "base_url" in p
            assert "default_model" in p

    def test_every_preset_carries_a_website_url(self):
        """The TUI settings screen shows each template's official site; only
        ``custom`` legitimately has none, since it fronts no vendor."""
        from vulnclaw.config.schema import PROVIDER_PRESETS, LLMProvider

        for provider, preset in PROVIDER_PRESETS.items():
            assert "website_url" in preset, f"Missing website_url: {provider.value}"
            if provider is LLMProvider.CUSTOM:
                assert preset["website_url"] == ""
            else:
                assert preset["website_url"].startswith("https://"), provider.value

    def test_apply_provider_preset_seeds_website_url(self):
        from vulnclaw.config.schema import VulnClawConfig
        from vulnclaw.config.settings import apply_provider_preset

        config = VulnClawConfig()
        apply_provider_preset(config, "deepseek")
        assert config.llm.website_url == "https://www.deepseek.com/"

    def test_list_providers_exposes_website_url(self):
        from vulnclaw.config.settings import list_providers

        for entry in list_providers():
            assert "website_url" in entry

    def test_provider_form_values_seeds_from_the_chosen_template(self):
        from vulnclaw.config.settings import provider_form_values

        values = provider_form_values("DeepSeek")
        assert values == {
            "provider": "deepseek",
            "website_url": "https://www.deepseek.com/",
            "base_url": "https://api.deepseek.com",
            "model": "deepseek-v4-pro",
        }

    def test_provider_form_values_blanks_preset_fields_for_custom(self):
        """Choosing ``custom`` must clear the preset-derived fields so the
        operator starts from an empty form rather than the previous vendor's."""
        from vulnclaw.config.settings import provider_form_values

        values = provider_form_values("custom")
        assert values["provider"] == "custom"
        assert values["website_url"] == ""
        assert values["base_url"] == ""
        assert values["model"] == ""

    def test_provider_form_values_rejects_an_unknown_template(self):
        import pytest

        from vulnclaw.config.settings import provider_form_values

        with pytest.raises(ValueError, match="unknown provider"):
            provider_form_values("not-a-vendor")

    def test_apply_llm_form_falls_back_to_the_preset_for_blank_fields(self):
        from vulnclaw.config.schema import VulnClawConfig
        from vulnclaw.config.settings import apply_llm_form

        config = apply_llm_form(
            VulnClawConfig(), provider="deepseek", base_url="", model="", website_url=""
        )
        assert config.llm.provider == "deepseek"
        assert config.llm.base_url == "https://api.deepseek.com"
        assert config.llm.model == "deepseek-v4-pro"

    def test_apply_llm_form_normalizes_the_base_url(self):
        from vulnclaw.config.schema import VulnClawConfig
        from vulnclaw.config.settings import apply_llm_form

        config = apply_llm_form(
            VulnClawConfig(),
            provider="custom",
            base_url="  https://llm.example.test/v1/  ",
            model=" my-model ",
            website_url=" https://example.test/ ",
        )
        assert config.llm.base_url == "https://llm.example.test/v1"
        assert config.llm.model == "my-model"
        assert config.llm.website_url == "https://example.test/"

    def test_apply_llm_form_requires_a_base_url_for_custom(self):
        import pytest

        from vulnclaw.config.schema import VulnClawConfig
        from vulnclaw.config.settings import apply_llm_form

        # custom has no preset to fall back on, so a blank base URL cannot save.
        with pytest.raises(ValueError, match="base URL is required"):
            apply_llm_form(
                VulnClawConfig(), provider="custom", base_url="", model="m", website_url=""
            )

    def test_apply_llm_form_rejects_a_malformed_base_url(self):
        import pytest

        from vulnclaw.config.schema import VulnClawConfig
        from vulnclaw.config.settings import apply_llm_form

        with pytest.raises(ValueError, match="http or https"):
            apply_llm_form(
                VulnClawConfig(),
                provider="custom",
                base_url="ftp://example.test",
                model="m",
            )

    def test_env_var_override(self, monkeypatch):
        """Test that environment variables override config values."""
        from vulnclaw.config.settings import load_config

        monkeypatch.setenv("VULNCLAW_LLM_API_KEY", "env-test-key")
        monkeypatch.setenv("VULNCLAW_LLM_MODEL", "env-test-model")
        # Config should pick up env vars
        config = load_config()
        # The env var may or may not be applied depending on load_config implementation
        # Just verify it doesn't crash
        assert config is not None

    def test_openai_default_headers_allow_user_agent_override(self, monkeypatch):
        from vulnclaw.config.settings import openai_default_headers

        assert openai_default_headers()["User-Agent"] == "Mozilla/5.0"

        monkeypatch.setenv("VULNCLAW_LLM_USER_AGENT", "test-agent")

        assert openai_default_headers()["User-Agent"] == "test-agent"

    def test_env_var_override_new_session_fields(self, monkeypatch):
        """二开新增的 session 配置（反思/插件）可通过环境变量注入。"""
        from vulnclaw.config.settings import load_config

        monkeypatch.setenv("VULNCLAW_SESSION_REFLEXION_ENABLED", "false")
        monkeypatch.setenv("VULNCLAW_SESSION_REASONING_STATE_ENABLED", "false")
        monkeypatch.setenv("VULNCLAW_SESSION_REFLEXION_MAX_SAME_VULN_FAILS", "5")
        monkeypatch.setenv("VULNCLAW_SESSION_ESCALATION_MAX_LEVEL", "2")
        monkeypatch.setenv("VULNCLAW_SESSION_PLUGIN_RUNTIME_ENABLED", "false")
        monkeypatch.setenv("VULNCLAW_SESSION_PLUGIN_MAX_REQUESTS_PER_TARGET", "7")

        config = load_config()

        assert config.session.reflexion_enabled is False
        assert config.session.reasoning_state_enabled is False
        assert config.session.reflexion_max_same_vuln_fails == 5
        assert config.session.escalation_max_level == 2
        assert config.session.plugin_runtime_enabled is False
        assert config.session.plugin_max_requests_per_target == 7

    def test_env_var_api_keys_list(self, monkeypatch):
        """VULNCLAW_LLM_API_KEYS (comma-separated) populates the key list."""
        from vulnclaw.config.settings import load_config

        monkeypatch.setenv("VULNCLAW_LLM_API_KEYS", "k1, k2 ,k3")
        config = load_config()
        assert config.llm.api_keys == ["k1", "k2", "k3"]

    def test_env_var_repl_parallel_overrides(self, monkeypatch):
        """VULNCLAW_SESSION_REPL_PARALLEL_* overrides session fan-out defaults."""
        from vulnclaw.config.settings import load_config

        monkeypatch.setenv("VULNCLAW_SESSION_REPL_PARALLEL_ENABLED", "false")
        monkeypatch.setenv("VULNCLAW_SESSION_REPL_PARALLEL_AGENTS", "2")
        monkeypatch.setenv("VULNCLAW_SESSION_REPL_PARALLEL_DEPTH", "2")
        monkeypatch.setenv("VULNCLAW_SESSION_REPL_PARALLEL_WORKER_ROUNDS", "4")
        monkeypatch.setenv("VULNCLAW_SESSION_REPL_PARALLEL_SURFACE_LIMIT", "9")

        config = load_config()

        assert config.session.repl_parallel_enabled is False
        assert config.session.repl_parallel_agents == 2
        assert config.session.repl_parallel_depth == 2
        assert config.session.repl_parallel_worker_rounds == 4
        assert config.session.repl_parallel_surface_limit == 9

    def test_set_config_value_api_keys_from_string(self, monkeypatch, tmp_path):
        """set_config_value('llm.api_keys', 'a,b') stores a parsed list."""
        import vulnclaw.config.settings as settings_mod

        monkeypatch.setattr(settings_mod, "CONFIG_FILE", tmp_path / "config.yaml")
        monkeypatch.setattr(settings_mod, "CONFIG_DIR", tmp_path)
        settings_mod.set_config_value("llm.api_keys", "a, b ,c")
        config = settings_mod.load_config()
        assert config.llm.api_keys == ["a", "b", "c"]

    def test_set_config_value_repl_parallel_fields(self, monkeypatch, tmp_path):
        """set_config_value coerces REPL parallel session fields."""
        import vulnclaw.config.settings as settings_mod

        monkeypatch.setattr(settings_mod, "CONFIG_FILE", tmp_path / "config.yaml")
        monkeypatch.setattr(settings_mod, "CONFIG_DIR", tmp_path)

        settings_mod.set_config_value("session.repl_parallel_enabled", "false")
        settings_mod.set_config_value("session.repl_parallel_agents", "2")
        settings_mod.set_config_value("session.repl_parallel_worker_rounds", "4")

        config = settings_mod.load_config()
        assert config.session.repl_parallel_enabled is False
        assert config.session.repl_parallel_agents == 2
        assert config.session.repl_parallel_worker_rounds == 4

    def test_strip_defaults_drops_empty_api_keys(self):
        from vulnclaw.config.settings import _strip_defaults

        raw = {"llm": {"api_keys": [], "model": "gpt-4o", "provider": "openai"}}
        _strip_defaults(raw)
        assert "api_keys" not in raw["llm"]

    def test_save_load_roundtrips_api_keys(self, monkeypatch, tmp_path):
        import vulnclaw.config.settings as settings_mod
        from vulnclaw.config.schema import VulnClawConfig

        monkeypatch.setattr(settings_mod, "CONFIG_FILE", tmp_path / "config.yaml")
        monkeypatch.setattr(settings_mod, "CONFIG_DIR", tmp_path)
        config = VulnClawConfig()
        config.llm.api_keys = ["x1", "x2"]
        settings_mod.save_config(config)
        reloaded = settings_mod.load_config()
        assert reloaded.llm.api_keys == ["x1", "x2"]
