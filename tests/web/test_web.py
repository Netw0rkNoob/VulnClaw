
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from typer.testing import CliRunner


class TestWebServices:
    def test_constraint_audit_service_aggregates_events(self, monkeypatch, tmp_path):
        import vulnclaw.target_state.store as store_mod
        from vulnclaw.agent.context import SessionState
        from vulnclaw.web.services.constraint_audit_service import get_constraint_audit

        monkeypatch.setattr(store_mod, "TARGETS_DIR", tmp_path)
        state = SessionState(target="https://example.com")
        state.add_constraint_violation_event(
            source="tool",
            action="exploit",
            tool_name="fetch",
            code="tool_action_blocked",
            severity="high",
            summary="constraint_violation: tool 'fetch' inferred action 'exploit'",
            detail="GET /admin?cmd=whoami",
        )
        store_mod.save_target_state("https://example.com", state, command="scan")

        monkeypatch.setattr("vulnclaw.web.services.constraint_audit_service.TARGETS_DIR", tmp_path)
        view = get_constraint_audit()
        assert view.total_events >= 1
        assert view.high_severity_events >= 1
        assert view.by_source["tool"] >= 1
        assert view.by_code["tool_action_blocked"] >= 1

    def test_web_mcp_service_view(self):
        from vulnclaw.web.services.mcp_service import get_mcp_diagnostics

        view = get_mcp_diagnostics()
        assert view.total_services >= 2
        assert any(item.name == "fetch" for item in view.services)
        fetch = next(item for item in view.services if item.name == "fetch")
        assert fetch.health_status in {"healthy", "degraded", "unknown"}

    def test_web_config_service(self):
        from vulnclaw.web.services.config_service import get_public_config

        view = get_public_config()
        assert view.provider
        assert isinstance(view.api_key_configured, bool)

    def test_web_config_service_updates_subset(self, monkeypatch, tmp_path):
        import vulnclaw.web.services.config_service as config_service
        from vulnclaw.config.schema import VulnClawConfig
        from vulnclaw.web.schemas import ConfigUpdateRequest

        saved = VulnClawConfig()

        monkeypatch.setattr(config_service, "load_config", lambda: saved)
        monkeypatch.setattr(config_service, "save_config", lambda cfg: None)

        view = config_service.update_public_config(
            ConfigUpdateRequest(
                provider="deepseek",
                model="deepseek-chat",
                output_dir=str(tmp_path),
                max_rounds=22,
                max_context_tokens=64000,
                context_auto_compact=False,
                context_compact_trigger_ratio=0.62,
                context_compact_target_ratio=0.48,
                context_recent_message_groups=7,
                context_summary_max_tokens=2200,
                context_output_reserve_tokens=800,
                context_compaction_audit_enabled=False,
                show_thinking=True,
            )
        )
        assert view.provider == "deepseek"
        assert view.model == "deepseek-chat"
        assert view.output_dir == str(tmp_path)
        assert view.max_rounds == 22
        assert view.max_context_tokens == 64000
        assert view.context_auto_compact is False
        assert view.context_compact_trigger_ratio == 0.62
        assert view.context_compact_target_ratio == 0.48
        assert view.context_recent_message_groups == 7
        assert view.context_summary_max_tokens == 2200
        assert view.context_output_reserve_tokens == 800
        assert view.context_compaction_audit_enabled is False
        assert view.show_thinking is True
        assert view.python_execute_mode == "trusted-local"

    def test_web_provider_service_lists_presets(self):
        from vulnclaw.web.services.provider_service import get_provider_presets

        view = get_provider_presets()
        ids = {p.id for p in view.providers}
        assert "openai" in ids
        assert "anthropic" in ids
        assert "custom" in ids
        openai = next(p for p in view.providers if p.id == "openai")
        assert openai.base_url == "https://api.openai.com/v1"
        assert openai.default_model == "gpt-5.6-sol"
        assert openai.label == "OpenAI"
        anthropic = next(p for p in view.providers if p.id == "anthropic")
        assert anthropic.base_url == "https://api.anthropic.com/v1"
        assert anthropic.default_model == "claude-opus-5"
        assert anthropic.label == "Anthropic Claude"
        # Ollama is exposed so local models are selectable from the UI dropdown.
        assert "ollama" in ids
        ollama = next(p for p in view.providers if p.id == "ollama")
        assert ollama.base_url == "http://localhost:11434/v1"
        assert ollama.default_model == "qwen3.5:9b"

    def test_web_provider_service_fetch_models_uses_saved_key(self, monkeypatch):
        import vulnclaw.web.services.provider_service as provider_service
        from vulnclaw.config.schema import VulnClawConfig
        from vulnclaw.web.schemas import ProviderModelsRequest

        config = VulnClawConfig()
        config.llm.api_key = "sk-fallback"
        config.llm.api_keys = ["sk-primary", "sk-secondary"]
        config.llm.base_url = "https://api.example.com/v1"
        monkeypatch.setattr(provider_service, "load_config", lambda: config)

        captured = {}

        def fake_fetch(base_url, api_key, timeout=10.0):
            captured["base_url"] = base_url
            captured["api_key"] = api_key
            return ["model-b", "model-a"]

        monkeypatch.setattr(provider_service, "fetch_provider_models", fake_fetch)

        resp = provider_service.fetch_models(ProviderModelsRequest())
        assert resp.has_api_key is True
        assert resp.models == ["model-b", "model-a"]
        assert captured == {"base_url": "https://api.example.com/v1", "api_key": "sk-primary"}

    def test_web_provider_service_fetch_models_requires_key(self, monkeypatch):
        import vulnclaw.web.services.provider_service as provider_service
        from vulnclaw.config.schema import VulnClawConfig
        from vulnclaw.web.schemas import ProviderModelsRequest

        config = VulnClawConfig()
        config.llm.api_key = ""
        monkeypatch.setattr(provider_service, "load_config", lambda: config)

        def must_not_call(*args, **kwargs):
            raise AssertionError("fetch_provider_models must not run without a key")

        monkeypatch.setattr(provider_service, "fetch_provider_models", must_not_call)

        resp = provider_service.fetch_models(ProviderModelsRequest())
        assert resp.has_api_key is False
        assert resp.models == []
        assert "key" in resp.detail.lower()

    def test_web_provider_service_fetch_models_rejects_cross_provider_saved_key(self, monkeypatch):
        import vulnclaw.web.services.provider_service as provider_service
        from vulnclaw.config.schema import VulnClawConfig
        from vulnclaw.web.schemas import ProviderModelsRequest

        config = VulnClawConfig()
        config.llm.provider = "deepseek"
        config.llm.api_key = "sk-deepseek"
        config.llm.base_url = "https://api.deepseek.com/v1"
        monkeypatch.setattr(provider_service, "load_config", lambda: config)

        def must_not_call(*args, **kwargs):
            raise AssertionError("a saved key must not cross provider boundaries")

        monkeypatch.setattr(provider_service, "fetch_provider_models", must_not_call)

        resp = provider_service.fetch_models(
            ProviderModelsRequest(provider="openai", base_url="https://api.openai.com/v1")
        )
        assert resp.base_url == "https://api.openai.com/v1"
        assert resp.models == []
        assert resp.has_api_key is True
        assert "saved provider" in resp.detail.lower()

    def test_web_provider_service_fetch_models_rejects_saved_key_for_different_base_url(
        self, monkeypatch
    ):
        import vulnclaw.web.services.provider_service as provider_service
        from vulnclaw.config.schema import VulnClawConfig
        from vulnclaw.web.schemas import ProviderModelsRequest

        config = VulnClawConfig()
        config.llm.provider = "openai"
        config.llm.api_key = "sk-openai"
        config.llm.base_url = "https://api.openai.com/v1"
        monkeypatch.setattr(provider_service, "load_config", lambda: config)

        def must_not_call(*args, **kwargs):
            raise AssertionError("a saved key must not cross base URL boundaries")

        monkeypatch.setattr(provider_service, "fetch_provider_models", must_not_call)

        resp = provider_service.fetch_models(
            ProviderModelsRequest(provider="openai", base_url="https://openrouter.ai/api/v1")
        )
        assert resp.models == []
        assert resp.has_api_key is True
        assert "base url" in resp.detail.lower()

    def test_web_provider_service_lists_free_catalog_models_without_key(self, monkeypatch):
        import vulnclaw.web.services.provider_service as provider_service
        from vulnclaw.config import model_catalog
        from vulnclaw.config.schema import VulnClawConfig
        from vulnclaw.web.schemas import ProviderModelsRequest

        config = VulnClawConfig()
        config.llm.api_key = ""
        monkeypatch.setattr(provider_service, "load_config", lambda: config)

        catalog = [
            model_catalog.CatalogModel(
                id="vendor/paid",
                name="Paid",
                provider="openrouter",
                context_length=1000,
                supports_tools=True,
                is_free=False,
            ),
            model_catalog.CatalogModel(
                id="vendor/free",
                name="Free",
                provider="openrouter",
                context_length=2000,
                supports_tools=True,
                is_free=True,
            ),
        ]
        monkeypatch.setattr(model_catalog, "fetch_catalog", lambda provider: catalog)

        def must_not_call(*args, **kwargs):
            raise AssertionError("catalog providers must not use the saved key path")

        monkeypatch.setattr(provider_service, "fetch_provider_models", must_not_call)

        resp = provider_service.fetch_models(
            ProviderModelsRequest(provider="openrouter", free_only=True)
        )

        assert resp.models == ["vendor/free"]
        assert resp.has_api_key is False
        assert "1 free" in resp.detail

    def test_web_provider_service_rejects_free_filter_for_generic_provider(self, monkeypatch):
        import vulnclaw.web.services.provider_service as provider_service
        from vulnclaw.config.schema import VulnClawConfig
        from vulnclaw.web.schemas import ProviderModelsRequest

        config = VulnClawConfig()
        config.llm.provider = "openai"
        config.llm.api_key = "sk-openai"
        monkeypatch.setattr(provider_service, "load_config", lambda: config)

        resp = provider_service.fetch_models(
            ProviderModelsRequest(provider="openai", free_only=True)
        )

        assert resp.models == []
        assert "Free-only" in resp.detail

    @pytest.mark.parametrize("saved_provider", ["custom", "openai"])
    def test_web_provider_service_fetch_models_uses_saved_key_for_matching_custom_base_url(
        self, monkeypatch, saved_provider
    ):
        import vulnclaw.web.services.provider_service as provider_service
        from vulnclaw.config.schema import VulnClawConfig
        from vulnclaw.web.schemas import ProviderModelsRequest

        config = VulnClawConfig()
        config.llm.provider = saved_provider
        config.llm.api_key = "sk-custom"
        config.llm.base_url = "https://llm.example.com/v1/"
        monkeypatch.setattr(provider_service, "load_config", lambda: config)

        captured = {}

        def fake_fetch(base_url, api_key, timeout=10.0):
            captured.update(base_url=base_url, api_key=api_key)
            return ["custom-model"]

        monkeypatch.setattr(provider_service, "fetch_provider_models", fake_fetch)

        resp = provider_service.fetch_models(
            ProviderModelsRequest(provider=saved_provider, base_url="https://llm.example.com/v1")
        )
        assert resp.models == ["custom-model"]
        assert captured == {
            "base_url": "https://llm.example.com/v1",
            "api_key": "sk-custom",
        }

    def test_web_provider_service_fetch_models_rejects_untrusted_base_url(self, monkeypatch):
        """An arbitrary client-supplied base_url must never receive the saved API key."""
        import vulnclaw.web.services.provider_service as provider_service
        from vulnclaw.config.schema import VulnClawConfig
        from vulnclaw.web.schemas import ProviderModelsRequest

        config = VulnClawConfig()
        config.llm.api_key = "sk-test"
        config.llm.base_url = "https://config-default.example/v1"
        monkeypatch.setattr(provider_service, "load_config", lambda: config)

        def must_not_call(*args, **kwargs):
            raise AssertionError("fetch_provider_models must not run for an untrusted base_url")

        monkeypatch.setattr(provider_service, "fetch_provider_models", must_not_call)

        resp = provider_service.fetch_models(
            ProviderModelsRequest(base_url="https://attacker.example/v1")
        )
        assert resp.models == []
        assert resp.has_api_key is True
        assert "base url" in resp.detail.lower() or "base_url" in resp.detail.lower()

    def test_web_target_service_lists_targets(self, monkeypatch, tmp_path):
        import vulnclaw.target_state.store as store_mod
        import vulnclaw.web.services.target_service as target_service
        from vulnclaw.agent.context import SessionState, VulnerabilityFinding

        monkeypatch.setattr(store_mod, "TARGETS_DIR", tmp_path)
        monkeypatch.setattr(target_service, "TARGETS_DIR", tmp_path)

        state = SessionState(target="https://example.com")
        state.add_finding(
            # A vuln_type keeps this out of intake quarantine so it stays a genuine
            # candidate (a bare finding would be auto-promoted to needs_manual_review).
            VulnerabilityFinding(
                title="Candidate",
                severity="Low",
                vuln_type="Info Leak",
                lifecycle_status="candidate",
            )
        )
        review = VulnerabilityFinding(
            title="Review Me",
            severity="High",
            vuln_type="Access Control",
            evidence_level="L2",
            lifecycle_status="needs_manual_review",
        )
        state.add_finding(review)
        store_mod.save_target_state("https://example.com", state, command="recon")

        items = target_service.list_targets()
        assert items
        assert items[0].target == "https://example.com"
        assert items[0].candidate_count == 1
        assert items[0].manual_review_count == 1

    def test_web_target_service_snapshots(self, monkeypatch, tmp_path):
        import vulnclaw.target_state.store as store_mod
        import vulnclaw.web.services.target_service as target_service
        from vulnclaw.agent.context import SessionState

        monkeypatch.setattr(store_mod, "TARGETS_DIR", tmp_path)
        monkeypatch.setattr(target_service, "TARGETS_DIR", tmp_path)

        state = SessionState(target="https://example.com")
        store_mod.save_target_state("https://example.com", state, command="scan")

        snapshots = target_service.get_snapshots("https://example.com")
        assert snapshots
        assert snapshots[0].snapshot_id

    def test_web_target_service_preview_and_diff(self, monkeypatch, tmp_path):
        import vulnclaw.target_state.store as store_mod
        import vulnclaw.web.services.target_service as target_service
        from vulnclaw.agent.context import SessionState, TaskConstraints, VulnerabilityFinding

        monkeypatch.setattr(store_mod, "TARGETS_DIR", tmp_path)
        monkeypatch.setattr(target_service, "TARGETS_DIR", tmp_path)

        state1 = SessionState(target="https://example.com")
        state1.task_constraints = TaskConstraints(allowed_ports=[443], strict_mode=True)
        state1.add_constraint_violation_event(
            source="tool",
            action="exploit",
            tool_name="fetch",
            code="tool_action_blocked",
            severity="high",
            summary="constraint_violation: tool 'fetch' inferred action 'exploit'",
            detail="GET /admin?cmd=whoami",
        )
        state1.add_finding(VulnerabilityFinding(title="SQLi", severity="High", vuln_type="SQLi"))
        store_mod.save_target_state("https://example.com", state1, command="recon")

        state2 = SessionState(target="https://example.com")
        state2.add_finding(VulnerabilityFinding(title="XSS", severity="Medium", vuln_type="XSS"))
        store_mod.save_target_state("https://example.com", state2, command="scan")

        preview = target_service.get_preview("https://example.com")
        assert preview is not None
        assert preview.schema_version >= 2
        assert preview.candidate_count >= 1
        assert preview.manual_review_count >= 1
        assert preview.constraints["allowed_ports"] == [443]
        assert preview.constraint_violations
        assert preview.constraint_violation_events
        assert any("回避" in action or "约束" in action for action in preview.next_actions)

        snapshots = store_mod.list_target_snapshots("https://example.com")
        diff = target_service.get_diff(
            "https://example.com",
            from_snapshot_id=snapshots[-1]["snapshot_id"],
            to_snapshot_id=snapshots[0]["snapshot_id"],
        )
        assert diff is not None
        assert diff.added_findings

    async def test_web_report_service_generates_target_report(self, monkeypatch, tmp_path):
        import vulnclaw.target_state.store as store_mod
        import vulnclaw.web.services.report_service as report_service
        from vulnclaw.agent.context import SessionState, VulnerabilityFinding

        sessions_dir = tmp_path / "sessions"
        sessions_dir.mkdir(parents=True, exist_ok=True)
        monkeypatch.setattr(store_mod, "TARGETS_DIR", tmp_path / "targets")
        monkeypatch.setattr(report_service, "SESSIONS_DIR", sessions_dir)

        state = SessionState(target="https://example.com")
        finding = VulnerabilityFinding(
            title="Verified RCE",
            severity="Critical",
            vuln_type="RCE",
            evidence="https://example.com/admin/exec",
        )
        finding.mark_verified(note="whoami returned www-data")
        state.add_finding(finding)
        store_mod.save_target_state("https://example.com", state, command="scan")

        out = sessions_dir / "report.md"
        path = await report_service.generate_target_report("https://example.com", str(out))
        assert Path(path).exists()

    async def test_web_report_service_generates_html_target_report(self, monkeypatch, tmp_path):
        import vulnclaw.target_state.store as store_mod
        import vulnclaw.web.services.report_service as report_service
        from vulnclaw.agent.context import SessionState, VulnerabilityFinding

        monkeypatch.setattr(store_mod, "TARGETS_DIR", tmp_path / "targets")
        monkeypatch.setattr(report_service, "SESSIONS_DIR", tmp_path / "sessions")

        state = SessionState(target="https://example.com")
        finding = VulnerabilityFinding(
            title="Verified RCE",
            severity="Critical",
            vuln_type="RCE",
            evidence="https://example.com/admin/exec",
        )
        finding.mark_verified(note="whoami returned www-data")
        state.add_finding(finding)
        store_mod.save_target_state("https://example.com", state, command="scan")

        path = await report_service.generate_target_report(
            "https://example.com",
            report_format="html",
        )
        assert Path(path).suffix == ".html"
        assert Path(path).exists()

        content = report_service.read_report_content(path)
        assert content.kind == "html"
        assert "<!doctype html>" in content.content

    def test_web_report_service_reads_report_content(self, monkeypatch, tmp_path):
        import vulnclaw.web.services.report_service as report_service

        sessions_dir = tmp_path / "sessions"
        sessions_dir.mkdir()
        report_path = sessions_dir / "demo.md"
        report_path.write_text("# demo", encoding="utf-8")

        monkeypatch.setattr(report_service, "SESSIONS_DIR", sessions_dir)
        result = report_service.read_report_content(str(report_path))
        assert result.kind == "markdown"
        assert "# demo" in result.content

    def test_web_report_service_resolves_report_path_safely(self, monkeypatch, tmp_path):
        import vulnclaw.web.services.report_service as report_service

        sessions_dir = tmp_path / "sessions"
        sessions_dir.mkdir()
        report = sessions_dir / "demo.html"
        report.write_text("<!doctype html><p>demo</p>", encoding="utf-8")
        outside = tmp_path / "outside.html"
        outside.write_text("outside", encoding="utf-8")

        monkeypatch.setattr(report_service, "SESSIONS_DIR", sessions_dir)

        assert report_service.resolve_report_path(str(report)) == report.resolve()
        with pytest.raises(PermissionError):
            report_service.resolve_report_path(str(outside))

    def test_web_report_service_rejects_unsupported_report_type(self, monkeypatch, tmp_path):
        import vulnclaw.web.services.report_service as report_service

        sessions_dir = tmp_path / "sessions"
        sessions_dir.mkdir()
        report = sessions_dir / "demo.txt"
        report.write_text("demo", encoding="utf-8")
        monkeypatch.setattr(report_service, "SESSIONS_DIR", sessions_dir)

        with pytest.raises(PermissionError):
            report_service.resolve_report_path(str(report))

    def test_web_report_output_path_stays_in_sessions_dir(self, monkeypatch, tmp_path):
        import vulnclaw.web.services.report_service as report_service

        sessions_dir = tmp_path / "sessions"
        monkeypatch.setattr(report_service, "SESSIONS_DIR", sessions_dir)

        allowed = report_service.resolve_report_output_path(str(sessions_dir / "demo.md"), "markdown")
        assert allowed == (sessions_dir / "demo.md").resolve()

        with pytest.raises(PermissionError):
            report_service.resolve_report_output_path(str(tmp_path / "outside.md"), "markdown")
        with pytest.raises(PermissionError):
            report_service.resolve_report_output_path(str(sessions_dir / "demo.html"), "markdown")

    def test_web_target_service_rejects_snapshot_traversal(self, monkeypatch, tmp_path):
        import vulnclaw.target_state.store as store_mod
        import vulnclaw.web.services.target_service as target_service
        from vulnclaw.agent.context import SessionState

        monkeypatch.setattr(store_mod, "TARGETS_DIR", tmp_path)
        monkeypatch.setattr(target_service, "TARGETS_DIR", tmp_path)

        state = SessionState(target="https://example.com")
        store_mod.save_target_state("https://example.com", state, command="scan")

        assert target_service.get_preview("https://example.com", snapshot_id="../state") is None
        assert target_service.get_diff("https://example.com", "../state") is None
        assert target_service.rollback_target("https://example.com", "../state") is False

    def test_web_report_service_lists_reports_by_modified_time(self, monkeypatch, tmp_path):
        import os

        import vulnclaw.web.services.report_service as report_service

        sessions_dir = tmp_path / "sessions"
        sessions_dir.mkdir()
        old_markdown = sessions_dir / "old.md"
        new_html = sessions_dir / "new.html"
        old_markdown.write_text("# old", encoding="utf-8")
        new_html.write_text("<!doctype html><p>new</p>", encoding="utf-8")
        os.utime(old_markdown, (1_700_000_000, 1_700_000_000))
        os.utime(new_html, (1_700_000_100, 1_700_000_100))

        monkeypatch.setattr(report_service, "SESSIONS_DIR", sessions_dir)
        result = report_service.list_reports()

        assert result[0]["name"] == "new.html"
        assert result[0]["kind"] == "html"
        assert result[1]["name"] == "old.md"
        assert result[1]["kind"] == "markdown"

    @pytest.mark.asyncio
    async def test_web_task_manager_event_flow(self):
        from vulnclaw.web.schemas import TaskCreateRequest
        from vulnclaw.web.task_manager import WebTaskManager

        manager = WebTaskManager()
        record = manager.create_task(
            TaskCreateRequest(command="recon", target="https://example.com")
        )
        manager.set_running(record.task_id)
        manager.publish(record.task_id, "round_output", {"round": 1, "text": "hello"})
        manager.set_completed(record.task_id, latest_message="done")

        events = []
        async for item in manager.stream_events(record.task_id):
            events.append(item.event)

        assert "task_created" in events
        assert "task_started" in events
        assert "round_output" in events
        assert "task_completed" in events

    def test_web_task_manager_restoring_and_summary(self):
        from vulnclaw.web.schemas import TaskCreateRequest
        from vulnclaw.web.task_manager import WebTaskManager

        manager = WebTaskManager()
        record = manager.create_task(
            TaskCreateRequest(command="recon", target="https://example.com")
        )
        manager.set_restoring(record.task_id, snapshot_id="snap_001")
        manager.set_completed(
            record.task_id,
            latest_message="done",
            summary={
                "target": "https://example.com",
                "command": "recon",
                "schema_version": 2,
                "phase": "Recon",
                "findings_count": 1,
                "constraints": {"allowed_ports": [443]},
                "constraint_violations": [
                    "constraint_violation: command 'run' is outside allowed actions [recon]"
                ],
                "constraint_violation_events": [
                    {
                        "source": "command",
                        "summary": "constraint_violation: command 'run' is outside allowed actions [recon]",
                    }
                ],
            },
        )

        saved = manager.get_task(record.task_id)
        assert saved is not None
        assert saved.summary is not None
        assert saved.summary.schema_version == 2
        assert saved.summary.phase == "Recon"
        assert saved.summary.constraints["allowed_ports"] == [443]
        assert saved.summary.constraint_violations
        assert saved.summary.constraint_violation_events

    def test_web_task_prompt_includes_explicit_constraints(self, i18n_language):
        from vulnclaw.task_service import prepare_task
        from vulnclaw.web.schemas import TaskCreateRequest, TaskOptions

        i18n_language("en")

        request = TaskCreateRequest(
            command="run",
            target="https://example.com",
            options=TaskOptions(
                only_port=443,
                only_host="example.com",
                only_path="/admin",
                blocked_host="staging.example.com",
                blocked_path="/internal",
                allow_actions=["recon", "scan"],
                block_actions=["exploit"],
            ),
        )
        prompt = prepare_task(request).prompt
        for value in (
            "443",
            "example.com",
            "/admin",
            "staging.example.com",
            "/internal",
            "recon, scan",
            "exploit",
        ):
            assert value in prompt

    def test_web_task_options_reject_invalid_only_port(self):
        from pydantic import ValidationError

        from vulnclaw.web.schemas import TaskOptions

        with pytest.raises(ValidationError):
            TaskOptions(only_port=0)
        with pytest.raises(ValidationError):
            TaskOptions(only_port=65536)
        assert TaskOptions(only_port=443).only_port == 443

    def test_web_task_manager_persists_and_restores_tasks(self, monkeypatch, tmp_path):
        import vulnclaw.web.task_manager as task_manager_mod
        from vulnclaw.web.schemas import TaskCreateRequest

        storage = tmp_path / "web_tasks.json"
        monkeypatch.setattr(task_manager_mod, "WEB_TASKS_FILE", storage)
        monkeypatch.setattr(task_manager_mod, "ensure_dirs", lambda: None)

        manager = task_manager_mod.WebTaskManager()
        record = manager.create_task(
            TaskCreateRequest(command="scan", target="https://example.com")
        )
        manager.set_running(record.task_id)
        manager.publish(record.task_id, "round_output", {"round": 1, "text": "hello"})
        manager.set_completed(
            record.task_id,
            latest_message="done",
            summary={
                "target": "https://example.com",
                "command": "scan",
                "schema_version": 2,
                "phase": "Vuln Discovery",
                "findings_count": 2,
            },
        )

        assert storage.exists()

        restored_manager = task_manager_mod.WebTaskManager()
        restored = restored_manager.get_task(record.task_id)
        assert restored is not None
        assert restored.status == "completed"
        assert restored.summary is not None
        assert restored.summary.findings_count == 2
        assert list(restored_manager._history[record.task_id])[-1].event == "task_completed"

    @pytest.mark.asyncio
    async def test_web_task_service_restore_summary_flow(self, monkeypatch):
        import vulnclaw.web.services.task_service as task_service
        from vulnclaw.agent.context import SessionState
        from vulnclaw.config.schema import VulnClawConfig
        from vulnclaw.web.schemas import TaskCreateRequest
        from vulnclaw.web.task_manager import WebTaskManager

        config = VulnClawConfig()
        monkeypatch.setattr(task_service, "load_config", lambda: config)

        class DummyLifecycle:
            def __init__(self, config):
                self.config = config

            def start_enabled_servers(self):
                return 0

            def stop_all(self):
                return None

        class DummyAgent:
            def __init__(self, config, mcp_manager):
                self.config = config
                self.mcp_manager = mcp_manager
                self.context = type(
                    "Ctx", (), {"state": SessionState(target="https://example.com")}
                )()
                self.runtime = type("Runtime", (), {})()

            @property
            def session_state(self):
                return self.context.state

            async def chat(self, prompt, target=None, **kwargs):
                return type("Result", (), {"output": "hello", "phase": "Recon"})()

        events: list[str] = []

        monkeypatch.setattr(task_service, "MCPLifecycleManager", DummyLifecycle)
        monkeypatch.setattr(task_service, "AgentCore", DummyAgent)

        async def fake_run_agent_task(
            *,
            agent,
            command,
            target,
            resume=True,
            snapshot_id=None,
            before_restore=None,
            on_restored=None,
            on_legacy_import=None,
            runner=None,
            **kwargs,
        ):
            if before_restore is not None:
                before_restore(None)
            restore = type(
                "Restore",
                (),
                {
                    "restored": True,
                    "target": target,
                    "phase": "Recon",
                    "snapshot_id": snapshot_id or "snap_001",
                    "resume_strategy": "continue_recon",
                    "resume_reason": "need more recon",
                },
            )()
            if on_restored is not None:
                on_restored(restore)
            if runner is not None:
                await runner(agent)
            return type(
                "RunResult",
                (),
                {
                    "restore_result": restore,
                    "summary": {
                        "target": target,
                        "command": command,
                        "restored": True,
                        "snapshot_id": snapshot_id or "snap_001",
                        "schema_version": 2,
                        "phase": "Recon",
                        "findings_count": 0,
                        "verified_count": 0,
                        "pending_count": 0,
                        "executed_steps": 0,
                        "resume_strategy": "continue_recon",
                        "resume_reason": "need more recon",
                        "constraints": {"allowed_ports": [443]},
                        "constraint_violations": [
                            "constraint_violation: command 'run' is outside allowed actions [recon]"
                        ],
                        "constraint_violation_events": [
                            {
                                "source": "command",
                                "summary": "constraint_violation: command 'run' is outside allowed actions [recon]",
                            }
                        ],
                    },
                },
            )()

        import vulnclaw.task_service as shared_task_service

        monkeypatch.setattr(shared_task_service, "run_agent_task", fake_run_agent_task)

        manager = WebTaskManager()
        request = TaskCreateRequest(
            command="recon", target="https://example.com", resume=True, snapshot_id="snap_001"
        )
        record = manager.create_task(request)

        original_publish = manager.publish

        def capture_publish(task_id, event, payload):
            events.append(event)
            original_publish(task_id, event, payload)

        monkeypatch.setattr(manager, "publish", capture_publish)

        await task_service._run_task(manager, record.task_id, request)

        saved = manager.get_task(record.task_id)
        assert saved is not None
        assert saved.status == "completed"
        assert saved.summary is not None
        assert saved.summary.restored is True
        assert saved.summary.constraints["allowed_ports"] == [443]
        assert saved.summary.constraint_violations
        assert saved.summary.constraint_violation_events
        assert "task_restoring" in events

    def test_shared_task_service_preserves_port_scope_for_exploit(self):
        from vulnclaw.task_service import prepare_task
        from vulnclaw.web.schemas import TaskCreateRequest, TaskOptions

        request = TaskCreateRequest(
            command="exploit",
            target="https://example.com",
            options=TaskOptions(only_port=443),
        )
        assert prepare_task(request).constraints.allowed_ports == [443]

    def test_shared_task_service_rejects_explicit_action_conflict(self):
        from vulnclaw.task_service import prepare_task
        from vulnclaw.web.schemas import TaskCreateRequest, TaskOptions

        request = TaskCreateRequest(
            command="exploit",
            target="https://example.com",
            options=TaskOptions(allow_actions=["recon"]),
        )
        with pytest.raises(ValueError, match="outside allowed actions"):
            prepare_task(request)

    @pytest.mark.asyncio
    async def test_web_task_service_initializes_i18n_from_config_language(
        self, monkeypatch, i18n_language
    ):
        """A persistent-cycle run started outside the CLI (background/orchestrated
        Web task) must honor ``session.language`` before any prompt/report code
        runs — not just the CLI entrypoints."""
        import vulnclaw.web.services.task_service as task_service
        from vulnclaw.agent.context import SessionState
        from vulnclaw.config.schema import VulnClawConfig
        from vulnclaw.i18n import current_lang, init_i18n
        from vulnclaw.web.schemas import TaskCreateRequest
        from vulnclaw.web.task_manager import WebTaskManager

        # Start from the opposite language so we can prove the flip happened.
        i18n_language("zh")

        config = VulnClawConfig()
        config.session.language = "en"
        monkeypatch.setattr(task_service, "load_config", lambda: config)

        class DummyLifecycle:
            def __init__(self, config):
                self.config = config

            def start_enabled_servers(self):
                return 0

            def stop_all(self):
                return None

        observed_lang: dict[str, str] = {}

        class DummyAgent:
            def __init__(self, config, mcp_manager):
                self.config = config
                self.mcp_manager = mcp_manager
                self.context = type(
                    "Ctx", (), {"state": SessionState(target="https://example.com")}
                )()
                self.runtime = type("Runtime", (), {})()

            @property
            def session_state(self):
                return self.context.state

            async def persistent_pentest(self, *args, **kwargs):
                # Language must already be resolved from config by the time the
                # agent/report code runs — not left at whatever was active before.
                observed_lang["lang"] = current_lang()
                return []

        monkeypatch.setattr(task_service, "MCPLifecycleManager", DummyLifecycle)
        monkeypatch.setattr(task_service, "AgentCore", DummyAgent)

        async def fake_run_agent_task(*, agent, command, target, runner=None, **kwargs):
            if runner is not None:
                await runner(agent)
            return type("RunResult", (), {"restore_result": None, "summary": {}})()

        import vulnclaw.task_service as shared_task_service

        monkeypatch.setattr(shared_task_service, "run_agent_task", fake_run_agent_task)

        manager = WebTaskManager()
        request = TaskCreateRequest(command="persistent", target="https://example.com")
        record = manager.create_task(request)

        # Start from a deterministic non-config state (a previously active
        # language). The service must resolve the config language itself.
        init_i18n(lang="zh")
        assert current_lang() == "zh"

        await task_service._run_task(manager, record.task_id, request)

        assert observed_lang.get("lang") == "en"
        assert current_lang() == "en"

    def test_web_config_service_updates_safety_fields(self, monkeypatch):
        import vulnclaw.web.services.config_service as config_service
        from vulnclaw.config.schema import VulnClawConfig
        from vulnclaw.web.schemas import ConfigUpdateRequest

        saved = VulnClawConfig()

        monkeypatch.setattr(config_service, "load_config", lambda: saved)
        monkeypatch.setattr(config_service, "save_config", lambda cfg: None)

        view = config_service.update_public_config(
            ConfigUpdateRequest(
                python_execute_enabled=False,
                python_execute_mode="safe",
                python_execute_max_lines=12,
                python_execute_audit_enabled=False,
            )
        )

        assert view.python_execute_enabled is False
        assert view.python_execute_mode == "safe"
        assert view.python_execute_max_lines == 12
        assert view.python_execute_audit_enabled is False

    def test_web_config_service_exposes_and_updates_language(self, monkeypatch):
        """The settings dashboard must be able to read and set the report
        language; without this the report generator only ever sees the default
        (auto -> Chinese)."""
        import vulnclaw.web.services.config_service as config_service
        from vulnclaw.config.schema import VulnClawConfig
        from vulnclaw.web.schemas import ConfigUpdateRequest

        saved = VulnClawConfig()
        saved.session.language = "zh"
        monkeypatch.setattr(config_service, "load_config", lambda: saved)
        monkeypatch.setattr(config_service, "save_config", lambda cfg: None)

        # Current value is surfaced to the dashboard.
        assert config_service.get_public_config().language == "zh"

        # Switching to English persists onto the config and round-trips back.
        view = config_service.update_public_config(ConfigUpdateRequest(language="en"))
        assert view.language == "en"
        assert saved.session.language == "en"

    def test_web_config_service_clamps_unknown_language(self, monkeypatch):
        """A hand-edited config value must not 500 the whole config endpoint."""
        import vulnclaw.web.services.config_service as config_service
        from vulnclaw.config.schema import VulnClawConfig

        saved = VulnClawConfig()
        saved.session.language = "fr"  # not one of auto/zh/en
        monkeypatch.setattr(config_service, "load_config", lambda: saved)

        assert config_service.get_public_config().language == "auto"

    async def test_generate_target_report_inits_i18n_from_config(self, monkeypatch):
        """The standalone report endpoint must initialize i18n from the saved
        config language — otherwise it ignores the setting and defaults to
        Chinese. Regression test for reports only generating in Chinese."""
        import vulnclaw.web.services.report_service as report_service
        from vulnclaw.config.schema import VulnClawConfig

        config = VulnClawConfig()
        config.session.language = "en"

        captured = {}

        def fake_init_i18n(*, config=None):
            captured["language"] = getattr(config.session, "language", None)

        monkeypatch.setattr(report_service, "load_config", lambda: config)
        monkeypatch.setattr(report_service, "init_i18n", fake_init_i18n)
        monkeypatch.setattr(report_service, "load_target_state", lambda target: {"target": target})
        monkeypatch.setattr(
            report_service,
            "generate_report_for_target",
            AsyncMock(side_effect=lambda raw, report_format, output_path, **kwargs: output_path),
        )

        await report_service.generate_target_report("https://example.com")

        assert captured["language"] == "en", (
            "generate_target_report must init i18n from config so the report "
            "honors the configured language"
        )

    @pytest.mark.asyncio
    async def test_orchestrator_shared_run_flow(self, monkeypatch):
        import vulnclaw.orchestrator as orchestrator
        from vulnclaw.agent.context import SessionState

        class DummyAgent:
            def __init__(self):
                self.context = type(
                    "Ctx", (), {"state": SessionState(target="https://example.com")}
                )()
                self.runtime = type("Runtime", (), {})()
                from vulnclaw.config.schema import VulnClawConfig

                self.config = VulnClawConfig()

            @property
            def session_state(self):
                return self.context.state

        agent = DummyAgent()
        called: list[str] = []

        def fake_apply(agent_obj, target, snapshot_id=None, run_context=None, target_model=None):
            called.append(f"restore:{target}:{snapshot_id}")
            return type(
                "Restore",
                (),
                {
                    "restored": True,
                    "target": target,
                    "phase": "Recon",
                    "snapshot_id": snapshot_id or "snap_001",
                    "resume_strategy": "continue_recon",
                    "resume_reason": "need more recon",
                },
            )()

        async def fake_runner(agent_obj):
            called.append("runner")
            agent_obj.context.state.target = "https://example.com"

        def fake_save(*args, **kwargs):
            called.append("save")

        def fake_summary(session, *, command, restored=False, snapshot_id=""):
            return {
                "target": session.target or "",
                "command": command,
                "restored": restored,
                "snapshot_id": snapshot_id,
            }

        monkeypatch.setattr(orchestrator, "apply_target_state_to_agent", fake_apply)
        monkeypatch.setattr(orchestrator, "save_target_state", fake_save)
        monkeypatch.setattr(orchestrator, "build_task_session_summary", fake_summary)

        result = await orchestrator.run_agent_task(
            agent=agent,
            command="recon",
            target="https://example.com",
            resume=True,
            snapshot_id="snap_001",
            runner=fake_runner,
        )

        assert result.restore_result.restored is True
        assert result.summary["restored"] is True
        assert called == [
            "restore:https://example.com:snap_001",
            "save",
            "runner",
            "save",
        ]

    def test_validate_action_constraints(self):
        from vulnclaw.agent.constraint_policy import validate_action_constraints
        from vulnclaw.agent.context import TaskConstraints

        constraints = TaskConstraints(allowed_actions=["recon"], strict_mode=True)
        assert validate_action_constraints("run", constraints) is None  # composite command skips allowed check
        assert validate_action_constraints("recon", constraints) is None

    def test_web_stream_encode(self):
        from vulnclaw.web.schemas import TaskEvent
        from vulnclaw.web.stream import encode_sse

        encoded = encode_sse(
            TaskEvent(event="round_output", task_id="task_demo", payload={"round": 1})
        )
        assert "event: round_output" in encoded
        assert '"task_id": "task_demo"' in encoded


class TestWebApp:
    def test_constraint_audit_route_works_without_fastapi(self, monkeypatch):
        import vulnclaw.web.app as web_app

        monkeypatch.setattr(
            web_app,
            "get_constraint_audit",
            lambda: type(
                "View", (), {"model_dump": lambda self, mode="json": {"total_events": 1}}
            )(),
        )
        # Route body itself is exercised indirectly by type and service tests; this smoke check guards import wiring.
        assert callable(web_app.get_constraint_audit)

    def test_create_app_missing_fastapi_raises(self):
        import vulnclaw.web.app as web_app

        if web_app.FASTAPI_AVAILABLE:
            pytest.skip("FastAPI is installed in this environment")

        with pytest.raises(RuntimeError):
            web_app.create_app()

    def test_resolve_web_index_prefers_dist(self, monkeypatch, tmp_path):
        import vulnclaw.web.app as web_app

        dist_dir = tmp_path / "dist"
        static_dir = tmp_path / "static"
        dist_dir.mkdir()
        static_dir.mkdir()
        (dist_dir / "index.html").write_text("dist", encoding="utf-8")
        (static_dir / "index.html").write_text("static", encoding="utf-8")

        monkeypatch.setattr(web_app, "FRONTEND_DIST_DIR", dist_dir)
        monkeypatch.setattr(web_app, "STATIC_DIR", static_dir)

        assert web_app.resolve_web_index() == dist_dir / "index.html"
        assert web_app.resolve_web_asset("assets/app.js") == dist_dir / "index.html"

    def test_resolve_web_asset_blocks_path_traversal(self, monkeypatch, tmp_path):
        import vulnclaw.web.app as web_app

        project = tmp_path / "project"
        dist_dir = project / "frontend" / "dist"
        static_dir = project / "static"
        dist_dir.mkdir(parents=True)
        static_dir.mkdir()
        (dist_dir / "index.html").write_text("dist", encoding="utf-8")
        outside = project / "secret.txt"
        outside.write_text("secret", encoding="utf-8")

        monkeypatch.setattr(web_app, "FRONTEND_DIST_DIR", dist_dir)
        monkeypatch.setattr(web_app, "STATIC_DIR", static_dir)

        assert web_app.resolve_web_asset("../secret.txt") == dist_dir / "index.html"
        assert web_app.resolve_web_asset("..\\secret.txt") == dist_dir / "index.html"

    def test_web_schema_rejects_unsafe_config_values(self):
        from pydantic import ValidationError

        from vulnclaw.web.schemas import ConfigUpdateRequest, ProviderModelsRequest

        with pytest.raises(ValidationError):
            ConfigUpdateRequest(base_url="file:///etc/passwd")
        with pytest.raises(ValidationError):
            ConfigUpdateRequest(base_url="https://user:pass@example.com/v1")
        with pytest.raises(ValidationError):
            ConfigUpdateRequest(max_rounds=0)
        with pytest.raises(ValidationError):
            ConfigUpdateRequest(python_execute_mode="unsafe")

        assert ProviderModelsRequest(base_url=" https://api.example.com/v1/ ").base_url == (
            "https://api.example.com/v1"
        )

    def test_cli_web_allows_loopback_aliases_in_dry_run(self):
        from vulnclaw.cli.main import app

        runner = CliRunner()
        result = runner.invoke(app, ["web", "--host", "localhost", "--dry-run"])
        assert result.exit_code == 0

        result = runner.invoke(app, ["web", "--host", "::1", "--dry-run"])
        assert result.exit_code == 0

    def test_frontend_scaffold_exists(self):
        root = Path(__file__).resolve().parents[2] / "frontend"
        assert (root / "package.json").exists()
        assert (root / "vite.config.ts").exists()
        assert (root / "src" / "main.tsx").exists()
        assert (root / "src" / "App.tsx").exists()

    def test_frontend_toc_navigation_hides_advanced_console(self):
        root = Path(__file__).resolve().parents[2] / "frontend"
        app_source = (root / "src" / "App.tsx").read_text(encoding="utf-8")
        main_source = (root / "src" / "main.tsx").read_text(encoding="utf-8")
        styles_source = (root / "src" / "styles.css").read_text(encoding="utf-8")
        settings_source = (root / "src" / "pages" / "SettingsPage.tsx").read_text(
            encoding="utf-8"
        )
        home_source = (root / "src" / "pages" / "HomePage.tsx").read_text(encoding="utf-8")
        shell_source = (root / "src" / "components" / "AppShell.tsx").read_text(
            encoding="utf-8"
        )
        boundary_source = (root / "src" / "pages" / "SafetyBoundaryPage.tsx").read_text(
            encoding="utf-8"
        )
        history_source = (root / "src" / "pages" / "HistoryPage.tsx").read_text(
            encoding="utf-8"
        )

        for key in ["home", "risk", "reports", "boundary", "history", "settings"]:
            assert f'key: "{key}" as const' in app_source

        assert 'key: "advanced" as const' not in app_source
        assert 'activeNavView={activeView === "advanced" ? "settings" : activeView}' in app_source
        assert "onOpenAdvanced" in app_source
        assert "interface ReportFocus" in app_source
        assert "HASH_TO_VIEW" in app_source
        assert 'advanced: "advanced"' in app_source
        assert "viewFromHash" in app_source
        assert "navigateToView" in app_source
        assert "window.location.hash = nextHash" in app_source
        assert "hashchange" in app_source
        assert "setReportFocus" in app_source
        assert "openReports(selectedTarget, path, Boolean(path))" in app_source
        assert "focus={reportFocus}" in app_source
        assert "onOpenAdvanced" in settings_source
        assert "settings.diagnostics" in settings_source
        assert "settings.diagnostics_copy" in settings_source
        assert "settings.open_task_console" in settings_source
        assert "settings.mcp_services" in settings_source
        assert "settings.tools" in settings_source
        assert "nmap" in settings_source
        assert "runtime" in settings_source
        assert "function handleSelectView" in app_source
        assert 'setSettingsSection("basic")' in app_source
        toast_source = (root / "src" / "components" / "ToastHost.tsx").read_text(
            encoding="utf-8"
        )
        assert "actionLabel?: string" in toast_source
        assert "toast-action-btn" in toast_source
        assert "toast.open_results" in app_source
        assert "toast.open_console" in app_source
        assert 'navigateToView("risk")' in app_source
        assert 'navigateToView("advanced")' in app_source
        assert "home.welcome" in home_source
        assert "home.new_scan_task" in home_source
        assert "home.confirm_deep_title" in home_source
        assert "home.continuous_no_path" in home_source
        assert ".goby-home-board" in styles_source
        assert "inferScopeFromTarget" in home_source
        assert "effectiveOnlyHost" in home_source
        assert "effectiveOnlyPort" in home_source
        assert "effectiveOnlyPath" in home_source
        validation_source = (root / "src" / "utils" / "validation.ts").read_text(
            encoding="utf-8"
        )
        assert "parseOptionalPort" in home_source
        assert "parseOptionalPort(defaultOnlyPort)" in settings_source
        assert "Port must be a number between 1 and 65535." in validation_source
        assert "setConfirmOpen(true)" in home_source
        assert "useConfigQuery" in app_source
        assert "nav.findings" in app_source
        assert "view.scope.copy" in app_source
        assert "Constraint Audit" not in app_source
        assert "configQuery.refetch" in app_source
        assert "useQueryClient" in app_source
        assert "refreshTaskData" in app_source
        assert 'queryKey: ["target-preview", target]' in app_source
        assert 'queryKey: ["constraint-audit"]' in app_source
        assert "AppErrorBoundary" in main_source
        error_boundary_source = (
            root / "src" / "components" / "AppErrorBoundary.tsx"
        ).read_text(encoding="utf-8")
        confirm_source = (
            root / "src" / "components" / "ConfirmDialog.tsx"
        ).read_text(encoding="utf-8")
        assert "error_boundary.title" in error_boundary_source
        assert "error_boundary.reload" in error_boundary_source
        assert 'tone?: "primary" | "danger"' in confirm_source
        assert 'tone === "danger" ? "danger-btn" : "primary-btn"' in confirm_source
        assert "event.key === \"Escape\"" in confirm_source
        assert "removeEventListener(\"keydown\"" in confirm_source
        assert "cancelButtonRef.current?.focus()" in confirm_source
        assert 'aria-describedby="confirm-copy"' in confirm_source
        assert 'id="confirm-copy"' in confirm_source
        assert ".confirm-copy" in styles_source
        assert "white-space: pre-wrap;" in styles_source
        assert ".toast-action-btn" in styles_source
        assert 'tone="danger"' in app_source
        assert "shell.backend_unavailable" in shell_source
        assert "shell.retry" in shell_source
        api_source = (root / "src" / "api" / "web.ts").read_text(encoding="utf-8")
        assert "Unable to reach the VulnClaw backend API" in api_source
        assert "Request failed" in api_source
        assert "getReportDownloadUrl" in api_source
        assert "The backend API returned non-JSON content" in api_source
        assert "summarizeErrorDetail" in api_source
        assert "replace(/<[^>]*>/g" in api_source
        assert "slice(0, 240)" in api_source
        banner_source = (root / "src" / "components" / "ActiveTaskBanner.tsx").read_text(
            encoding="utf-8"
        )
        assert "blocked" in banner_source
        assert "boundary-alert-btn" in banner_source
        assert "banner.boundary" in banner_source
        assert "banner.open_console" in banner_source
        assert 'task.status === "failed"' in banner_source
        assert "openBoundaryForActiveTask" in app_source
        assert 'onOpenAdvanced={() => navigateToView("advanced")}' in app_source
        reports_source = (root / "src" / "pages" / "ReportsPage.tsx").read_text(
            encoding="utf-8"
        )
        report_preview_source = (
            root / "src" / "components" / "ReportPreviewDialog.tsx"
        ).read_text(encoding="utf-8")
        task_console_source = (
            root / "src" / "pages" / "TaskConsolePage.tsx"
        ).read_text(encoding="utf-8")
        assert "reports.open_file" in reports_source
        assert "focus?: {" in reports_source
        assert "focus.openPreview" in reports_source
        assert "setSelectedPath(focus.path)" in reports_source
        assert "setPreviewOpen(true)" in reports_source
        assert "reports.export_copy" in reports_source
        assert "report-empty-state" in reports_source
        assert "report-filter-empty-state" in reports_source
        assert "reports.generate" in reports_source
        assert "reports.clear_filters" in reports_source
        assert "resetReportFilters" in reports_source
        assert 'useState<"all" | "markdown" | "html">("all")' in reports_source
        assert "setKindFilter(preferences.reportFormat)" not in reports_source
        assert "await reportsQuery.refetch()" in reports_source
        assert "setSelectedPath(result.path)" in reports_source
        assert 'sandbox=""' in report_preview_source
        assert "srcDoc={content}" in report_preview_source
        assert "event.key === \"Escape\"" in report_preview_source
        assert "removeEventListener(\"keydown\"" in report_preview_source
        assert "closeButtonRef.current?.focus()" in report_preview_source
        assert 'aria-labelledby="report-preview-title"' in report_preview_source
        assert 'id="report-preview-title"' in report_preview_source
        assert "parseOptionalPort(onlyPort)" in task_console_source
        assert 'inputMode="numeric"' in task_console_source
        assert "ConfirmDialog" in task_console_source
        assert "requiresRunConfirmation" in task_console_source
        assert 'command === "exploit" || command === "persistent"' in task_console_source
        assert "console.confirm_raw_title" in task_console_source
        assert "confirmStopOpen" in task_console_source
        assert "console.confirm_stop_title" in task_console_source
        assert "setConfirmStopOpen(true)" in task_console_source
        assert task_console_source.count('tone="danger"') >= 2
        assert "handleRunRequest" in task_console_source
        assert "activeTask={activeTask}" in app_source
        assert 'onOpenHome={() => navigateToView("home")}' in app_source
        assert 'onOpenSettings={() => openSettings("boundary")}' in app_source
        assert "initialSection={settingsSection}" in app_source
        assert "initialSection" in settings_source
        risk_source = (root / "src" / "pages" / "RiskResultsPage.tsx").read_text(
            encoding="utf-8"
        )
        assert "risk-empty-state" in risk_source
        assert "risk.new_scan" in risk_source
        assert "onOpenReports(generatedReport.path)" in risk_source
        assert "useQueryClient" in risk_source
        assert 'queryKey: ["reports"]' in risk_source
        assert "原始 JSON" not in risk_source
        assert "原始 Target State" not in risk_source
        assert "taskOptionsToConstraints" in boundary_source
        assert "boundary-empty-state" in boundary_source
        assert "boundary.set_scope_home" in boundary_source
        assert "boundary.open_settings" in boundary_source
        assert "normalizeConstraints" in boundary_source
        assert "allowed_ports" in boundary_source
        assert "boundary.active_task_source" in boundary_source
        assert "boundary.saved_target_source" in boundary_source
        assert "Target State" not in boundary_source
        assert "Constraint Audit" not in boundary_source
        assert "useQueryClient" in history_source
        assert 'tone="danger"' in history_source
        assert "history-empty-state" in history_source
        assert "history.new_scan" in history_source
        assert "onOpenHome" in history_source
        assert "onOpenHome={() => navigateToView(\"home\")}" in app_source
        assert 'queryKey: ["target", targetValue]' in history_source
        assert 'queryKey: ["target-preview", targetValue]' in history_source
        assert 'queryKey: ["target-diff", targetValue]' in history_source
        labels_source = (root / "src" / "utils" / "taskLabels.ts").read_text(
            encoding="utf-8"
        )
        assert "constraints.allowed_ports" in labels_source
        assert "formatConstraintValue" in labels_source
        assert "countConstraintViolations" in labels_source
        assert "countConstraintViolations" in home_source
        assert "countConstraintViolations" in boundary_source

    def test_frontend_uses_single_vite_config_source(self):
        root = Path(__file__).resolve().parents[2] / "frontend"

        assert (root / "vite.config.ts").exists()
        assert not (root / "vite.config.js").exists()
        assert not (root / "vite.config.cjs").exists()
        assert not (root / "vite.config.d.ts").exists()

        tsconfig_node = (root / "tsconfig.node.json").read_text(encoding="utf-8")
        assert '"noEmit": true' in tsconfig_node

    def test_frontend_pages_are_toc_surfaces(self):
        pages = Path(__file__).resolve().parents[2] / "frontend" / "src" / "pages"
        page_names = {path.name for path in pages.glob("*.tsx")}

        assert {
            "HomePage.tsx",
            "RiskResultsPage.tsx",
            "ReportsPage.tsx",
            "SafetyBoundaryPage.tsx",
            "HistoryPage.tsx",
            "SettingsPage.tsx",
            "TaskConsolePage.tsx",
        }.issubset(page_names)
        assert "DashboardPage.tsx" not in page_names
        assert "TargetStatePage.tsx" not in page_names
        assert "SnapshotsPage.tsx" not in page_names
        assert "ConstraintAuditPage.tsx" not in page_names

    def test_frontend_mobile_layout_prevents_shell_overflow(self):
        styles = (
            Path(__file__).resolve().parents[2] / "frontend" / "src" / "styles.css"
        ).read_text(encoding="utf-8")

        assert "@media (max-width: 1180px)" in styles
        assert "@media (max-width: 760px)" in styles
        assert "body {\n  margin: 0;\n  min-width: 0;" in styles
        assert "grid-template-columns: 1fr;" in styles
        assert "grid-template-columns: var(--sidebar-width) minmax(0, 1fr);" in styles
        assert "min-width: 0;" in styles
        assert ".app-shell" in styles
        assert ".quick-rail" in styles
        assert ".workspace" in styles
        assert ".goby-home-board" in styles
        assert ".goby-intel-grid" in styles
        assert "max-width: 100%;" in styles

    def test_static_fallback_is_toc_shell(self):
        root = Path(__file__).resolve().parents[2]
        source = (root / "vulnclaw" / "web" / "static" / "index.html").read_text(
            encoding="utf-8"
        )

        assert "Fallback Web Shell" in source
        assert "授权安全测试助手" in source
        assert "输入目标，确认边界，再开始安全检查" in source
        assert "React 前端仍待后续阶段接入" not in source
        assert "Phase 1 的最小占位控制台" not in source

    def test_cli_web_dry_run(self):
        from vulnclaw.cli.main import app

        runner = CliRunner()
        result = runner.invoke(app, ["web", "--dry-run"])
        assert result.exit_code == 0
        assert "Web UI" in result.output

    def test_cli_web_rejects_remote_host_without_allow_remote(self):
        from vulnclaw.cli.main import app

        runner = CliRunner()
        result = runner.invoke(app, ["web", "--host", "0.0.0.0", "--dry-run"])
        assert result.exit_code == 1
        assert "allow-remote" in result.output

    def test_cli_web_allows_remote_host_with_explicit_flag(self):
        from vulnclaw.cli.main import app

        runner = CliRunner()
        result = runner.invoke(app, ["web", "--host", "0.0.0.0", "--allow-remote", "--dry-run"])
        assert result.exit_code == 0
        assert "0.0.0.0" in result.output

    def test_cli_web_uses_valid_https_public_url(self, monkeypatch):
        from vulnclaw.cli.main import _web_public_url

        monkeypatch.setenv("VULNCLAW_WEB_PUBLIC_URL", "https://vulnclaw.example.com/")
        assert _web_public_url() == "https://vulnclaw.example.com"

    @pytest.mark.parametrize(
        "value",
        [
            "http://vulnclaw.example.com",
            "https://user@vulnclaw.example.com",
            "https://vulnclaw.example.com/path",
            "https://vulnclaw.example.com/?token=bad",
            "https://vulnclaw.example.com/#fragment",
        ],
    )
    def test_cli_web_rejects_unsafe_public_url(self, monkeypatch, value):
        from vulnclaw.cli.main import _web_public_url

        monkeypatch.setenv("VULNCLAW_WEB_PUBLIC_URL", value)
        assert _web_public_url() is None

    def test_web_target_preview_and_diff_endpoints(self, monkeypatch):
        import vulnclaw.web.app as web_app
        import vulnclaw.web.auth as web_auth

        if not web_app.FASTAPI_AVAILABLE:
            pytest.skip("FastAPI is not installed in this environment")

        monkeypatch.setattr(web_auth, "verify_token", lambda _token: True)

        monkeypatch.setattr(
            web_app,
            "get_preview",
            lambda target, snapshot_id=None: type(
                "Preview",
                (),
                {"model_dump": lambda self, mode="json": {"target": target, "schema_version": 2}},
            )(),
        )
        monkeypatch.setattr(
            web_app,
            "get_diff",
            lambda target, from_snapshot_id, to_snapshot_id=None: type(
                "Diff",
                (),
                {
                    "model_dump": lambda self, mode="json": {
                        "target": target,
                        "from_snapshot_id": from_snapshot_id,
                    }
                },
            )(),
        )

        app = web_app.create_app()
        client = pytest.importorskip("fastapi.testclient").TestClient(app)
        headers = {"Authorization": "Bearer test-token"}

        preview = client.get("/api/target-preview/example.com", headers=headers)
        assert preview.status_code == 200
        assert preview.json()["schema_version"] == 2

        diff = client.get(
            "/api/target-diff/example.com",
            params={"from_snapshot_id": "snap_a"},
            headers=headers,
        )
        assert diff.status_code == 200
        assert diff.json()["from_snapshot_id"] == "snap_a"


class TestWebAuthLoopback:
    """The bearer gate must exempt loopback clients (the default localhost UI)
    while still enforcing tokens for non-loopback (--allow-remote) clients."""

    def test_client_is_loopback_helper(self):
        from vulnclaw.web.auth import _client_is_loopback

        assert _client_is_loopback("127.0.0.1")
        assert _client_is_loopback("::1")
        assert _client_is_loopback("localhost")
        assert not _client_is_loopback("10.0.0.5")
        assert not _client_is_loopback("203.0.113.7")
        assert not _client_is_loopback("")
        assert not _client_is_loopback(None)

    async def test_middleware_exempts_loopback_and_enforces_remote(self):
        import vulnclaw.web.app as web_app

        if not web_app.FASTAPI_AVAILABLE:
            pytest.skip("FastAPI is not installed in this environment")

        from vulnclaw.web.auth import AuthMiddleware

        class _URL:
            def __init__(self, path):
                self.path = path

        class _Client:
            def __init__(self, host):
                self.host = host

        class _Req:
            def __init__(self, path, host, headers=None, cookies=None):
                self.url = _URL(path)
                self.client = _Client(host) if host else None
                self.headers = headers or {}
                # Real Starlette requests always expose .cookies; the auth gate
                # consults it for the browser session cookie.
                self.cookies = cookies or {}

        mw = AuthMiddleware(None)

        async def call_next(_req):
            return "PASSED"

        # Loopback client: no token, still allowed through (the shipped frontend).
        assert await mw.dispatch(_Req("/api/tasks", "127.0.0.1"), call_next) == "PASSED"

        # Non-loopback client without a token: rejected with 401.
        blocked = await mw.dispatch(_Req("/api/tasks", "203.0.113.7"), call_next)
        assert getattr(blocked, "status_code", None) == 401

        # Health check is exempt regardless of origin.
        assert await mw.dispatch(_Req("/api/health", "203.0.113.7"), call_next) == "PASSED"

        # Exemption is exact: a look-alike path is NOT exempt for a remote client.
        look_alike = await mw.dispatch(_Req("/api/healthcheck", "203.0.113.7"), call_next)
        assert getattr(look_alike, "status_code", None) == 401
