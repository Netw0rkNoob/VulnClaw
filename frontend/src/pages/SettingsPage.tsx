import { useEffect, useMemo, useState } from "react";
import type { ConfigView } from "../types/api";
import { fetchProviderModels, updateConfig } from "../api/web";
import { SectionCard } from "../components/SectionCard";
import { useConfigQuery, useMcpDiagnosticsQuery, useProvidersQuery } from "../hooks/queries";
import { useT, type TFunction } from "../i18n";
import { formatActionLabel, formatActionList, formatMcpExecutionMode, formatMcpHealth } from "../utils/taskLabels";
import { loadUiPreferences, saveUiPreferences, type UiPreferences } from "../utils/preferences";
import { parseOptionalPort } from "../utils/validation";

type SettingsSection = "basic" | "ai" | "checks" | "boundary" | "data" | "python" | "diagnostics";

function buildSections(t: TFunction): Array<{ key: SettingsSection; title: string; copy: string }> {
  return [
    { key: "basic", title: t("settings.preferences"), copy: t("settings.preferences_copy") },
    { key: "ai", title: t("settings.model"), copy: t("settings.model_copy") },
    { key: "checks", title: t("settings.scan_policy"), copy: t("settings.scan_policy_copy") },
    { key: "boundary", title: t("settings.boundary"), copy: t("settings.boundary_copy") },
    { key: "data", title: t("settings.data"), copy: t("settings.data_copy") },
    { key: "python", title: t("settings.scripts"), copy: t("settings.scripts_copy") },
    { key: "diagnostics", title: t("settings.diagnostics"), copy: t("settings.diagnostics_copy") },
  ];
}

function buildActionOptions(t: TFunction) {
  return [
    { value: "recon", copy: t("home.action_recon_copy") },
    { value: "scan", copy: t("home.action_scan_copy") },
    { value: "exploit", copy: t("home.action_exploit_copy") },
    { value: "persistent", copy: t("home.action_persistent_copy") },
    { value: "post_exploitation", copy: t("home.action_post_exploit_copy") },
  ];
}

function buildPythonModes(t: TFunction) {
  return [
    { value: "safe", label: t("settings.safe_mode"), copy: t("settings.safe_mode_copy") },
    { value: "lab", label: t("settings.lab_mode"), copy: t("settings.lab_mode_copy") },
    { value: "trusted-local", label: t("settings.trusted_mode"), copy: t("settings.trusted_mode_copy") },
  ];
}

interface SettingsPageProps {
  initialSection?: SettingsSection;
  onOpenAdvanced: () => void;
}

export function SettingsPage({ initialSection = "basic", onOpenAdvanced }: SettingsPageProps) {
  const { t } = useT();
  const SECTIONS = useMemo(() => buildSections(t), [t]);
  const ACTION_OPTIONS = useMemo(() => buildActionOptions(t), [t]);
  const PYTHON_MODES = useMemo(() => buildPythonModes(t), [t]);
  const configQuery = useConfigQuery();
  const mcpQuery = useMcpDiagnosticsQuery();
  const providersQuery = useProvidersQuery();
  const [activeSection, setActiveSection] = useState<SettingsSection>(initialSection);
  const [provider, setProvider] = useState("openai");
  const [model, setModel] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [reportLanguage, setReportLanguage] = useState<ConfigView["language"]>("auto");
  const [models, setModels] = useState<string[]>([]);
  const [modelsLoading, setModelsLoading] = useState(false);
  const [modelsHint, setModelsHint] = useState<string | null>(null);
  const [freeOnly, setFreeOnly] = useState(false);
  const [outputDir, setOutputDir] = useState("");
  const [maxRounds, setMaxRounds] = useState(15);
  const [maxContextTokens, setMaxContextTokens] = useState(128000);
  const [contextAutoCompact, setContextAutoCompact] = useState(true);
  const [contextTriggerRatio, setContextTriggerRatio] = useState(0.7);
  const [contextTargetRatio, setContextTargetRatio] = useState(0.55);
  const [contextRecentGroups, setContextRecentGroups] = useState(12);
  const [contextSummaryTokens, setContextSummaryTokens] = useState(3500);
  const [contextOutputReserveTokens, setContextOutputReserveTokens] = useState(0);
  const [contextAuditEnabled, setContextAuditEnabled] = useState(true);
  const [persistentRounds, setPersistentRounds] = useState(100);
  const [persistentCycles, setPersistentCycles] = useState(10);
  const [showThinking, setShowThinking] = useState(false);
  const [pocVerifyEnabled, setPocVerifyEnabled] = useState(false);
  const [pythonExecuteEnabled, setPythonExecuteEnabled] = useState(true);
  const [pythonExecuteMode, setPythonExecuteMode] = useState("trusted-local");
  const [pythonExecuteMaxLines, setPythonExecuteMaxLines] = useState(50);
  const [pythonExecuteAuditEnabled, setPythonExecuteAuditEnabled] = useState(true);
  const [language, setLanguage] = useState<UiPreferences["language"]>("en-US");
  const [defaultCheckMode, setDefaultCheckMode] = useState<UiPreferences["defaultCheckMode"]>("standard");
  const [reportFormat, setReportFormat] = useState<UiPreferences["reportFormat"]>("markdown");
  const [showTechnicalLogs, setShowTechnicalLogs] = useState(false);
  const [defaultOnlyPort, setDefaultOnlyPort] = useState("");
  const [defaultOnlyHost, setDefaultOnlyHost] = useState("");
  const [defaultOnlyPath, setDefaultOnlyPath] = useState("");
  const [defaultBlockedHost, setDefaultBlockedHost] = useState("");
  const [defaultBlockedPath, setDefaultBlockedPath] = useState("");
  const [defaultAllowActions, setDefaultAllowActions] = useState<string[]>([]);
  const [defaultBlockActions, setDefaultBlockActions] = useState<string[]>([]);
  const [status, setStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    const preferences = loadUiPreferences();
    setLanguage(preferences.language);
    setDefaultCheckMode(preferences.defaultCheckMode);
    setReportFormat(preferences.reportFormat);
    setShowTechnicalLogs(preferences.showTechnicalLogs);
    setDefaultOnlyPort(preferences.defaultBoundary.onlyPort);
    setDefaultOnlyHost(preferences.defaultBoundary.onlyHost);
    setDefaultOnlyPath(preferences.defaultBoundary.onlyPath);
    setDefaultBlockedHost(preferences.defaultBoundary.blockedHost);
    setDefaultBlockedPath(preferences.defaultBoundary.blockedPath);
    setDefaultAllowActions(preferences.defaultBoundary.allowActions);
    setDefaultBlockActions(preferences.defaultBoundary.blockActions);
  }, []);

  useEffect(() => setActiveSection(initialSection), [initialSection]);

  useEffect(() => {
    if (!configQuery.data) return;
    setProvider(configQuery.data.provider);
    setModel(configQuery.data.model);
    setBaseUrl(configQuery.data.base_url);
    setReportLanguage(configQuery.data.language);
    setOutputDir(configQuery.data.output_dir);
    setMaxRounds(configQuery.data.max_rounds);
    setMaxContextTokens(configQuery.data.max_context_tokens);
    setContextAutoCompact(configQuery.data.context_auto_compact);
    setContextTriggerRatio(configQuery.data.context_compact_trigger_ratio);
    setContextTargetRatio(configQuery.data.context_compact_target_ratio);
    setContextRecentGroups(configQuery.data.context_recent_message_groups);
    setContextSummaryTokens(configQuery.data.context_summary_max_tokens);
    setContextOutputReserveTokens(configQuery.data.context_output_reserve_tokens);
    setContextAuditEnabled(configQuery.data.context_compaction_audit_enabled);
    setPersistentRounds(configQuery.data.persistent_rounds_per_cycle);
    setPersistentCycles(configQuery.data.persistent_max_cycles);
    setShowThinking(configQuery.data.show_thinking);
    setPocVerifyEnabled(configQuery.data.poc_verify_enabled);
    setPythonExecuteEnabled(configQuery.data.python_execute_enabled);
    setPythonExecuteMode(configQuery.data.python_execute_mode);
    setPythonExecuteMaxLines(configQuery.data.python_execute_max_lines);
    setPythonExecuteAuditEnabled(configQuery.data.python_execute_audit_enabled);
  }, [configQuery.data]);

  const activeMeta = useMemo(() => SECTIONS.find((section) => section.key === activeSection) ?? SECTIONS[0], [activeSection]);
  const saveButtonLabel = activeSection === "basic"
    ? t("settings.save_preferences")
    : activeSection === "boundary"
      ? t("settings.save_boundary")
      : t("settings.save_settings");

  const providers = providersQuery.data?.providers ?? [];
  const presetBaseUrls = providers.filter((preset) => preset.base_url);
  const isPresetBaseUrl = presetBaseUrls.some((preset) => preset.base_url === baseUrl);
  const currentPreset = providers.find((preset) => preset.id === provider);
  const supportsFreeFilter = provider === "openrouter" || provider === "opencode";
  const modelOptions = Array.from(
    new Set([...models, model, currentPreset?.default_model ?? ""].filter(Boolean)),
  );
  const isKnownModel = modelOptions.includes(model);

  function onProviderChange(id: string) {
    setProvider(id);
    const preset = providers.find((item) => item.id === id);
    if (preset && id !== "custom") {
      setBaseUrl(preset.base_url);
      setModel(preset.default_model);
    }
    setModels([]);
    setModelsHint(null);
    setFreeOnly(false);
  }

  async function handleRefreshModels() {
    setModelsLoading(true);
    setModelsHint(null);
    try {
      const res = await fetchProviderModels({
        provider,
        base_url: baseUrl,
        free_only: supportsFreeFilter ? freeOnly : false,
      });
      setModels(res.models);
      if (res.models.length && !model) {
        setModel(res.models[0]);
      }
      setModelsHint(
        res.models.length
          ? t("settings.models_loaded", { count: String(res.models.length) })
          : res.detail || t("settings.no_models"),
      );
    } catch (err) {
      setModelsHint(err instanceof Error ? err.message : t("settings.no_models"));
    } finally {
      setModelsLoading(false);
    }
  }

  function saveLocalPreferences() {
    saveUiPreferences({
      language,
      defaultCheckMode,
      reportFormat,
      showTechnicalLogs,
      defaultBoundary: {
        onlyPort: defaultOnlyPort,
        onlyHost: defaultOnlyHost,
        onlyPath: defaultOnlyPath,
        blockedHost: defaultBlockedHost,
        blockedPath: defaultBlockedPath,
        allowActions: defaultAllowActions,
        blockActions: defaultBlockActions,
      },
    });
  }

  async function handleSave() {
    try {
      setSaving(true);
      setError(null);
      setStatus(null);

      if (activeSection === "basic" || activeSection === "boundary") {
        if (activeSection === "boundary") parseOptionalPort(defaultOnlyPort);
        saveLocalPreferences();
        setStatus(activeSection === "boundary" ? t("settings.boundary_saved") : t("settings.preferences_saved"));
        return;
      }

      await updateConfig({
        provider,
        model,
        base_url: baseUrl,
        language: reportLanguage,
        output_dir: outputDir,
        max_rounds: maxRounds,
        max_context_tokens: maxContextTokens,
        context_auto_compact: contextAutoCompact,
        context_compact_trigger_ratio: contextTriggerRatio,
        context_compact_target_ratio: contextTargetRatio,
        context_recent_message_groups: contextRecentGroups,
        context_summary_max_tokens: contextSummaryTokens,
        context_output_reserve_tokens: contextOutputReserveTokens,
        context_compaction_mode: "structured",
        context_compaction_audit_enabled: contextAuditEnabled,
        persistent_rounds_per_cycle: persistentRounds,
        persistent_max_cycles: persistentCycles,
        show_thinking: showThinking,
        poc_verify_enabled: pocVerifyEnabled,
        python_execute_enabled: pythonExecuteEnabled,
        python_execute_mode: pythonExecuteMode,
        python_execute_max_lines: pythonExecuteMaxLines,
        python_execute_audit_enabled: pythonExecuteAuditEnabled,
      });
      await configQuery.refetch();
      setStatus(t("settings.settings_saved"));
    } catch (err) {
      setError(err instanceof Error ? err.message : t("error.save_failed"));
    } finally {
      setSaving(false);
    }
  }

  function toggleDefaultAction(
    value: string,
    selected: string[],
    setSelected: (next: string[]) => void,
    oppositeSelected: string[],
    setOppositeSelected: (next: string[]) => void,
  ) {
    const isSelected = selected.includes(value);
    setSelected(isSelected ? selected.filter((item) => item !== value) : [...selected, value]);
    if (!isSelected) setOppositeSelected(oppositeSelected.filter((item) => item !== value));
  }

  return (
    <section className="settings-page">
      <aside className="settings-nav">
        {SECTIONS.map((section) => (
          <button
            key={section.key}
            type="button"
            className={`settings-nav-item ${activeSection === section.key ? "active" : ""}`}
            onClick={() => setActiveSection(section.key)}
          >
            <strong>{section.title}</strong>
            <span>{section.copy}</span>
          </button>
        ))}
      </aside>

      <div className="settings-content">
        <SectionCard
          title={activeMeta.title}
          copy={activeMeta.copy}
          aside={<span className="status-badge">{configQuery.data?.api_key_configured ? t("settings.api_key_set") : t("settings.no_api_key")}</span>}
        >
          {activeSection === "basic" && (
            <div className="form-grid">
              <label className="field">
                <span>{t("settings.language")}</span>
                <select value={language} onChange={(event) => setLanguage(event.target.value as UiPreferences["language"])}>
                  <option value="en-US">{t("settings.english")}</option>
                  <option value="zh-CN">{t("settings.chinese")}</option>
                </select>
              </label>
              <label className="field">
                <span>{t("settings.default_scan_mode")}</span>
                <select value={defaultCheckMode} onChange={(event) => setDefaultCheckMode(event.target.value as UiPreferences["defaultCheckMode"])}>
                  <option value="quick">{t("settings.quick_recon")}</option>
                  <option value="standard">{t("settings.standard_scan")}</option>
                  <option value="deep">{t("settings.deep_scan")}</option>
                  <option value="continuous">{t("settings.continuous_scan")}</option>
                </select>
              </label>
              <label className="field">
                <span>{t("settings.default_report_format")}</span>
                <select value={reportFormat} onChange={(event) => setReportFormat(event.target.value as UiPreferences["reportFormat"])}>
                  <option value="markdown">Markdown</option>
                  <option value="html">HTML</option>
                </select>
              </label>
              <label className="check-row">
                <input checked={showTechnicalLogs} onChange={(event) => setShowTechnicalLogs(event.target.checked)} type="checkbox" />
                <span>{t("settings.show_raw_events_default")}</span>
              </label>
              <div className="inline-panel field-wide">
                <strong>{t("settings.local_only")}</strong>
                <p className="inline-note">{t("settings.local_only_note")}</p>
              </div>
            </div>
          )}

          {activeSection === "ai" && (
            <div className="form-grid">
              <label className="field">
                <span>{t("settings.provider")}</span>
                <select value={provider} onChange={(event) => onProviderChange(event.target.value)}>
                  {providers.length === 0 && <option value={provider}>{provider}</option>}
                  {providers.map((preset) => (
                    <option key={preset.id} value={preset.id}>{preset.label}</option>
                  ))}
                </select>
                <small>{t("settings.provider_hint")}</small>
              </label>
              <label className="field">
                <span>{t("settings.base_url")}</span>
                <select
                  value={isPresetBaseUrl ? baseUrl : "__custom__"}
                  onChange={(event) => {
                    setBaseUrl(event.target.value === "__custom__" ? "" : event.target.value);
                    setModels([]);
                    setModelsHint(null);
                  }}
                >
                  {presetBaseUrls.map((preset) => (
                    <option key={preset.id} value={preset.base_url}>{preset.label}</option>
                  ))}
                  <option value="__custom__">{t("settings.custom_endpoint")}</option>
                </select>
                {!isPresetBaseUrl && (
                  <input
                    value={baseUrl}
                    onChange={(event) => setBaseUrl(event.target.value)}
                    placeholder="https://host/v1"
                  />
                )}
                <small>{t("settings.base_url_hint")}</small>
              </label>
              <div className="field field-wide">
                <span>{t("settings.model_field")}</span>
                <div className="settings-model-row">
                  <select
                    value={isKnownModel ? model : "__custom__"}
                    onChange={(event) => setModel(event.target.value === "__custom__" ? "" : event.target.value)}
                  >
                    {modelOptions.map((option) => (
                      <option key={option} value={option}>{option}</option>
                    ))}
                    <option value="__custom__">{t("settings.custom_model")}</option>
                  </select>
                  <button
                    type="button"
                    className="secondary-btn"
                    onClick={handleRefreshModels}
                    disabled={modelsLoading}
                  >
                    {modelsLoading ? t("settings.loading_models") : t("settings.refresh_models")}
                  </button>
                </div>
                {!isKnownModel && (
                  <input
                    value={model}
                    onChange={(event) => setModel(event.target.value)}
                    placeholder="model-name"
                  />
                )}
                <small>{modelsHint ?? t("settings.model_hint")}</small>
              </div>
              {supportsFreeFilter && (
                <label className="check-row field-wide">
                  <input
                    checked={freeOnly}
                    onChange={(event) => setFreeOnly(event.target.checked)}
                    type="checkbox"
                  />
                  <span>{t("settings.free_models_only")}</span>
                </label>
              )}
              <label className="field">
                <span>{t("settings.report_language")}</span>
                <select
                  value={reportLanguage}
                  onChange={(event) => setReportLanguage(event.target.value as ConfigView["language"])}
                >
                  <option value="auto">{t("settings.report_language_auto")}</option>
                  <option value="zh">中文</option>
                  <option value="en">English</option>
                </select>
                <small>{t("settings.report_language_hint")}</small>
              </label>
            </div>
          )}

          {activeSection === "checks" && (
            <div className="form-grid">
              <label className="check-row field-wide">
                <input checked={pocVerifyEnabled} onChange={(event) => setPocVerifyEnabled(event.target.checked)} type="checkbox" />
                <span>{t("settings.poc_verify")}</span>
              </label>
              <p className="inline-note field-wide">{t("settings.poc_verify_hint")}</p>
              <label className="field">
                <span>{t("settings.max_rounds")}</span>
                <input type="number" value={maxRounds} onChange={(event) => setMaxRounds(Number(event.target.value))} />
              </label>
              <label className="field">
                <span>{t("settings.rounds_per_cycle")}</span>
                <input type="number" value={persistentRounds} onChange={(event) => setPersistentRounds(Number(event.target.value))} />
              </label>
              <label className="field">
                <span>{t("settings.max_cycles")}</span>
                <input type="number" value={persistentCycles} onChange={(event) => setPersistentCycles(Number(event.target.value))} />
              </label>
              <label className="check-row field-wide">
                <input checked={showThinking} onChange={(event) => setShowThinking(event.target.checked)} type="checkbox" />
                <span>{t("settings.show_reasoning")}</span>
              </label>
              <div className="inline-panel field-wide">
                <strong>{t("settings.context_management")}</strong>
                <p className="inline-note">{t("settings.context_management_copy")}</p>
              </div>
              <label className="check-row">
                <input checked={contextAutoCompact} onChange={(event) => setContextAutoCompact(event.target.checked)} type="checkbox" />
                <span>{t("settings.context_auto_compact")}</span>
              </label>
              <label className="check-row">
                <input checked={contextAuditEnabled} onChange={(event) => setContextAuditEnabled(event.target.checked)} type="checkbox" />
                <span>{t("settings.context_audit")}</span>
              </label>
              <label className="field">
                <span>{t("settings.max_context_tokens")}</span>
                <input min="1024" type="number" value={maxContextTokens} onChange={(event) => setMaxContextTokens(Number(event.target.value))} />
              </label>
              <label className="field">
                <span>{t("settings.context_trigger")}</span>
                <input max="0.95" min="0.1" step="0.05" type="number" value={contextTriggerRatio} onChange={(event) => setContextTriggerRatio(Number(event.target.value))} />
              </label>
              <label className="field">
                <span>{t("settings.context_target")}</span>
                <input max="0.9" min="0.05" step="0.05" type="number" value={contextTargetRatio} onChange={(event) => setContextTargetRatio(Number(event.target.value))} />
              </label>
              <label className="field">
                <span>{t("settings.context_recent_groups")}</span>
                <input min="1" type="number" value={contextRecentGroups} onChange={(event) => setContextRecentGroups(Number(event.target.value))} />
              </label>
              <label className="field">
                <span>{t("settings.context_summary_tokens")}</span>
                <input min="200" type="number" value={contextSummaryTokens} onChange={(event) => setContextSummaryTokens(Number(event.target.value))} />
              </label>
              <label className="field">
                <span>{t("settings.context_output_reserve")}</span>
                <input min="0" type="number" value={contextOutputReserveTokens} onChange={(event) => setContextOutputReserveTokens(Number(event.target.value))} />
              </label>
              <article className="stat">
                <span className="stat-label">{t("settings.mcp_services")}</span>
                <strong>{mcpQuery.data?.total_services ?? 0}</strong>
              </article>
              <article className="stat">
                <span className="stat-label">{t("settings.runnable")}</span>
                <strong>{mcpQuery.data?.running_services ?? 0}</strong>
              </article>
              <article className="stat">
                <span className="stat-label">{t("settings.tools")}</span>
                <strong>{mcpQuery.data?.tool_count ?? 0}</strong>
              </article>
              <article className="stat">
                <span className="stat-label">nmap</span>
                <strong>{t("settings.runtime_check")}</strong>
              </article>
            </div>
          )}

          {activeSection === "boundary" && (
            <div className="form-grid">
              <label className="field">
                <span>{t("settings.default_port_only")}</span>
                <input value={defaultOnlyPort} onChange={(event) => setDefaultOnlyPort(event.target.value)} inputMode="numeric" placeholder="443" />
                <small>{t("settings.default_port_hint")}</small>
              </label>
              <label className="field">
                <span>{t("settings.default_host_only")}</span>
                <input value={defaultOnlyHost} onChange={(event) => setDefaultOnlyHost(event.target.value)} placeholder="example.com" />
              </label>
              <label className="field field-wide">
                <span>{t("settings.default_path_only")}</span>
                <input value={defaultOnlyPath} onChange={(event) => setDefaultOnlyPath(event.target.value)} placeholder="/admin" />
              </label>
              <label className="field">
                <span>{t("settings.default_block_host")}</span>
                <input value={defaultBlockedHost} onChange={(event) => setDefaultBlockedHost(event.target.value)} placeholder="staging.example.com" />
              </label>
              <label className="field">
                <span>{t("settings.default_block_path")}</span>
                <input value={defaultBlockedPath} onChange={(event) => setDefaultBlockedPath(event.target.value)} placeholder="/internal" />
              </label>
              <div className="field field-wide">
                <span>{t("settings.default_allow_actions")}</span>
                <div className="action-choice-grid">
                  {ACTION_OPTIONS.map((action) => (
                    <button
                      key={`settings-allow-${action.value}`}
                      type="button"
                      className={`action-choice ${defaultAllowActions.includes(action.value) ? "selected-item" : ""}`}
                      onClick={() => toggleDefaultAction(action.value, defaultAllowActions, setDefaultAllowActions, defaultBlockActions, setDefaultBlockActions)}
                    >
                      <strong>{formatActionLabel(action.value)}</strong>
                      <span>{action.copy}</span>
                    </button>
                  ))}
                </div>
              </div>
              <div className="field field-wide">
                <span>{t("settings.default_block_actions")}</span>
                <div className="action-choice-grid">
                  {ACTION_OPTIONS.map((action) => (
                    <button
                      key={`settings-block-${action.value}`}
                      type="button"
                      className={`action-choice action-choice-block ${defaultBlockActions.includes(action.value) ? "selected-item" : ""}`}
                      onClick={() => toggleDefaultAction(action.value, defaultBlockActions, setDefaultBlockActions, defaultAllowActions, setDefaultAllowActions)}
                    >
                      <strong>{formatActionLabel(action.value)}</strong>
                      <span>{action.copy}</span>
                    </button>
                  ))}
                </div>
              </div>
              <div className="scope-summary field-wide">
                <strong>Allow</strong>
                <span>{formatActionList(defaultAllowActions)}</span>
                <strong>Block</strong>
                <span>{formatActionList(defaultBlockActions)}</span>
              </div>
            </div>
          )}

          {activeSection === "data" && (
            <div className="form-grid">
              <label className="field field-wide">
                <span>{t("settings.output_dir")}</span>
                <input value={outputDir} onChange={(event) => setOutputDir(event.target.value)} />
              </label>
              <div className="inline-panel field-wide">
                <strong>{t("settings.reports_note")}</strong>
                <p className="inline-note">{t("settings.reports_note_text")}</p>
              </div>
            </div>
          )}

          {activeSection === "python" && (
            <div className="form-grid">
              <label className="check-row">
                <input checked={pythonExecuteEnabled} onChange={(event) => setPythonExecuteEnabled(event.target.checked)} type="checkbox" />
                <span>{t("settings.enable_local_script")}</span>
              </label>
              <label className="check-row">
                <input checked={pythonExecuteAuditEnabled} onChange={(event) => setPythonExecuteAuditEnabled(event.target.checked)} type="checkbox" />
                <span>{t("settings.record_script_audit")}</span>
              </label>
              <div className="field field-wide">
                <span>{t("settings.execution_guard")}</span>
                <div className="mode-grid settings-mode-grid">
                  {PYTHON_MODES.map((mode) => (
                    <button
                      key={mode.value}
                      type="button"
                      className={`mode-card settings-mode-card ${pythonExecuteMode === mode.value ? "selected-item" : ""}`}
                      onClick={() => setPythonExecuteMode(mode.value)}
                    >
                      <strong>{mode.label}</strong>
                      <span>{mode.copy}</span>
                    </button>
                  ))}
                </div>
              </div>
              <label className="field">
                <span>{t("settings.max_output_lines")}</span>
                <input type="number" value={pythonExecuteMaxLines} onChange={(event) => setPythonExecuteMaxLines(Number(event.target.value))} />
              </label>
            </div>
          )}

          {activeSection === "diagnostics" && (
            <div className="diagnostics-grid">
              <div className="inline-panel field-wide">
                <strong>{t("settings.need_raw_inputs")}</strong>
                <p className="inline-note">{t("settings.need_raw_inputs_text")}</p>
                <button className="secondary-btn" onClick={onOpenAdvanced} type="button">
                  {t("settings.open_task_console")}
                </button>
              </div>
              <article className="stat">
                <span className="stat-label">{t("settings.mcp_services")}</span>
                <strong>{mcpQuery.data?.total_services ?? 0}</strong>
              </article>
              <article className="stat">
                <span className="stat-label">{t("settings.runnable")}</span>
                <strong>{mcpQuery.data?.running_services ?? 0}</strong>
              </article>
              <article className="stat">
                <span className="stat-label">{t("settings.tools")}</span>
                <strong>{mcpQuery.data?.tool_count ?? 0}</strong>
              </article>
              <div className="list list-scroll diagnostics-list">
                {mcpQuery.data?.services.map((service) => (
                  <div key={service.name} className="list-item">
                    <strong>{service.name}</strong>
                    <span>Status: {formatMcpHealth(service.health_status)} - Mode: {formatMcpExecutionMode(service.execution_mode)} - Tools: {service.tool_count}</span>
                    <span className="muted-inline">
                      Calls {service.call_count} - Success {service.success_count} - Failed {service.failure_count}
                    </span>
                    {service.error && <span className="danger-inline">{service.error}</span>}
                  </div>
                ))}
                {!mcpQuery.data?.services.length && <div className="empty-state">{t("settings.no_mcp_diag")}</div>}
              </div>
            </div>
          )}

          <div className="button-row">
            <button className="primary-btn" disabled={saving || activeSection === "diagnostics"} onClick={handleSave} type="button">
              {saving ? t("settings.saving") : saveButtonLabel}
            </button>
          </div>

          {status && <div className="success-box">{status}</div>}
          {error && <div className="error-box">{error}</div>}
        </SectionCard>
      </div>
    </section>
  );
}
