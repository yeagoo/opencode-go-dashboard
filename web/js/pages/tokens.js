/**
 * 访问令牌管理页面 - 支持通道白名单、PAYG 兜底控制、UTC 日预算、模型白名单、一次性明文展示与 Connect 配置生成
 */

const { ref, reactive } = Vue;

export function useTokens(api, showToast, t, showConfirm) {
  const tokens = ref([]);
  const showTokenModal = ref(false);
  const editingTokenId = ref(null);
  const showSecretModal = ref(false);
  const createdTokenSecret = ref("");
  const createdTokenName = ref("");
  const showConnectModal = ref(false);
  const connectToken = ref(null);

  const newToken = reactive({
    name: "",
    description: "",
    allowed_channels: ["go"],
    allow_payg_fallback: false,
    daily_cost_limit_usd: "",
    allowed_models_text: "",
    rate_limit: 0,
    max_requests: 0,
    expires_at: "",
  });

  function openTokenModal() {
    editingTokenId.value = null;
    newToken.name = "";
    newToken.description = "";
    newToken.allowed_channels = ["go"];
    newToken.allow_payg_fallback = false;
    newToken.daily_cost_limit_usd = "";
    newToken.allowed_models_text = "";
    newToken.rate_limit = 0;
    newToken.max_requests = 0;
    newToken.expires_at = "";
    showTokenModal.value = true;
  }

  function openTokenSettings(tk) {
    editingTokenId.value = tk.id;
    newToken.name = tk.name || "";
    newToken.description = tk.description || "";
    newToken.allowed_channels = Array.isArray(tk.allowed_channels) && tk.allowed_channels.length
      ? [...tk.allowed_channels]
      : ["go"];
    newToken.allow_payg_fallback = Boolean(tk.allow_payg_fallback);
    newToken.daily_cost_limit_usd =
      tk.daily_cost_limit_nano !== null && tk.daily_cost_limit_nano !== undefined && Number(tk.daily_cost_limit_nano) > 0
        ? String(Number(tk.daily_cost_limit_nano) / 1e9)
        : "";
    newToken.allowed_models_text = Array.isArray(tk.allowed_models) ? tk.allowed_models.join(", ") : "";
    newToken.rate_limit = tk.rate_limit || 0;
    newToken.max_requests = tk.max_requests || 0;
    newToken.expires_at = tk.expires_at ? tk.expires_at.slice(0, 16) : "";
    showTokenModal.value = true;
  }

  function closeTokenModal() {
    showTokenModal.value = false;
    editingTokenId.value = null;
  }

  function closeSecretModal() {
    showSecretModal.value = false;
    createdTokenSecret.value = "";
    createdTokenName.value = "";
  }

  function openConnectModal(tk) {
    connectToken.value = tk || null;
    showConnectModal.value = true;
  }

  function closeConnectModal() {
    showConnectModal.value = false;
    connectToken.value = null;
  }

  function toggleChannelSelection(ch, checked) {
    const list = new Set(newToken.allowed_channels);
    if (checked) list.add(ch);
    else list.delete(ch);
    newToken.allowed_channels = ["go", "zen", "ollama"].filter((item) => list.has(item));
  }

  function parseAllowedModels(raw) {
    return String(raw || "")
      .split(/[,\n\s]+/)
      .map((s) => s.trim())
      .filter((s, idx, arr) => s && arr.indexOf(s) === idx);
  }

  async function load() {
    try {
      const d = await api("/tokens", "GET", null, t);
      tokens.value = d.data || [];
    } catch (e) {
      showToast(e.message, "error");
    }
  }

  async function add() {
    if (!newToken.name && !editingTokenId.value) {
      showToast(t("tokens.name") + " " + t("errors.required"), "error");
      return;
    }
    try {
      const limitUSD = parseFloat(String(newToken.daily_cost_limit_usd || "").trim());
      const limitNano = Number.isFinite(limitUSD) && limitUSD > 0 ? Math.round(limitUSD * 1e9) : null;
      const payload = {
        name: newToken.name,
        description: newToken.description,
        allowed_channels: newToken.allowed_channels.length ? newToken.allowed_channels : ["go"],
        allow_payg_fallback: Boolean(newToken.allow_payg_fallback),
        daily_cost_limit_nano: limitNano,
        allowed_models: parseAllowedModels(newToken.allowed_models_text),
        rate_limit: parseInt(newToken.rate_limit) || 0,
        max_requests: parseInt(newToken.max_requests) || 0,
      };
      if (newToken.expires_at) {
        payload.expires_at = new Date(newToken.expires_at).toISOString();
      }
      if (editingTokenId.value) {
        await api("/tokens/" + editingTokenId.value, "PATCH", payload, t);
        showToast(t("tokens.updateBtn"));
        closeTokenModal();
        load();
      } else {
        const res = await api("/tokens", "POST", payload, t);
        closeTokenModal();
        if (res && res.token) {
          createdTokenName.value = res.name || newToken.name;
          createdTokenSecret.value = res.token;
          showSecretModal.value = true;
        }
        showToast(t("tokens.create"));
        load();
      }
    } catch (e) {
      showToast(e.message, "error");
    }
  }

  async function toggle(id, enabled) {
    try {
      await api("/tokens/" + id, "PATCH", { enabled: Boolean(enabled) }, t);
      load();
    } catch (e) {
      showToast(e.message, "error");
    }
  }

  async function remove(id) {
    const item = tokens.value.find((tk) => tk.id === id);
    const name = item ? item.name || item.token_preview : "";
    showConfirm(
      "deleteToken",
      async () => {
        try {
          await api("/tokens/" + id, "DELETE", null, t);
          showToast(t("tokens.delete"));
          load();
        } catch (e) {
          showToast(e.message, "error");
        }
      },
      name
    );
  }

  function gatewayOrigin() {
    return typeof window !== "undefined" ? window.location.origin : "https://your-gateway.example.com";
  }

  function connectOpenCodeSnippet() {
    return JSON.stringify(
      {
        $schema: "https://opencode.ai/config.json",
        provider: {
          "opencode-gateway": {
            npm: "@ai-sdk/openai-compatible",
            name: "OpenCode Gateway",
            options: {
              baseURL: gatewayOrigin() + "/v1",
              apiKey: "{env:OPENCODE_GATEWAY_TOKEN}",
            },
          },
        },
      },
      null,
      2
    );
  }

  function connectClaudeCodeSnippet() {
    const origin = gatewayOrigin();
    return [
      `export ANTHROPIC_BASE_URL="${origin}"`,
      `export ANTHROPIC_AUTH_TOKEN="\${OPENCODE_GATEWAY_TOKEN}"`,
      `# claude`,
    ].join("\n");
  }

  function connectCodexSnippet() {
    const origin = gatewayOrigin();
    return [
      `export OPENAI_BASE_URL="${origin}/v1"`,
      `export OPENAI_API_KEY="\${OPENCODE_GATEWAY_TOKEN}"`,
      `# codex`,
    ].join("\n");
  }

  function fmtTokenExpiry(iso) {
    if (!iso) return t("tokens.never");
    const d = new Date(iso);
    if (isNaN(d.getTime())) return t("tokens.never");
    if (d < new Date()) return t("tokens.expired");
    return d.toLocaleString();
  }

  function expiryBadgeClass(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (isNaN(d.getTime())) return "";
    if (d < new Date()) return "badge-red";
    const days = (d - new Date()) / 86400000;
    if (days < 3) return "badge-yellow";
    return "badge-green";
  }

  function requestUsedLabel(tk) {
    if (!tk.max_requests) return t("tokens.unlimited");
    return tk.requests_used + " / " + tk.max_requests;
  }

  function requestUsedPercent(tk) {
    if (!tk.max_requests) return 0;
    return Math.round((tk.requests_used / tk.max_requests) * 100);
  }

  function requestBadgeClass(tk) {
    if (!tk.max_requests) return "";
    const pct = requestUsedPercent(tk);
    if (pct >= 90) return "badge-red";
    if (pct >= 70) return "badge-yellow";
    return "badge-green";
  }

  function dailyBudgetLabel(tk) {
    const limitNano = Number(tk.daily_cost_limit_nano || 0);
    const spentNano = Number(tk.today_spend_nano || 0);
    const spentStr = "$" + (spentNano / 1e9).toFixed(4);
    if (limitNano > 0) {
      return spentStr + " / $" + (limitNano / 1e9).toFixed(2);
    }
    return spentNano > 0 ? spentStr + " / " + t("tokens.unlimited") : t("tokens.unlimited");
  }

  function tokenUsageMain(tk) {
    return `${t("tokens.cumulative")} ${formatUsageNumber(tk.total_requests)} ${t("keys.quotaRequests")}`;
  }

  function tokenUsageTokens(tk) {
    return `${formatUsageNumber(tk.total_tokens)} ${t("keys.quotaTokens")} · I ${formatUsageNumber(
      tk.total_input_tokens
    )} / O ${formatUsageNumber(tk.total_output_tokens)}`;
  }

  function tokenUsageWindows(tk) {
    return `${t("tokens.today")} ${formatUsageNumber(tk.today_requests)} ${t("keys.quotaRequests")} / ${formatUsageNumber(
      tk.today_tokens
    )} ${t("keys.quotaTokens")} · ${t("tokens.lastHour")} ${formatUsageNumber(tk.last_hour_requests)} ${t(
      "keys.quotaRequests"
    )} / ${formatUsageNumber(tk.last_hour_tokens)} ${t("keys.quotaTokens")}`;
  }

  function formatUsageNumber(value) {
    const n = Number(value || 0);
    if (!Number.isFinite(n) || n <= 0) return "0";
    return n.toLocaleString();
  }

  return {
    tokens,
    newToken,
    editingTokenId,
    showTokenModal,
    showSecretModal,
    createdTokenSecret,
    createdTokenName,
    showConnectModal,
    connectToken,
    openTokenModal,
    openTokenSettings,
    closeTokenModal,
    closeSecretModal,
    openConnectModal,
    closeConnectModal,
    toggleChannelSelection,
    connectOpenCodeSnippet,
    connectClaudeCodeSnippet,
    connectCodexSnippet,
    load,
    add,
    toggle,
    remove,
    fmtTokenExpiry,
    expiryBadgeClass,
    requestUsedLabel,
    requestUsedPercent,
    requestBadgeClass,
    dailyBudgetLabel,
    tokenUsageMain,
    tokenUsageTokens,
    tokenUsageWindows,
  };
}
