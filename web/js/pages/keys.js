/**
 * API 密钥池管理页面 - 支持 OpenCode Go / Zen / Ollama 三渠道与官方 /v1/usage 限额展示
 */

import { validateRequired } from "../api.js?v=20260619a";
const { ref, reactive } = Vue;

export function useKeys(api, showToast, t, showConfirm) {
  const keys = ref([]);
  const showKeyModal = ref(false);
  const editingKeyId = ref(null);
  const quotaLoading = ref({});
  const quotaData = ref({});
  const refreshingAll = ref(false);
  const quotaTick = ref(Date.now());
  let quotaTimer = null;
  let quotaRefreshTimer = null;
  const quotaRefreshIntervalMs = 3 * 60 * 1000;

  const currentGroup = ref("go");

  const newKey = reactive({
    value: "",
    label: "",
    quota_scope: "",
    plan_tier: "",
    weight: 1,
    proxy_url: "",
  });

  function openKeyModal() {
    editingKeyId.value = null;
    newKey.value = "";
    newKey.label = "";
    newKey.quota_scope = "";
    newKey.plan_tier = "";
    newKey.weight = 1;
    newKey.proxy_url = "";
    showKeyModal.value = true;
  }

  function openKeySettings(key) {
    editingKeyId.value = key.id;
    newKey.value = "";
    newKey.label = key.label || "";
    newKey.quota_scope = key.quota_scope || "";
    newKey.plan_tier = key.plan_tier || "";
    newKey.weight = key.weight || 1;
    newKey.proxy_url = key.proxy_url || "";
    showKeyModal.value = true;
  }

  function closeKeyModal() {
    showKeyModal.value = false;
    editingKeyId.value = null;
  }

  function snapshotFromKey(k) {
    if (!k) return null;
    const hasOfficial =
      k.rolling_pct !== null && k.rolling_pct !== undefined ||
      k.weekly_pct !== null && k.weekly_pct !== undefined ||
      k.monthly_pct !== null && k.monthly_pct !== undefined ||
      Boolean(k.quota_checked_at) ||
      Boolean(k.quota_error);
    if (!hasOfficial) return null;
    const checkedMs = k.quota_checked_at ? new Date(k.quota_checked_at).getTime() : 0;
    const stale = !checkedMs || (Date.now() - checkedMs) > 10 * 60 * 1000;
    return {
      key_id: k.id,
      channel: k.channel || currentGroup.value,
      supported: (k.channel || currentGroup.value) === "go",
      plan_tier: k.plan_tier || "",
      quota_scope: k.quota_scope || "",
      checked_at: k.quota_checked_at || null,
      stale,
      rolling_pct: k.rolling_pct,
      rolling_status: k.rolling_status || "",
      rolling_reset: k.rolling_reset_at || null,
      weekly_pct: k.weekly_pct,
      weekly_status: k.weekly_status || "",
      weekly_reset: k.weekly_reset_at || null,
      monthly_pct: k.monthly_pct,
      monthly_status: k.monthly_status || "",
      monthly_reset: k.monthly_reset_at || null,
      quota_error: k.quota_error || "",
    };
  }

  async function load(group) {
    if (group) currentGroup.value = group;
    try {
      const d = await api("/keys?group=" + encodeURIComponent(currentGroup.value), "GET", null, t);
      const rows = d.data || [];
      keys.value = rows;
      const nextQuota = {};
      for (const k of rows) {
        const snap = snapshotFromKey(k);
        if (snap) nextQuota[k.id] = snap;
      }
      quotaData.value = nextQuota;
      if (currentGroup.value === "go" && rows.length > 0) {
        startQuotaTicker();
        startQuotaAutoRefresh();
      } else {
        stopQuotaAutoRefresh();
      }
    } catch (e) {
      showToast(e.message, "error");
    }
  }

  async function add() {
    const editing = Boolean(editingKeyId.value);
    if (!editing && !validateRequired(newKey.value, t("keys.keyValue"), t, showToast)) {
      return;
    }
    try {
      const payload = {
        value: newKey.value,
        channel: currentGroup.value,
        group: currentGroup.value,
        label: newKey.label,
        quota_scope: String(newKey.quota_scope || "").trim(),
        plan_tier: String(newKey.plan_tier || "").trim(),
        weight: newKey.weight || 1,
        proxy_url: newKey.proxy_url,
      };
      if (editing) {
        await api("/keys/" + editingKeyId.value, "PATCH", payload, t);
        showToast(t("keys.updateBtn"));
      } else {
        await api("/keys", "POST", payload, t);
        showToast(t("keys.addBtn"));
      }
      closeKeyModal();
      load();
    } catch (e) {
      showToast(e.message, "error");
    }
  }

  async function toggle(id) {
    try {
      await api("/keys/" + id + "/toggle", "POST", null, t);
      load();
    } catch (e) {
      showToast(e.message, "error");
    }
  }

  async function resetCooldown(id) {
    try {
      await api("/keys/" + id + "/reset", "POST", null, t);
      showToast(t("keys.cooldownReset"));
      load();
    } catch (e) {
      showToast(e.message, "error");
    }
  }

  async function fetchQuota(id, options = {}) {
    if (quotaLoading.value[id]) return quotaData.value[id];
    const silent = Boolean(options.silent);
    const force = options.refresh !== false ? "?refresh=1" : "";
    quotaLoading.value[id] = true;
    try {
      const d = await api("/keys/" + id + "/quota" + force, "GET", null, t);
      quotaData.value[id] = d;
      startQuotaTicker();
      if (!silent && (d.sync_error || d.quota_error)) {
        showToast(d.sync_error || d.quota_error, "error");
      }
      return d;
    } catch (e) {
      if (!silent) showToast(e.message, "error");
      return quotaData.value[id];
    } finally {
      quotaLoading.value[id] = false;
    }
  }

  async function refreshAllQuotas(options = {}) {
    if (currentGroup.value !== "go" || refreshingAll.value) return;
    refreshingAll.value = true;
    try {
      await api("/keys/quota/refresh-all", "POST", {}, t);
      await load("go");
      if (!options.silent) {
        showToast(t("keys.quotaRefreshed"));
      }
    } catch (e) {
      if (!options.silent) showToast(e.message, "error");
    } finally {
      refreshingAll.value = false;
    }
  }

  function startQuotaAutoRefresh() {
    if (quotaRefreshTimer || currentGroup.value !== "go") return;
    quotaRefreshTimer = setInterval(() => {
      if (currentGroup.value === "go" && keys.value.length > 0) {
        refreshAllQuotas({ silent: true });
      }
    }, quotaRefreshIntervalMs);
  }

  function stopQuotaAutoRefresh() {
    if (!quotaRefreshTimer) return;
    clearInterval(quotaRefreshTimer);
    quotaRefreshTimer = null;
  }

  async function remove(id) {
    const item = keys.value.find((k) => k.id === id);
    const name = item ? item.label || item.value_preview : "";
    showConfirm(
      "deleteKey",
      async () => {
        try {
          await api("/keys/" + id, "DELETE", null, t);
          showToast(t("keys.delete"));
          load();
        } catch (e) {
          showToast(e.message, "error");
        }
      },
      name
    );
  }

  function quotaPercent(percent) {
    if (percent === null || percent === undefined || percent === "") return "—";
    const n = Number(percent);
    if (!Number.isFinite(n)) return "—";
    return Math.round(n) + "%";
  }

  function quotaBarWidth(percent) {
    const n = Number(percent);
    if (!Number.isFinite(n) || n <= 0) return "0%";
    return Math.min(100, Math.max(2, Math.round(n))) + "%";
  }

  function quotaBadgeClass(percent, status) {
    if (status === "rate-limited") return "badge-red";
    if (percent === null || percent === undefined || percent === "") return "badge";
    const n = Number(percent);
    if (n >= 80) return "badge-red";
    if (n >= 50) return "badge-yellow";
    return "badge-green";
  }

  function quotaBuckets(data) {
    quotaTick.value;
    if (!data) return [];
    const out = [];
    if (data.rolling_pct !== null && data.rolling_pct !== undefined || data.rolling_reset) {
      out.push({
        key: "rolling",
        label: "5h " + t("keys.quotaRolling"),
        pct: data.rolling_pct ?? 0,
        status: data.rolling_status || "",
        resetAt: data.rolling_reset,
      });
    }
    if (data.weekly_pct !== null && data.weekly_pct !== undefined || data.weekly_reset) {
      out.push({
        key: "weekly",
        label: t("keys.quotaWeekly"),
        pct: data.weekly_pct ?? 0,
        status: data.weekly_status || "",
        resetAt: data.weekly_reset,
      });
    }
    if (data.monthly_pct !== null && data.monthly_pct !== undefined || data.monthly_reset) {
      out.push({
        key: "monthly",
        label: t("keys.quotaMonthly"),
        pct: data.monthly_pct ?? 0,
        status: data.monthly_status || "",
        resetAt: data.monthly_reset,
      });
    }
    return out;
  }

  function quotaResetLabel(bucket) {
    quotaTick.value;
    if (!bucket || !bucket.resetAt) return "";
    const ms = new Date(bucket.resetAt).getTime();
    if (!Number.isFinite(ms) || ms <= 0) return "";
    const remaining = Math.max(0, Math.floor((ms - Date.now()) / 1000));
    const resetAtLabel = new Date(ms).toLocaleString([], {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    });
    return t("keys.quotaResetAt", { time: resetAtLabel }) + " (" + t("keys.quotaCountdown", { time: formatQuotaReset(remaining) }) + ")";
  }

  function quotaCheckedLabel(data) {
    if (!data?.checked_at) return "";
    const d = new Date(data.checked_at);
    if (Number.isNaN(d.getTime())) return "";
    return t("keys.quotaCheckedAt", { time: d.toLocaleString() });
  }

  function formatQuotaReset(seconds) {
    const n = Number(seconds);
    if (!Number.isFinite(n) || n < 0) return "—";
    const days = Math.floor(n / 86400);
    const hours = Math.floor((n % 86400) / 3600);
    const minutes = Math.floor((n % 3600) / 60);
    const parts = [];
    if (days) parts.push(days + " " + t("keys.quotaDay"));
    if (hours) parts.push(hours + " " + t("keys.quotaHour"));
    if (minutes || parts.length === 0) parts.push(minutes + " " + t("keys.quotaMinute"));
    return parts.slice(0, 2).join(" ");
  }

  function startQuotaTicker() {
    if (quotaTimer) return;
    quotaTimer = setInterval(() => {
      quotaTick.value = Date.now();
    }, 60000);
  }

  function stopQuotaTicker() {
    if (quotaTimer) {
      clearInterval(quotaTimer);
      quotaTimer = null;
    }
    stopQuotaAutoRefresh();
  }

  return {
    keys,
    currentGroup,
    newKey,
    editingKeyId,
    showKeyModal,
    quotaLoading,
    quotaData,
    refreshingAll,
    openKeyModal,
    openKeySettings,
    closeKeyModal,
    load,
    add,
    toggle,
    resetCooldown,
    fetchQuota,
    refreshAllQuotas,
    remove,
    quotaPercent,
    quotaBarWidth,
    quotaBadgeClass,
    quotaBuckets,
    quotaResetLabel,
    quotaCheckedLabel,
    startQuotaTicker,
    stopQuotaTicker,
  };
}
