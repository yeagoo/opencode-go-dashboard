/**
 * Admin-only XSS-safe Playground composable.
 * Sends requests exclusively through JWT-protected POST /admin/playground/chat
 * and renders all model output as escaped text nodes.
 */

const { ref, reactive } = Vue;

export function usePlayground(api, showToast, t) {
  const sending = ref(false);
  const result = ref(null);
  const form = reactive({
    model: "",
    channel: "",
    protocol: "chat",
    max_tokens: 512,
    prompt: "",
  });

  function initDefaults(models) {
    if (!form.model && Array.isArray(models) && models.length) {
      const enabled = models.find((m) => m.status !== 0);
      if (enabled) form.model = enabled.id;
    }
  }

  async function run() {
    if (!String(form.model || "").trim()) {
      showToast(t("models.modelId") + " " + t("errors.required"), "error");
      return;
    }
    if (!String(form.prompt || "").trim()) {
      showToast(t("playground.promptRequired"), "error");
      return;
    }
    sending.value = true;
    result.value = null;
    try {
      const d = await api("/playground/chat", "POST", {
        model: String(form.model).trim(),
        channel: String(form.channel || "").trim(),
        protocol: String(form.protocol || "chat").trim(),
        prompt: String(form.prompt),
        max_tokens: Number(form.max_tokens) || 512,
      }, t);
      result.value = d;
    } catch (e) {
      result.value = { error: e.message || t("errors.requestFailed") };
      showToast(e.message, "error");
    } finally {
      sending.value = false;
    }
  }

  return {
    form,
    sending,
    result,
    initDefaults,
    run,
  };
}
