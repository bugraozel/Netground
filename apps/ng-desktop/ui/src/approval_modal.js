import { t } from "./i18n.js";
/**
 * Live MCP `WriteGuarded` Approval Modal (`#approval-modal`).
 *
 * Queues multiple `PendingApprovalRequest` payloads cleanly, refuses accidental
 * backdrop/Escape dismissal, traps keyboard focus, and invokes `resolveApproval`
 * with explicit human Approve / Deny decisions.
 */

import { resolveApproval } from "./bridge.js";
import { createIcon } from "./icons.js";
import { formatUnixTime } from "./security_popover.js";

/** Describe the scope the operation actually supplied to the approval gate. */
export function formatApprovalAction(action) {
  const summaries = {
    SaveLocal: [t("Değişiklikleri bu cihazda kaydet"), t("Projedeki yerel değişiklikler sürüm geçmişine eklenir.")],
    Push: [t("Ekiple değişiklik paylaş"), t("Yetkili ekip üyeleri kaydedilmiş proje geçmişini ve varsa bildirimi alabilir.")],
    SendPing: [t("Ekibe bildirim gönder"), t("Yetkili ekip üyeleri mesajı alabilir.")],
    RestoreBackup: [t("Yedekten proje geri yükle"), t("Arşivdeki proje verileri seçilen yerel klasöre yazılır.")],
    CreateBackup: [t("Proje yedeği oluştur"), t("Proje verileri daha sonra kurtarmak üzere saklanır.")],
    AdminEpochChange: [t("Proje güvenlik ayarlarını değiştir"), t("Değişiklik ekip üyelerinin proje erişimini etkileyebilir.")],
  };
  for (const [kind, [kindLabel, impact]] of Object.entries(summaries)) {
    const data = action?.[kind];
    if (!data || typeof data !== "object") continue;
    const detail = data.message ?? data.preview ?? data.label ?? data.summary;
    return { kindLabel, impact, repoName: String(data.repo_name ?? "—"), detail: String(detail ?? "") };
  }
  return {
    kindLabel: t("Kapsamı gösterilemeyen işlem"),
    impact: t("Bu isteğin ayrıntıları doğrulanamadı."),
    repoName: "—",
    detail: "",
    unknown: true,
  };
}

/**
 * Mount the live MCP approval modal into `#approval-modal`.
 *
 * @param {{
 *   container: HTMLElement | null,
 *   onResolved?: (requestId: string, approved: boolean) => void,
 *   onRefreshQueue?: (() => Promise<void>) | null,
 *   onBeforeOpen?: () => void,
 *   onError?: (err: unknown) => void,
 * }} options
 */
export function initApprovalModal({
  container,
  onResolved = () => {},
  onRefreshQueue = null,
  onBeforeOpen = () => {},
  onError = () => {},
}) {
  if (!container) {
    return {
      update: () => {},
      destroy: () => {},
    };
  }

  let currentRequestId = null;
  let lastTriggerEl = null;
  let resolving = false;
  let canApprove = false;

  const dialog = document.createElement("div");
  dialog.className = "modal-dialog approval-dialog";

  const header = document.createElement("div");
  header.className = "modal-header";

  const title = document.createElement("h2");
  title.className = "modal-title text-amber";
  title.appendChild(createIcon("shield-alert", { size: 18 }));
  const titleText = document.createElement("span");
  titleText.textContent = t("İşlem için onay gerekli");
  title.appendChild(titleText);

  const queuePill = document.createElement("span");
  queuePill.className = "approval-queue-pill";
  header.append(title, queuePill);

  const body = document.createElement("div");
  body.className = "modal-body";

  const warnText = document.createElement("div");
  warnText.className = "text-sm text-secondary";
  warnText.textContent =
    t("İsteği göndereni, projeyi ve işlemin etkisini kontrol edin.");

  const actionCard = document.createElement("div");
  actionCard.className = "approval-action-card";

  const actionKindEl = document.createElement("div");
  actionKindEl.className = "text-sm font-semibold text-amber";

  const metaList = document.createElement("div");
  metaList.className = "kv-list";

  function createKv(label, list = metaList) {
    const row = document.createElement("div");
    row.className = "kv-row";
    const k = document.createElement("span");
    k.className = "kv-key";
    k.textContent = label;
    const v = document.createElement("span");
    v.className = "kv-val mono";
    row.append(k, v);
    list.appendChild(row);
    return v;
  }

  const agentVal = createKv(t("İsteği gönderen"));
  const repoVal = createKv(t("Proje"));
  const technical = document.createElement("details");
  const technicalLabel = document.createElement("summary");
  technicalLabel.textContent = t("İstek ayrıntıları");
  const technicalList = document.createElement("div");
  technicalList.className = "kv-list";
  const timeVal = createKv(t("Zaman"), technicalList);
  const reqIdVal = createKv(t("İstek kimliği"), technicalList);
  technical.append(technicalLabel, technicalList);
  const impactEl = document.createElement("p");
  const detailEl = document.createElement("div");
  detailEl.className = "commit-card-body";

  actionCard.append(actionKindEl, metaList, impactEl, detailEl, technical);

  const errorBox = document.createElement("div");
  errorBox.className = "status-banner status-banner--error";
  errorBox.hidden = true;
  errorBox.setAttribute("role", "alert");

  const errorText = document.createElement("span");
  errorText.className = "spacer";
  errorBox.appendChild(errorText);

  body.append(warnText, actionCard, errorBox);

  const footer = document.createElement("div");
  footer.className = "modal-footer";

  const refreshBtn = document.createElement("button");
  refreshBtn.type = "button";
  refreshBtn.className = "btn btn-sm";
  refreshBtn.hidden = true;
  refreshBtn.appendChild(createIcon("refresh", { size: 14 }));
  const refreshLbl = document.createElement("span");
  refreshLbl.textContent = t("Kuyruğu Yenile");
  refreshBtn.appendChild(refreshLbl);

  const denyBtn = document.createElement("button");
  denyBtn.type = "button";
  denyBtn.className = "btn btn-danger";
  denyBtn.appendChild(createIcon("x-circle", { size: 15 }));
  const denyLbl = document.createElement("span");
  denyLbl.textContent = t("Reddet");
  denyBtn.appendChild(denyLbl);

  const approveBtn = document.createElement("button");
  approveBtn.type = "button";
  approveBtn.className = "btn btn-success";
  approveBtn.appendChild(createIcon("check-circle", { size: 15 }));
  const appLbl = document.createElement("span");
  appLbl.textContent = t("Bir kez izin ver");
  approveBtn.appendChild(appLbl);

  footer.append(refreshBtn, denyBtn, approveBtn);
  dialog.append(header, body, footer);
  container.replaceChildren(dialog);

  function setBusy(busy) {
    resolving = busy;
    denyBtn.disabled = busy;
    approveBtn.disabled = busy || !canApprove;
    refreshBtn.disabled = busy;
  }

  refreshBtn.addEventListener("click", async () => {
    if (!onRefreshQueue || resolving) {
      return;
    }
    setBusy(true);
    try {
      await onRefreshQueue();
      errorBox.hidden = true;
      refreshBtn.hidden = true;
    } catch (err) {
      errorText.textContent = err instanceof Error ? err.message : String(err);
      errorBox.hidden = false;
      refreshBtn.hidden = false;
      onError(err);
    } finally {
      setBusy(false);
    }
  });

  async function submitDecision(approved) {
    if (!currentRequestId || resolving || (approved && !canApprove)) {
      return;
    }
    const targetId = currentRequestId;
    setBusy(true);
    errorBox.hidden = true;
    refreshBtn.hidden = true;

    try {
      await resolveApproval(targetId, approved);
      currentRequestId = null;
      onResolved(targetId, approved);
    } catch (err) {
      errorText.textContent = err instanceof Error ? err.message : String(err);
      errorBox.hidden = false;
      refreshBtn.hidden = !onRefreshQueue;
      onError(err);
    } finally {
      setBusy(false);
    }
  }

  denyBtn.addEventListener("click", () => submitDecision(false));
  approveBtn.addEventListener("click", () => submitDecision(true));

  function onDialogKeydown(event) {
    if (event.key === "Tab") {
      const focusables = [technicalLabel, refreshBtn, denyBtn, approveBtn].filter(
        (el) => !el.hidden && !el.disabled,
      );
      if (focusables.length === 0) {
        return;
      }
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    } else if (event.key === "Escape") {
      // Do not dismiss silently or auto-approve; keep focus on Deny as the safe default.
      event.preventDefault();
      event.stopPropagation();
      denyBtn.focus();
    }
  }

  dialog.addEventListener("keydown", onDialogKeydown);

  function update(pendingApprovals) {
    const queue = Array.isArray(pendingApprovals) ? pendingApprovals : [];
    if (queue.length === 0) {
      const wasOpen = !container.hidden;
      container.hidden = true;
      currentRequestId = null;
      errorBox.hidden = true;
      refreshBtn.hidden = true;
      if (wasOpen && lastTriggerEl && typeof lastTriggerEl.focus === "function") {
        lastTriggerEl.focus();
      }
      lastTriggerEl = null;
      return;
    }

    titleText.textContent = t("İşlem için onay gerekli");
    warnText.textContent = t("İsteği göndereni, projeyi ve işlemin etkisini kontrol edin.");
    agentVal.previousElementSibling.textContent = t("İsteği gönderen");
    repoVal.previousElementSibling.textContent = t("Proje");
    technicalLabel.textContent = t("İstek ayrıntıları");
    timeVal.previousElementSibling.textContent = t("Zaman");
    reqIdVal.previousElementSibling.textContent = t("İstek kimliği");
    refreshLbl.textContent = t("Kuyruğu Yenile");
    denyLbl.textContent = t("Reddet");
    appLbl.textContent = t("Bir kez izin ver");
    const head = queue[0];
    const isNewOpen = container.hidden;
    const isNewRequest = currentRequestId !== head.request_id;

    if (isNewOpen) {
      lastTriggerEl = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      onBeforeOpen();
    }

    currentRequestId = head.request_id;
    const formatted = formatApprovalAction(head.action);

    queuePill.textContent = queue.length > 1 ? `1 / ${queue.length}` : "1 / 1";
    actionKindEl.textContent = formatted.kindLabel;
    impactEl.textContent = formatted.impact;
    canApprove = !formatted.unknown;
    approveBtn.disabled = resolving || !canApprove;
    agentVal.textContent = String(head.agent_id ?? "—");
    repoVal.textContent = formatted.repoName;
    timeVal.textContent = formatUnixTime(head.created_at_unix);
    reqIdVal.textContent = String(head.request_id ?? "—");
    detailEl.textContent = formatted.detail;
    detailEl.hidden = !formatted.detail;

    container.hidden = false;
    if (isNewOpen || isNewRequest) {
      technical.open = false;
      errorBox.hidden = true;
      refreshBtn.hidden = true;
      denyBtn.focus();
    }
  }

  return {
    update,
    destroy() {
      dialog.removeEventListener("keydown", onDialogKeydown);
    },
  };
}
