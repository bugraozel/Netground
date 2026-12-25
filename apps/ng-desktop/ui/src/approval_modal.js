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

/**
 * Format an externally-tagged Rust `ApprovalAction` JSON object safely for display.
 *
 * @param {object | string | null | undefined} action
 * @returns {{ kindLabel: string, repoName: string, detail: string }}
 */
export function formatApprovalAction(action) {
  if (!action || typeof action !== "object") {
    return {
      kindLabel: "Bilinmeyen İşlem",
      repoName: "—",
      detail: action ? String(action) : "",
    };
  }

  if (action.Push && typeof action.Push === "object") {
    return {
      kindLabel: "İmzalı Push (WriteGuarded)",
      repoName: String(action.Push.repo_name ?? "—"),
      detail: action.Push.message ? String(action.Push.message) : "Ping mesajı yok",
    };
  }
  if (action.SendPing && typeof action.SendPing === "object") {
    return {
      kindLabel: "Şifreli Ping Gönder (WriteGuarded)",
      repoName: String(action.SendPing.repo_name ?? "—"),
      detail: String(action.SendPing.preview ?? ""),
    };
  }
  if (action.RestoreBackup && typeof action.RestoreBackup === "object") {
    return {
      kindLabel: "Soğuk Yedek Kurtarma (WriteGuarded)",
      repoName: String(action.RestoreBackup.repo_name ?? "—"),
      detail: "Yerel dizine .ngbak kurtarma işlemi",
    };
  }
  if (action.CreateBackup && typeof action.CreateBackup === "object") {
    return {
      kindLabel: "Yedek Oluşturma (WriteGuarded)",
      repoName: String(action.CreateBackup.repo_name ?? "—"),
      detail: action.CreateBackup.label
        ? String(action.CreateBackup.label)
        : "Etiketsiz yedek",
    };
  }
  if (action.AdminEpochChange && typeof action.AdminEpochChange === "object") {
    return {
      kindLabel: "Yönetici Epoch Değişikliği",
      repoName: String(action.AdminEpochChange.repo_name ?? "—"),
      detail: String(action.AdminEpochChange.summary ?? ""),
    };
  }

  return {
    kindLabel: "Korumalı MCP İşlemi",
    repoName: "—",
    detail: JSON.stringify(action),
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

  const dialog = document.createElement("div");
  dialog.className = "modal-dialog approval-dialog";

  const header = document.createElement("div");
  header.className = "modal-header";

  const title = document.createElement("h2");
  title.className = "modal-title text-amber";
  title.appendChild(createIcon("shield-alert", { size: 18 }));
  const titleText = document.createElement("span");
  titleText.textContent = "Canlı MCP Onay İsteği";
  title.appendChild(titleText);

  const queuePill = document.createElement("span");
  queuePill.className = "approval-queue-pill";
  header.append(title, queuePill);

  const body = document.createElement("div");
  body.className = "modal-body";

  const warnText = document.createElement("div");
  warnText.className = "text-sm text-secondary";
  warnText.textContent =
    "Bir MCP ajanı insan onayı gerektiren (WriteGuarded) bir işlem başlattı. Ayrıntıları doğrulamadan onaylamayın.";

  const actionCard = document.createElement("div");
  actionCard.className = "approval-action-card";

  const actionKindEl = document.createElement("div");
  actionKindEl.className = "text-sm font-semibold text-amber";

  const metaList = document.createElement("div");
  metaList.className = "kv-list";

  function createKv(label) {
    const row = document.createElement("div");
    row.className = "kv-row";
    const k = document.createElement("span");
    k.className = "kv-key";
    k.textContent = label;
    const v = document.createElement("span");
    v.className = "kv-val mono";
    row.append(k, v);
    metaList.appendChild(row);
    return v;
  }

  const agentVal = createKv("Ajan Kimliği");
  const repoVal = createKv("Depo");
  const timeVal = createKv("Zaman");
  const reqIdVal = createKv("İstek ID");
  const detailEl = document.createElement("div");
  detailEl.className = "commit-card-body";

  actionCard.append(actionKindEl, metaList, detailEl);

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
  refreshLbl.textContent = "Kuyruğu Yenile";
  refreshBtn.appendChild(refreshLbl);

  const denyBtn = document.createElement("button");
  denyBtn.type = "button";
  denyBtn.className = "btn btn-danger";
  denyBtn.appendChild(createIcon("x-circle", { size: 15 }));
  const denyLbl = document.createElement("span");
  denyLbl.textContent = "Reddet";
  denyBtn.appendChild(denyLbl);

  const approveBtn = document.createElement("button");
  approveBtn.type = "button";
  approveBtn.className = "btn btn-success";
  approveBtn.appendChild(createIcon("check-circle", { size: 15 }));
  const appLbl = document.createElement("span");
  appLbl.textContent = "Onayla";
  approveBtn.appendChild(appLbl);

  footer.append(refreshBtn, denyBtn, approveBtn);
  dialog.append(header, body, footer);
  container.replaceChildren(dialog);

  function setBusy(busy) {
    resolving = busy;
    denyBtn.disabled = busy;
    approveBtn.disabled = busy;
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
    if (!currentRequestId || resolving) {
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
      const focusables = [refreshBtn, denyBtn, approveBtn].filter(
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
    agentVal.textContent = String(head.agent_id ?? "—");
    repoVal.textContent = formatted.repoName;
    timeVal.textContent = formatUnixTime(head.created_at_unix);
    reqIdVal.textContent = String(head.request_id ?? "—");
    detailEl.textContent = formatted.detail;
    detailEl.hidden = !formatted.detail;

    container.hidden = false;
    if (isNewOpen || isNewRequest) {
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
