import { t } from "./i18n.js";
import { renderSettingsView, projectCategory } from "./views/settings_view.js";
import { profileEditor, profileStatus } from "./identity.js";
/**
 * Netground Desktop Application Bootstrap (`apps/ng-desktop/ui/src/main.js`).
 * Wires all 4 zones, Command Palette (`Ctrl+K`), live MCP `WriteGuarded` Approval Modal,
 * Tauri backend events (`netground://approval-requested`, `netground://repo-signal`),
 * Zero-Trust Onboarding / Settings, and Repo / Commit modals.
 */

import { initApprovalModal } from "./approval_modal.js";
import {
  getFavoriteChannels,
  getShortcuts,
  matchesShortcutEvent,
  setChannelNotificationRule,
  setShortcut,
  setSoundEnabled,
  toggleFavoriteChannel,
} from "./preferences.js";
import {
  EVENTS,
  addP2pPeer,
  cloneRepo,
  cloneRepoP2p,
  publishSavedChanges,
  createProjectFromTemplate,
  createSnapshot,
  detectAndInstallMcpClient,
  exchangeMemberProfile,
  disconnectMcpClient,
  previewMcpConfig,
  exportColdBackup,
  exportInviteBundle,
  exportRecoveryKit,
  fetchRepo,
  getCommitDiff,
  getCommitHistory,
  getCryptoProof,
  getAiChangeSummary,
  getMcpConfig,
  getOverview,
  projectMenuAction,
  getP2pStatus,
  getRepoP2pTicket,
  getRepoDiff,
  getRepoStatus,
  switchBranch,
  listWork,
  changeWork,
  hasTauriRuntime,
  initIdentity,
  initIdentityP2p,
  initRepo,
  initRepoP2p,
  inviteMember,
  createInviteGrant,
  listInviteGrants,
  revokeInviteGrant,
  admitMemberWithInvite,
  createPrivateChannel,
  updatePrivateChannelMembers,
  listPrivateChannels,
  pickAttachmentFileDialog,
  sendAttachment,
  getAttachmentPreview,
  saveAttachment,
  setProfileAvatar,
  listMemberAvatars,
  listMemberActivity,
  listChannels,
  listMcpGrants,
  listPendingApprovals,
  listP2pEquivocations,
  listRepoFiles,
  listRepoMembers,
  saveMemberProfileDraft,
  listSnapshots,
  listenEvent,
  pullRepo,
  pickFolderDialog,
  readChannelMessages,
  readMcpAudit,
  readRepoFile,
  restoreColdBackup,
  revokeMcpGrant,
  revokeMember,
  acceptLeave,
  leaveRequest,
  transferAdmin,
  setMemberRole,
  listTaskLabels,
  updateTaskLabels,
  removeP2pPeer,
  restoreTimeMachineCommit,
  saveConversation,
  saveProjectChanges,
  searchPalette,
  sendChannelMessage,
  setMessageMark,
  setChatMessageHidden,
  sendCommitPing,
  sendReviewComment,
  setMcpGrant,
  setServerUrl,
  syncP2pRepo,
  updateChatChannel,
  updateRepoPolicy,
} from "./bridge.js";
import { buildDefaultQuickActions, initCommandPalette } from "./command_palette.js";
import { createIcon } from "./icons.js";
import { closeSecurityPopover } from "./security_popover.js";
import { readSelectedProject, store } from "./state.js";
import { LABELS } from "./labels.js";
import { buildChatSearch } from "./chat_search.js";
import { renderWork } from "./views/work.js";
import { renderChatView, chatDndKey, buildReviewCard } from "./views/chat_view.js";
import { renderCodeView } from "./views/code_view.js";
import { renderInspector, renderMemberCard } from "./views/inspector.js";
import { buildProjectPicker } from "./views/p2p_view.js";
import { canManageChatChannels, renderSidebar, renderWorkspaceRail } from "./views/sidebar.js";
import { renderTimeMachineView } from "./views/time_machine_view.js";

const appShell = document.getElementById("app-shell");
const railEl = document.getElementById("workspace-rail");
const sidebarEl = document.getElementById("nav-sidebar");
const topbarEl = document.getElementById("workspace-topbar");
const syncBarEl = document.getElementById("sync-progress-bar");
const contentEl = document.getElementById("workspace-content");
const inspectorEl = document.getElementById("context-inspector");
const paletteEl = document.getElementById("command-palette-modal");
const approvalEl = document.getElementById("approval-modal");
const toastRegionEl = document.getElementById("toast-region");
const actionModalRootEl = document.getElementById("action-modal-root");

let repoLoadSeq = 0;
let channelLoadSeq = 0;
let filePreviewSeq = 0;
let mcpHubSeq = 0;
let mcpConfigSeq = 0;
let p2pHubSeq = 0;
let timeMachineSeq = 0;
let splitDiffSeq = 0;
let commitProofSeq = 0;
let commitDiffSeq = 0;
let lineAnchor = null;
const SIGNAL_TOAST_THROTTLE_MS = 2500;
const SIGNAL_ERROR_TOAST_THROTTLE_MS = 10000;
const SIGNAL_TOAST_CACHE_MAX = 128;

let signalRefreshTimer = null;
let signalFetchInFlight = false;
let signalPendingRepoId = null;
let lastSignalErrorToastAt = 0;
const signalToastState = new Map();
let activeActionModalClose = null;

function formatRepoSignalToast(repoName, kind) {
  if (kind === "ManifestUpdated") {
    return t("{repo}: yeni şifreli commit / güncelleme (Fetchle & İncele)", {repo: repoName});
  }
  if (kind === "SocialEventAppended") {
    return t("{repo}: yeni şifreli ekip mesajı", {repo: repoName});
  }
  if (kind === "EpochUpdated") {
    return t("{repo}: ekip üyeliği veya politika güncellendi", {repo: repoName});
  }
  if (kind === "SnapshotCreated") {
    return t("{repo}: yeni sunucu snapshot oluşturuldu", {repo: repoName});
  }
  return t("{repo}: yeni şifreli güncelleme alındı", {repo: repoName});
}

function shouldEmitSignalToast(key, seq) {
  const now = Date.now();
  const prev = signalToastState.get(key);
  if (prev) {
    const duplicateSeq = seq !== null && prev.seq !== null && seq <= prev.seq;
    const withinThrottle = now - prev.atMs < SIGNAL_TOAST_THROTTLE_MS;
    if (duplicateSeq || withinThrottle) {
      return false;
    }
  }
  if (signalToastState.size >= SIGNAL_TOAST_CACHE_MAX && !signalToastState.has(key)) {
    const oldestKey = signalToastState.keys().next().value;
    if (oldestKey !== undefined) {
      signalToastState.delete(oldestKey);
    }
  }
  signalToastState.set(key, { seq, atMs: now });
  return true;
}

function signalProjectName(repo) {
  return repo?.repo_name === repo?.repo_id ? null : repo?.repo_name;
}

function showProjectSignalToast(name, kind) {
  store.pushToast({ kind: "info", message: formatRepoSignalToast(name || t("Proje"), kind) });
}

function flushProjectSignalToasts(repoId) {
  const repo = store.getState().workspaces.find((workspace) => workspace.repo_id === repoId);
  for (const toast of signalToastState.values()) {
    if (toast.pending?.repoId === repoId) {
      const { kind, previous } = toast.pending;
      delete toast.pending;
      if (previous) {
        const now = store.getState();
        if (now.activeRepoId !== repoId) continue;
        const incoming = now.channels.filter(ch => ch.unread > (previous.get(ch.id) ?? 0));
        if (kind === "SocialEventAppended" &&
            (!incoming.length || localStorage.getItem(chatDndKey(now)) === "1")) continue;
        if (incoming.length && incoming.every(ch => ch.resume?.muted)) continue;
      }
      showProjectSignalToast(signalProjectName(repo), kind);
    }
  }
}

function scheduleActiveRepoSignalSync(repoId) {
  if (!repoId) {
    return;
  }
  if (signalPendingRepoId && signalPendingRepoId !== repoId) {
    flushProjectSignalToasts(signalPendingRepoId);
  }
  signalPendingRepoId = repoId;
  if (signalRefreshTimer !== null) {
    globalThis.clearTimeout(signalRefreshTimer);
  }
  signalRefreshTimer = globalThis.setTimeout(() => {
    signalRefreshTimer = null;
    drainSignalSync();
  }, 250);
}

async function drainSignalSync() {
  if (signalFetchInFlight) {
    return;
  }
  signalFetchInFlight = true;
  try {
    while (signalPendingRepoId) {
      const targetRepoId = signalPendingRepoId;
      signalPendingRepoId = null;
      if (store.getState().activeRepoId !== targetRepoId) {
        flushProjectSignalToasts(targetRepoId);
        continue;
      }
      try {
        await fetchRepo(targetRepoId);
      } catch (err) {
        const now = Date.now();
        if (now - lastSignalErrorToastAt >= SIGNAL_ERROR_TOAST_THROTTLE_MS) {
          lastSignalErrorToastAt = now;
          store.pushToast({
            kind: "warning",
            message: t("Otomatik fetch başarısız: {detail}", {detail: errMessage(err)}),
          });
        }
        flushProjectSignalToasts(targetRepoId);
        continue;
      }
      await refreshAfterProjectSync(targetRepoId);
    }
  } finally {
    signalFetchInFlight = false;
  }
}

function isApprovalBlocking() {
  return (
    Boolean(approvalEl && !approvalEl.hidden) ||
    store.getState().pendingApprovals.length > 0
  );
}

function errMessage(err) {
  const message = err instanceof Error ? err.message : String(err);
  return message.includes("project_name_carry_failed")
    ? t("Üye eklendi ancak proje adı paylaşılamadı. Proje adını tekrar güncelle.")
    : message;
}

function createUiModeSwitch(state) {
  const label = document.createElement("label");
  label.className = "technical-preference";
  const input = document.createElement("input");
  input.type = "checkbox";
  input.checked = state.uiMode === "expert";
  input.addEventListener("change", () => {
    store.setState({ uiMode: input.checked ? "expert" : "simple" });
    document.querySelector(".technical-preference input")?.focus();
  });
  label.append(input, t("Teknik ayrıntıları göster"));
  return label;
}

function formatPullErrorToast(err) {
  const raw = errMessage(err);
  const lower = raw.toLowerCase();
  if (lower.includes("uncommitted changes blocking checkout")) {
    return {
      kind: "warning",
      message: t("Pull durduruldu: Yerel dosyalarda kaydedilmemiş değişiklikler var, yerel dosyalarınız korundu ve üzerine yazılmadı. ({detail})", {detail: raw}),
      timeoutMs: 9000,
    };
  }
  if (lower.includes("untracked local files collide")) {
    return {
      kind: "warning",
      message: t("Pull durduruldu: Takip edilmeyen yerel dosyalar gelen dosyalarla çakışıyor, yerel dosyalarınız korundu ve üzerine yazılmadı. ({detail})", {detail: raw}),
      timeoutMs: 9000,
    };
  }
  if (lower.includes("non-fast-forward checkout refused")) {
    return {
      kind: "warning",
      message: t("Pull durduruldu: Yerel geçmiş ile uzak dal ayrışmış (fast-forward yapılamıyor). Yerel commitleriniz ve dosyalarınız korundu. ({detail})", {detail: raw}),
      timeoutMs: 9000,
    };
  }
  return { kind: "error", message: raw };
}

function isInsecureRemoteHttpError(raw) {
  const lower = String(raw ?? "").toLowerCase();
  return lower.includes("only allowed for loopback") && lower.includes("insecure");
}

function formatServerUrlError(err) {
  const raw = errMessage(err);
  if (isInsecureRemoteHttpError(raw)) {
    return t("Uzak sunucular için güvenli https bağlantısı zorunludur (127.0.0.1 / localhost dışında düz http kullanılamaz).");
  }
  return raw;
}

function parseServerUrlParts(rawUrl) {
  const value = String(rawUrl ?? "").trim();
  const idx = value.indexOf("://");
  if (idx > 0) {
    return {
      scheme: value.slice(0, idx) === "http" ? "http" : "https",
      host: value.slice(idx + 3),
    };
  }
  return { scheme: "https", host: value };
}

function composeServerUrl(scheme, rawHost) {
  const trimmed = String(rawHost ?? "").trim();
  if (!trimmed) {
    return "";
  }
  if (trimmed.includes("://")) {
    return trimmed;
  }
  return `${scheme}://${trimmed}`;
}

async function copyToClipboard(text, label = t("Metin")) {
  const str = String(text ?? "");
  if (!str) {
    return;
  }
  try {
    if (globalThis.navigator?.clipboard?.writeText) {
      await globalThis.navigator.clipboard.writeText(str);
      store.pushToast({ kind: "success", message: t("{label} panoya kopyalandı.", {label}) });
    } else {
      store.pushToast({
        kind: "warning",
        message: t("{label} otomatik kopyalanamadı; metni seçip Ctrl+C ile kopyalayın.", {label}),
      });
    }
  } catch (err) {
    store.pushToast({ kind: "error", message: t("{label} kopyalanamadı: {detail}", {label, detail: errMessage(err)}) });
  }
}

function closeActionModal() {
  if (activeActionModalClose) {
    const fn = activeActionModalClose;
    activeActionModalClose = null;
    fn();
  }
}

function openActionModal({ title, icon = "folder", wide = false, buildBody }) {
  closeSecurityPopover();
  closeActionModal();
  if (!actionModalRootEl) {
    return;
  }

  const prevActive = document.activeElement instanceof HTMLElement ? document.activeElement : null;

  const backdrop = document.createElement("div");
  backdrop.className = "modal-backdrop action-modal-root";
  backdrop.setAttribute("role", "dialog");
  backdrop.setAttribute("aria-modal", "true");
  backdrop.setAttribute("aria-label", title);

  const dialog = document.createElement("div");
  dialog.className = wide ? "modal-dialog modal-dialog--wide" : "modal-dialog";

  const header = document.createElement("div");
  header.className = "modal-header";
  const h2 = document.createElement("h2");
  h2.className = "modal-title";
  h2.appendChild(createIcon(icon, { size: 17 }));
  const titleText = document.createElement("span");
  titleText.textContent = title;
  h2.appendChild(titleText);

  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.className = "btn btn-ghost btn-icon";
  closeBtn.setAttribute("aria-label", t("Pencereyi kapat"));
  closeBtn.appendChild(createIcon("x", { size: 16 }));
  closeBtn.addEventListener("click", () => closeActionModal());

  header.append(h2, closeBtn);

  const body = document.createElement("div");
  body.className = "modal-body";
  buildBody(body, () => {
    if (backdrop.isConnected) closeActionModal();
  });

  dialog.append(header, body);
  backdrop.appendChild(dialog);
  actionModalRootEl.replaceChildren(backdrop);

  function onBackdropClick(event) {
    if (event.target === backdrop) {
      closeActionModal();
    }
  }
  function onKeydown(event) {
    if (event.isComposing || event.keyCode === 229) return;
    if (event.key === "Tab") {
      const items = [...dialog.querySelectorAll("button, input, select, textarea, summary, a[href]")]
        .filter(el => !el.disabled && el.getClientRects().length);
      const edge = event.shiftKey ? items[0] : items.at(-1);
      if (document.activeElement === edge) {
        event.preventDefault();
        (event.shiftKey ? items.at(-1) : items[0])?.focus();
      }
    }
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      closeActionModal();
    }
  }

  backdrop.addEventListener("click", onBackdropClick);
  document.addEventListener("keydown", onKeydown, true);

  activeActionModalClose = () => {
    backdrop.removeEventListener("click", onBackdropClick);
    document.removeEventListener("keydown", onKeydown, true);
    actionModalRootEl.replaceChildren();
    if (prevActive?.isConnected) prevActive.focus();
    else if (prevActive?.dataset.navKey) {
      [...document.querySelectorAll("[data-nav-key]")].find(el => el.dataset.navKey === prevActive.dataset.navKey)?.focus();
    }
  };

  const firstInput = body.querySelector("input:enabled, textarea:enabled, select:enabled, button:enabled");
  if (firstInput instanceof HTMLElement) {
    firstInput.focus();
  }
}

function appendFolderPicker(field, input) {
  const row = document.createElement("div");
  row.className = "path-input-row";
  row.appendChild(input);
  const button = document.createElement("button");
  button.type = "button";
  button.className = "btn btn-sm";
  button.appendChild(createIcon("folder", { size: 13 }));
  const label = document.createElement("span");
  label.textContent = t("Klasör Seç...");
  button.appendChild(label);
  button.addEventListener("click", async () => {
    const path = await actions.onPickFolder();
    if (path) {
      input.value = path;
    }
  });
  row.appendChild(button);
  field.appendChild(row);
}

const DEFAULT_SERVER_HOST = "127.0.0.1:8443";

function openRepoCreateOrCloneModal() {
  const state = store.getState();
  if (!state.identity) {
    store.setState({ activeMode: "chat" });
    document.getElementById("onboard-profile-name")?.focus();
    return;
  }
  openActionModal({
    title: LABELS.openProject,
    icon: "folder",
    wide: true,
    buildBody(body, close) {
      body.append(buildProjectPicker(state, actions, {
        onOpen: close,
        onServer: () => {
          close();
          openServerProjectModal();
        },
      }));
    },
  });
}

function openServerProjectModal() {
  openActionModal({
    title: t("Yeni Şifreli Depo veya Klonla"),
    icon: "folder",
    wide: true,
    buildBody(body, close) {
      if (!store.getState().identity) {
        const warn = document.createElement("div");
        warn.className = "status-banner status-banner--warning";
        warn.setAttribute("role", "alert");
        warn.appendChild(createIcon("alert-triangle", { size: 16 }));
        const msg = document.createElement("span");
        msg.textContent =
          t("Depo oluşturmak veya klonlamak için önce Kök Kimlik oluşturmalısınız (127.0.0.1:8443 sunucusunun açık olduğundan emin olun).");
        warn.appendChild(msg);

        const goBtn = document.createElement("button");
        goBtn.type = "button";
        goBtn.className = "btn btn-primary";
        goBtn.textContent = t("Kurulum Ekranına Git");
        goBtn.addEventListener("click", () => {
          close();
          store.setState({ activeMode: "code" });
        });

        const wrap = document.createElement("div");
        wrap.className = "stack";
        wrap.append(warn, goBtn);
        body.appendChild(wrap);
        return;
      }

      const tabs = document.createElement("div");
      tabs.className = "mode-switch";

      const initTab = document.createElement("button");
      initTab.type = "button";
      initTab.className = "mode-tab active";
      initTab.textContent = t("Yeni Depo Başlat");

      const cloneTab = document.createElement("button");
      cloneTab.type = "button";
      cloneTab.className = "mode-tab";
      cloneTab.textContent = t("Depo Klonla");
      tabs.append(initTab, cloneTab);

      const pane = document.createElement("div");
      pane.className = "stack";

      function showInit() {
        initTab.className = "mode-tab active";
        cloneTab.className = "mode-tab";

        const form = document.createElement("form");
        form.className = "stack";

        const nameField = document.createElement("div");
        nameField.className = "field";
        const nLbl = document.createElement("label");
        nLbl.className = "field-label";
        nLbl.htmlFor = "repo-init-name";
        nLbl.textContent = t("Depo Adı");
        const nameInput = document.createElement("input");
        nameInput.id = "repo-init-name";
        nameInput.type = "text";
        nameInput.className = "input";
        nameInput.placeholder = t("ornek-proje");
        nameInput.required = true;
        nameField.append(nLbl, nameInput);

        const pathField = document.createElement("div");
        pathField.className = "field";
        const pLbl = document.createElement("label");
        pLbl.className = "field-label";
        pLbl.htmlFor = "repo-init-path";
        pLbl.textContent = t("Yerel Klasör Yolu");
        const pathInput = document.createElement("input");
        pathInput.id = "repo-init-path";
        pathInput.type = "text";
        pathInput.className = "input mono";
        pathInput.placeholder = t("C:\\projeler\\ornek-proje");
        pathInput.required = true;
        pathField.appendChild(pLbl);
        appendFolderPicker(pathField, pathInput);

        const polGrid = document.createElement("div");
        polGrid.className = "form-grid";

        const socSel = document.createElement("select");
        socSel.className = "select";
        for (const [val, txt] of [
          ["FromJoin", t("Sosyal Geçmiş: Katılım Sonrası")],
          ["Full", t("Sosyal Geçmiş: Tam")],
        ]) {
          const o = document.createElement("option");
          o.value = val;
          o.textContent = txt;
          socSel.appendChild(o);
        }

        const codeSel = document.createElement("select");
        codeSel.className = "select";
        for (const [val, txt] of [
          ["Full", t("Kod Geçmişi: Tam")],
          ["FreshBaseline", t("Kod Geçmişi: Yeni Başlangıç")],
        ]) {
          const o = document.createElement("option");
          o.value = val;
          o.textContent = txt;
          codeSel.appendChild(o);
        }
        polGrid.append(socSel, codeSel);

        const strictRow = document.createElement("label");
        strictRow.className = "checkbox-row";
        const strictCb = document.createElement("input");
        strictCb.type = "checkbox";
        const strictLbl = document.createElement("span");
        strictLbl.textContent = t("Katı İmzalama Modu (Strict Human Presence)");
        strictRow.append(strictCb, strictLbl);

        const initErr = document.createElement("div");
        initErr.className = "status-banner status-banner--error";
        initErr.setAttribute("role", "alert");
        initErr.hidden = true;

        const submitBtn = document.createElement("button");
        submitBtn.type = "submit";
        submitBtn.className = "btn btn-primary";
        submitBtn.textContent = t("Şifreli Depoyu Oluştur");

        form.append(nameField, pathField, polGrid, strictRow, initErr, submitBtn);
        form.addEventListener("submit", async (event) => {
          event.preventDefault();
          initErr.hidden = true;
          initErr.textContent = "";
          submitBtn.disabled = true;
          try {
            const ws = await initRepo(pathInput.value.trim(), nameInput.value.trim(), {
              social_history: socSel.value,
              code_history: codeSel.value,
              strict_human_presence: strictCb.checked,
            });
            store.pushToast({ kind: "success", message: t("{repo} deposu oluşturuldu.", {repo: ws.repo_name}) });
            close();
            await refreshOverview(ws.repo_id);
            await actions.onApplyProfile(ws.repo_id);
          } catch (err) {
            const msg = errMessage(err);
            initErr.textContent = t("Depo oluşturulamadı: {detail}", {detail: msg});
            initErr.hidden = false;
            store.pushToast({ kind: "error", message: msg });
          } finally {
            submitBtn.disabled = false;
          }
        });
        pane.replaceChildren(form);
      }

      function showClone() {
        initTab.className = "mode-tab";
        cloneTab.className = "mode-tab active";

        const form = document.createElement("form");
        form.className = "stack";

        const idField = document.createElement("div");
        idField.className = "field";
        const iLbl = document.createElement("label");
        iLbl.className = "field-label";
        iLbl.htmlFor = "repo-clone-id";
        iLbl.textContent = t("Repo ID (UUID)");
        const idInput = document.createElement("input");
        idInput.id = "repo-clone-id";
        idInput.type = "text";
        idInput.className = "input mono";
        idInput.placeholder = "00000000-0000-0000-0000-000000000000";
        idInput.required = true;
        idField.append(iLbl, idInput);

        const destField = document.createElement("div");
        destField.className = "field";
        const dLbl = document.createElement("label");
        dLbl.className = "field-label";
        dLbl.htmlFor = "repo-clone-dest";
        dLbl.textContent = t("Hedef Klasör");
        const destInput = document.createElement("input");
        destInput.id = "repo-clone-dest";
        destInput.type = "text";
        destInput.className = "input mono";
        destInput.placeholder = t("C:\\projeler\\klon-depo");
        destInput.required = true;
        destField.appendChild(dLbl);
        appendFolderPicker(destField, destInput);

        const cloneErr = document.createElement("div");
        cloneErr.className = "status-banner status-banner--error";
        cloneErr.setAttribute("role", "alert");
        cloneErr.hidden = true;

        const submitBtn = document.createElement("button");
        submitBtn.type = "submit";
        submitBtn.className = "btn btn-success";
        submitBtn.textContent = t("Depoyu Klonla");

        form.append(idField, destField, cloneErr, submitBtn);
        form.addEventListener("submit", async (event) => {
          event.preventDefault();
          cloneErr.hidden = true;
          cloneErr.textContent = "";
          submitBtn.disabled = true;
          try {
            const repoId = idInput.value.trim();
            await cloneRepo(repoId, destInput.value.trim());
            store.pushToast({ kind: "success", message: t("Depo başarıyla klonlandı.") });
            close();
            await refreshOverview(repoId);
            await actions.onApplyProfile(repoId);
          } catch (err) {
            const msg = errMessage(err);
            cloneErr.textContent = t("Depo klonlanamadı: {detail}", {detail: msg});
            cloneErr.hidden = false;
            store.pushToast({ kind: "error", message: msg });
          } finally {
            submitBtn.disabled = false;
          }
        });
        pane.replaceChildren(form);
      }

      initTab.addEventListener("click", showInit);
      cloneTab.addEventListener("click", showClone);
      body.append(tabs, pane);
      showInit();
    },
  });
}

function isPullConflictError(err) {
  const lower = errMessage(err).toLowerCase();
  return (
    lower.includes("uncommitted changes blocking checkout") ||
    lower.includes("untracked local files collide") ||
    lower.includes("non-fast-forward checkout refused")
  );
}

function openConflictResolver(err) {
  const detail = document.createElement("div");
  detail.className = "status-banner status-banner--warning";
  detail.setAttribute("role", "status");
  detail.appendChild(createIcon("alert-triangle", { size: 15 }));
  const text = document.createElement("span");
  text.textContent = t("Güncellemeler uygulanamadı. Yerel dosyalarınız korundu.");
  detail.appendChild(text);

  openActionModal({
    title: t("Güvenli Çakışma Çözümü"),
    icon: "git-compare",
    buildBody(body, close) {
      const description = document.createElement("p");
      description.className = "text-sm text-secondary";
      description.textContent =
        t("Devam etmeden önce yerel değişikliklerinizi kaydedin, farkları inceleyin veya güvenli geri alma seçeneklerini açın.");
      const choices = document.createElement("div");
      choices.className = "stack";

      const save = document.createElement("button");
      save.type = "button";
      save.className = "btn btn-primary";
      save.textContent = LABELS.saveChanges;
      save.disabled = !["added", "modified", "deleted", "untracked"].some(
        key => store.getState().repoStatus?.[key]?.length,
      );
      save.addEventListener("click", () => {
        close();
        actions.onOpenSaveChanges();
      });

      const compare = document.createElement("button");
      compare.type = "button";
      compare.className = "btn";
      compare.textContent = t("Yerel değişiklikleri gör");
      compare.addEventListener("click", () => {
        close();
        actions.onNavigateMode("code", "diff");
      });

      const restore = document.createElement("button");
      restore.type = "button";
      restore.className = "btn";
      restore.textContent = t("Geri alma seçenekleri");
      restore.addEventListener("click", () => {
        close();
        actions.onNavigateMode("time-machine");
      });

      const keep = document.createElement("button");
      keep.type = "button";
      keep.className = "btn";
      keep.textContent = t("Yerel çalışmayı koru");
      keep.addEventListener("click", close);
      const diagnostics = document.createElement("details");
      const summary = document.createElement("summary");
      const reason = document.createElement("p");
      summary.textContent = t("Çakışma ayrıntıları");
      reason.textContent = errMessage(err);
      diagnostics.append(summary, reason);
      choices.append(keep, save, compare, restore);
      body.append(detail, description, choices, diagnostics);
    },
  });
}

function openProjectChangesModal(saveLocally = false) {
  const activeRepo = store.selectActiveRepo();
  if (!activeRepo) return;
  const state = store.getState();
  const status = state.repoStatus;
  const head = status?.head_oid;
  const label = saveLocally ? LABELS.saveChanges : LABELS.shareChanges;

  openActionModal({
    title: `${label} — ${activeRepo.repo_name}`,
    icon: saveLocally ? "history" : "upload",
    buildBody(body, close) {
      const form = document.createElement("form");
      form.className = "stack";
      const guide = document.createElement("p");
      guide.textContent = saveLocally
        ? t("Bu kayıt bu cihazda kalır. Ekibinize göndermek için daha sonra paylaşabilirsiniz.")
        : t("Bu işlem projenin paylaşım politikasına göre kayıtlı geçmişi gönderir. Yalnızca kayıtlı dosya sürümleri gönderilir.");
      form.append(guide);

      const messageLabel = document.createElement("label");
      messageLabel.htmlFor = "project-change-message";
      messageLabel.textContent = saveLocally ? t("Değişiklik özeti") : t("Ekip sohbetine not (isteğe bağlı)");
      const message = document.createElement("input");
      message.id = messageLabel.htmlFor;
      message.className = "input";
      message.required = saveLocally;
      form.append(messageLabel, message);

      const name = document.createElement("input");
      const email = document.createElement("input");
      if (saveLocally) {
        const details = document.createElement("details");
        const summary = document.createElement("summary");
        summary.textContent = t("Yazar bilgileri");
        name.className = email.className = "input";
        name.setAttribute("aria-label", t("Yazar adı"));
        name.value = state.identity?.short_fingerprint || "Netground Kullanıcısı";
        email.type = "email";
        email.setAttribute("aria-label", t("Yazar e-postası"));
        email.value = "dev@netground.local";
        details.append(summary, name, email);
        form.append(details);
      } else {
        const last = state.commitHistory.find(commit => commit.oid === head);
        const preview = document.createElement("p");
        preview.textContent = head
          ? t("Son kayıt: {summary}", {summary: last?.message_summary || head.slice(0, 8)})
          : t("Paylaşmak için önce değişikliklerinizi kaydedin.");
        form.prepend(preview);
      }

      const error = document.createElement("div");
      error.setAttribute("role", "alert");
      error.hidden = true;
      function showError(text, raw) {
        error.textContent = text;
        error.hidden = false;
        const details = document.createElement("details");
        const summary = document.createElement("summary");
        const detailText = document.createElement("p");
        summary.textContent = t("Hata ayrıntıları");
        detailText.textContent = raw;
        details.append(summary, detailText);
        error.append(details);
      }
      const submit = document.createElement("button");
      submit.type = "submit";
      submit.className = "btn btn-primary";
      submit.textContent = label;
      submit.disabled = !saveLocally && !head;
      form.append(error, submit);
      form.addEventListener("submit", async event => {
        event.preventDefault();
        if (submit.disabled || store.getState().syncing) return;
        const description = message.value.trim();
        if (saveLocally && (!description || !name.value.trim() || !email.value.trim())) {
          error.hidden = false;
          error.textContent = t("Özeti ve yazar bilgilerini doldurun.");
          return;
        }
        submit.disabled = true;
        error.hidden = true;
        store.setState({ syncing: true, syncLabel: saveLocally ? "Kaydediliyor…" : "Paylaşım hazırlanıyor…" });
        try {
          if (saveLocally) {
            await saveProjectChanges(activeRepo.repo_id, description, name.value.trim(), email.value.trim());
            store.pushToast({ kind: "success", message: t("Değişiklikler bu cihaza kaydedildi.") });
          } else {
            const result = await publishSavedChanges(activeRepo.repo_id, head, description || null);
            const warnings = result.warnings ?? [];
            if (warnings.length) {
              if (result.receipt?.ping_seq != null) message.value = "";
              showError(t("Paylaşım bazı bağlantılarda tamamlanamadı. Kayıt bu cihazda duruyor."), warnings.join("\n"));
              return;
            } else if (activeRepo.sync_mode === "P2p") {
              store.pushToast({ kind: "info", message: t("Kayıt paylaşım için hazır. Ekip cihazlarına ulaşma durumu henüz doğrulanmadı.") });
            } else {
              store.pushToast({ kind: "success", message: t("Kayıt proje sunucusuna gönderildi.") });
            }
          }
          close();
          if (store.getState().activeRepoId === activeRepo.repo_id) await refreshOverview(activeRepo.repo_id);
        } catch (err) {
          showError(saveLocally ? t("Yerel kayıt tamamlanamadı.") : t("Paylaşım doğrulanamadı. Kayıt bu cihazda duruyor."), errMessage(err));
        } finally {
          store.setState({ syncing: false, syncLabel: "Hazır" });
          submit.disabled = false;
        }
      });
      body.append(form);
    },
  });
}
function renderOnboardingView(container, state) {
  const wrap = document.createElement("div");
  wrap.className = "onboarding-wrap";

  const card = document.createElement("div");
  card.className = "onboarding-card";

  const hero = document.createElement("div");
  hero.className = "onboarding-hero";
  const iconBox = document.createElement("div");
  iconBox.className = "onboarding-icon-box";
  iconBox.appendChild(createIcon("shield-check", { size: 24 }));
  const heroText = document.createElement("div");
  const title = document.createElement("h1");
  title.className = "onboarding-title";
  title.textContent = state.identity ? t("Projeleriniz") : t("Netground’a hoş geldiniz");
  const sub = document.createElement("div");
  sub.className = "text-sm text-secondary";
  sub.textContent =
    t("Dosyalarınızı ve ekip sohbetinizi bir projede bir araya getirin.");
  heroText.append(title, sub);
  hero.append(iconBox, heroText);
  card.appendChild(hero);

  if (!state.runtimeReady) {
    const step = document.createElement("div");
    step.className = "onboarding-step";
    const banner = document.createElement("div");
    banner.className = "status-banner status-banner--warning";
    banner.appendChild(createIcon("alert-triangle", { size: 16 }));
    const txt = document.createElement("span");
    txt.textContent = hasTauriRuntime()
      ? t("Projeleriniz yükleniyor…")
      : t("Bu önizlemede proje verisi yok. Projelerinize Netground masaüstü uygulamasından ulaşabilirsiniz.");
    banner.appendChild(txt);
    step.appendChild(banner);
    card.appendChild(step);
    wrap.appendChild(card);
    container.replaceChildren(wrap);
    return;
  }

  if (!state.identity) {
    title.textContent = t("Profilini oluştur");
    card.append(profileEditor(state, actions, true));

    const step1 = document.createElement("details");
    step1.className = "onboarding-step";
    const summary = document.createElement("summary");
    summary.textContent = t("Ekibim kendi sunucusunu kullanıyor");
    step1.append(summary);
    const parts = parseServerUrlParts(state.serverUrl || DEFAULT_SERVER_HOST);
    const form = document.createElement("form");
    form.className = "stack";

    const urlField = document.createElement("div");
    urlField.className = "field";
    const uLbl = document.createElement("label");
    uLbl.className = "field-label";
    uLbl.htmlFor = "onboard-server-host";
    uLbl.textContent = t("Sunucu Adresi");
    const urlGroup = document.createElement("div");
    urlGroup.className = "url-input-group";
    const schemeSel = document.createElement("select");
    schemeSel.id = "onboard-server-scheme";
    schemeSel.className = "select";
    schemeSel.setAttribute("aria-label", t("Sunucu protokolü"));
    for (const s of ["https", "http"]) {
      const o = document.createElement("option");
      o.value = s;
      o.textContent = s;
      schemeSel.appendChild(o);
    }
    schemeSel.value = state.serverUrl ? parts.scheme : "http";
    const hostInput = document.createElement("input");
    hostInput.id = "onboard-server-host";
    hostInput.type = "text";
    hostInput.className = "input mono";
    hostInput.placeholder = DEFAULT_SERVER_HOST;
    hostInput.value = parts.host || DEFAULT_SERVER_HOST;
    hostInput.required = true;
    urlGroup.append(schemeSel, hostInput);
    urlField.append(uLbl, urlGroup);

    const invField = document.createElement("div");
    invField.className = "field";
    const iLbl = document.createElement("label");
    iLbl.className = "field-label";
    iLbl.htmlFor = "onboard-invite-code";
    iLbl.textContent = t("Davet Kodu (isteğe bağlı)");
    const invInput = document.createElement("input");
    invInput.id = "onboard-invite-code";
    invInput.type = "text";
    invInput.className = "input mono";
    invInput.placeholder = t("Sunucu davet kodu gerektiriyorsa girin");
    invField.append(iLbl, invInput);

    const onboardErr = document.createElement("div");
    onboardErr.className = "status-banner status-banner--error";
    onboardErr.setAttribute("role", "alert");
    onboardErr.hidden = true;

    const submitBtn = document.createElement("button");
    submitBtn.type = "submit";
    submitBtn.className = "btn btn-primary";
    submitBtn.textContent = t("Kök Kimliği Oluştur");

    form.append(urlField, invField, onboardErr, submitBtn);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      onboardErr.hidden = true;
      onboardErr.textContent = "";
      const targetUrl = composeServerUrl(schemeSel.value, hostInput.value);
      if (!targetUrl) {
        return;
      }
      submitBtn.disabled = true;
      try {
        await initIdentity(targetUrl, invInput.value.trim() || null);
        store.pushToast({ kind: "success", message: t("Hibrit PQC kök kimliği oluşturuldu.") });
        await refreshOverview();
      } catch (err) {
        const msg = errMessage(err);
        const friendly = formatServerUrlError(err);
        onboardErr.textContent = isInsecureRemoteHttpError(msg)
          ? friendly
          : t("Sunucuya bağlanılamadı veya kimlik oluşturulamadı ({url}): {detail}. Sunucuyu 'cargo run -p ng-server' ile çalıştırdığınızdan emin olun.", {url: targetUrl, detail: msg});
        onboardErr.hidden = false;
        store.pushToast({ kind: "error", message: friendly });
      } finally {
        submitBtn.disabled = false;
      }
    });
    step1.append(form);
    card.append(step1);
  } else {
    const recovery = document.createElement("div");
    recovery.className = "onboarding-step stack";
    const note = document.createElement("p");
    note.textContent = t("Kurtarma kiti, bu cihazı kaybederseniz kimliğinizi geri yüklemenize yardımcı olur. Kit ve parolasını güvenli yerlerde saklayın.");
    const button = document.createElement("button");
    button.type = "button";
    button.id = "setup-recovery";
    button.className = "btn";
    button.textContent = t("Kurtarma kitini hazırla");
    button.addEventListener("click", () => {
      actions.onNavigateMode("security");
      document.getElementById("recovery-kit-heading")?.focus();
    });
    recovery.append(note, button);
    const pickerStep = document.createElement("div");
    pickerStep.className = "onboarding-step stack";
    pickerStep.appendChild(buildProjectPicker(state, actions, { onServer: openServerProjectModal }));
    card.append(recovery, pickerStep);
  }

  const restoreStep = document.createElement("div");
  restoreStep.className = "onboarding-step onboarding-footer";
  const restore = document.createElement("button");
  restore.type = "button";
  restore.className = "btn";
  restore.textContent = t("Yedekten proje aç");
  restore.addEventListener("click", () => actions.onNavigateMode("vault"));
  restoreStep.appendChild(restore);
  card.appendChild(restoreStep);
  wrap.appendChild(card);
  container.replaceChildren(wrap);
}

function buildServerForm(state) {
  const parts = parseServerUrlParts(state.serverUrl || DEFAULT_SERVER_HOST);
  const form = document.createElement("form");
  form.className = "stack";

  const urlField = document.createElement("div");
  urlField.className = "field";
  const uLbl = document.createElement("label");
  uLbl.className = "field-label";
  uLbl.htmlFor = "settings-server-host";
  uLbl.textContent = t("Netground Sunucu Adresi");
  const urlGroup = document.createElement("div");
  urlGroup.className = "url-input-group";
  const schemeSel = document.createElement("select");
  schemeSel.id = "settings-server-scheme";
  schemeSel.className = "select";
  schemeSel.setAttribute("aria-label", t("Sunucu protokolü"));
  for (const s of ["https", "http"]) {
    const o = document.createElement("option");
    o.value = s;
    o.textContent = s;
    schemeSel.appendChild(o);
  }
  schemeSel.value = state.serverUrl ? parts.scheme : "http";
  const hostInput = document.createElement("input");
  hostInput.id = "settings-server-host";
  hostInput.type = "text";
  hostInput.className = "input mono";
  hostInput.value = parts.host;
  hostInput.placeholder = DEFAULT_SERVER_HOST;
  hostInput.required = true;
  urlGroup.append(schemeSel, hostInput);
  urlField.append(uLbl, urlGroup);

  const settingsErr = document.createElement("div");
  settingsErr.className = "status-banner status-banner--error";
  settingsErr.setAttribute("role", "alert");
  settingsErr.hidden = true;

  const saveBtn = document.createElement("button");
  saveBtn.type = "submit";
  saveBtn.className = "btn btn-primary";
  saveBtn.disabled = !state.runtimeReady;
  saveBtn.textContent = t("Sunucu Adresini Kaydet");

  const cancel = document.createElement("button");
  cancel.className = "btn btn-ghost";
  cancel.textContent = t("İptal");
  cancel.type = "button";
  cancel.addEventListener("click", () => {
    hostInput.value = parts.host;
    schemeSel.value = state.serverUrl ? parts.scheme : "http";
    settingsErr.hidden = true;
    delete form.dataset.dirty;
  });
  form.addEventListener("input", () => { form.dataset.dirty = "true"; });
  const controls = document.createElement("div");
  controls.className = "row-wrap";
  controls.append(saveBtn, cancel);
  form.append(urlField, settingsErr, controls);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    settingsErr.hidden = true;
    settingsErr.textContent = "";
    const url = composeServerUrl(schemeSel.value, hostInput.value);
    if (!url) {
      settingsErr.textContent = t("Sunucu adresi gir.");
      settingsErr.hidden = false;
      hostInput.focus();
      return;
    }
    saveBtn.disabled = true;
    try {
      const normalized = await setServerUrl(url);
      delete form.dataset.dirty;
      store.setState({ serverUrl: normalized });
      store.pushToast({ kind: "success", message: t("Sunucu adresi güncellendi: {url}", {url: normalized}) });
    } catch (err) {
      const friendly = formatServerUrlError(err);
      settingsErr.textContent = friendly;
      settingsErr.hidden = false;
      store.pushToast({ kind: "error", message: friendly });
    } finally {
      saveBtn.disabled = !state.runtimeReady;
    }
  });

  return form;
}

function renderTopbar(state, activeRepo) {
  if (!topbarEl) {
    return;
  }

  const left = document.createElement("div");
  left.className = "topbar-left";

  const title = document.createElement("div");
  title.className = "topbar-title";

  const activeCh = state.channels.find(ch => (ch.id ?? ch.name) === state.activeChannel);
  const headings = {
    security: LABELS.security,
    mcp: LABELS.connectAi,
    settings: LABELS.settings,
    p2p: t("Bağlantılar"),
    vault: LABELS.backup,
    "time-machine": LABELS.recovery,
    chat: activeCh?.is_private
      ? activeCh.name
      : `#${activeCh?.name ?? state.activeChannel}`,
    code: { files: LABELS.files, commits: LABELS.history, diff: LABELS.changes }[state.activeCodeTab],
  };
  if (activeRepo) {
    const project = document.createElement("span");
    project.className = "topbar-project";
    project.textContent = activeRepo.repo_name;
    title.append(project);
  }
  const page = document.createElement("h1");
  page.textContent = activeRepo || ["settings", "security", "mcp", "vault"].includes(state.activeMode)
    ? headings[state.activeMode]
    : "Netground";
  title.append(page);
  left.append(title);

  const right = document.createElement("div");
  right.className = "topbar-right";
  const focusedId = topbarEl.contains(document.activeElement) ? document.activeElement.id : null;

  const paletteBtn = document.createElement("button");
  paletteBtn.type = "button";
  paletteBtn.id = "quick-search";
  paletteBtn.className = "btn btn-sm btn-ghost";
  paletteBtn.setAttribute("aria-label", `${LABELS.search} (Ctrl+K)`);
  paletteBtn.appendChild(createIcon("search", { size: 13 }));
  const pTxt = document.createElement("span");
  pTxt.textContent = LABELS.search;
  paletteBtn.appendChild(pTxt);
  paletteBtn.addEventListener("click", () => actions.onOpenPalette());
  if (activeRepo) {
    const sync = document.createElement("span");
    sync.className = "sync-summary";
    sync.append(createIcon(state.lastError ? "alert-triangle" : "refresh", { size: 14 }),
      state.syncing ? t("Eşitleniyor…") : t(state.syncLabel || "Hazır"));
    if (state.lastError) sync.title = String(state.lastError);
    right.append(sync);
  }
  right.appendChild(paletteBtn);

  if (activeRepo) {
    const inspBtn = document.createElement("button");
    inspBtn.type = "button";
    inspBtn.id = "context-toggle";
    inspBtn.className = "btn btn-sm btn-ghost";
    inspBtn.setAttribute("aria-controls", "context-inspector");
    inspBtn.setAttribute("aria-expanded", String(state.inspectorOpen));
    inspBtn.append(
      createIcon(state.activeMode === "chat" ? "users" : "panel-right", { size: 16 }),
      state.activeMode === "chat" ? LABELS.members : LABELS.details,
    );
    inspBtn.addEventListener("click", () => actions.onToggleInspector());
    right.appendChild(inspBtn);
  }

  topbarEl.replaceChildren(left, right);
  if (focusedId) document.getElementById(focusedId)?.focus({ preventScroll: true });
}

function renderToasts(toasts) {
  if (!toastRegionEl) {
    return;
  }
  const nodes = toasts.map((toast) => {
    const el = document.createElement("div");
    el.className = `toast toast-${toast.kind || "info"}`;
    const iconName =
      toast.kind === "success"
        ? "check-circle"
        : toast.kind === "warning"
          ? "alert-triangle"
          : toast.kind === "error"
            ? "x-circle"
            : "info";
    el.appendChild(createIcon(iconName, { size: 16 }));
    const text = document.createElement("div");
    text.className = "toast-text";
    text.textContent = toast.message;
    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "btn btn-ghost btn-icon toast-close-btn";
    closeBtn.setAttribute("aria-label", t("Bildirimi kapat"));
    closeBtn.appendChild(createIcon("x", { size: 12 }));
    closeBtn.addEventListener("click", () => store.dismissToast(toast.id));
    el.append(text, closeBtn);
    return el;
  });
  toastRegionEl.replaceChildren(...nodes);
}

async function loadRepoData(repoId, { keepSelectedFile = true } = {}) {
  if (!repoId || !hasTauriRuntime()) {
    return;
  }
  const seq = ++repoLoadSeq;
  const chSeq = ++channelLoadSeq;
  const state = store.getState();
  const targetChannel = state.activeChannel;
  store.setState({ channelLoadStatus: "loading" });

  const [
    filesRes,
    statusRes,
    diffRes,
    commitsRes,
    proofRes,
    channelsRes,
    messagesRes,
    membersRes,
    snapshotsRes,
    taskLabelsRes,
    avatarsRes,
    activityRes,
  ] = await Promise.allSettled([
    listRepoFiles(repoId, null),
    getRepoStatus(repoId),
    getRepoDiff(repoId, null, null),
    getCommitHistory(repoId, null, 50),
    getCryptoProof(repoId, null),
    listChannels(repoId),
    readChannelMessages(repoId, targetChannel),
    listRepoMembers(repoId),
    listSnapshots(repoId),
    listTaskLabels(repoId),
    listMemberAvatars(repoId),
    listMemberActivity(repoId),
  ]);

  if (seq !== repoLoadSeq || store.getState().activeRepoId !== repoId) {
    return;
  }

  const patch = {
    lastError: null,
    favoriteChannels: getFavoriteChannels(store.getState().identity?.pubkey_hash || "local", repoId),
  };
  if (avatarsRes.status === "fulfilled") patch.memberAvatars = avatarsRes.value;
  if (activityRes.status === "fulfilled") patch.memberActivity = activityRes.value;
  if (taskLabelsRes.status === "fulfilled") patch.taskLabels = taskLabelsRes.value;
  if (filesRes.status === "fulfilled") {
    patch.repoFiles = filesRes.value;
  }
  if (statusRes.status === "fulfilled") {
    patch.repoStatus = statusRes.value;
  }
  if (diffRes.status === "fulfilled") {
    patch.repoDiff = diffRes.value;
  }
  if (commitsRes.status === "fulfilled") {
    patch.commitHistory = commitsRes.value;
  }
  if (proofRes.status === "fulfilled") {
    patch.cryptoProof = proofRes.value;
  }
  patch.channels = channelsRes.status === "fulfilled" ? channelsRes.value : [];
  if (
    chSeq === channelLoadSeq &&
    store.getState().activeChannel === targetChannel
  ) {
    patch.channelLoadStatus = messagesRes.status === "fulfilled" ? "ready" : "error";
    patch.messages = messagesRes.status === "fulfilled" ? messagesRes.value : [];
  }
  if (membersRes.status === "fulfilled") {
    patch.members = membersRes.value;
  }
  if (snapshotsRes.status === "fulfilled") {
    patch.snapshots = snapshotsRes.value;
  }

  store.setState(patch);

  if (keepSelectedFile && store.getState().selectedFilePath) {
    await loadFilePreview(repoId, store.getState().selectedFilePath, store.getState().selectedCommitOid);
  } else if (patch.repoFiles && patch.repoFiles.length > 0 && !store.getState().selectedFilePath) {
    await loadFilePreview(repoId, patch.repoFiles[0].path, null);
  }
}

async function loadFilePreview(repoId, relPath, rev = null) {
  const seq = ++filePreviewSeq;
  if (!repoId || !relPath) {
    lineAnchor = null;
    store.setState({
      selectedFilePath: null,
      selectedFileView: null,
      selectedLineRange: null,
    });
    return;
  }
  try {
    const view = await readRepoFile(repoId, relPath, rev);
    if (seq !== filePreviewSeq || store.getState().activeRepoId !== repoId) {
      return;
    }
    lineAnchor = null;
    store.setState({
      selectedFilePath: view.path,
      selectedFileView: view,
      selectedLineRange: null,
    });
  } catch (err) {
    if (seq !== filePreviewSeq || store.getState().activeRepoId !== repoId) {
      return;
    }
    store.pushToast({ kind: "error", message: t("Dosya okunamadı: {detail}", {detail: errMessage(err)}) });
  }
}

let inviteGrantsSeq = 0;

async function loadInviteGrantsData(repoId = store.getState().activeRepoId) {
  if (!repoId || !hasTauriRuntime()) {
    store.setState({ inviteGrants: [], inviteAudit: [], inviteIsAdmin: false });
    return;
  }
  const seq = ++inviteGrantsSeq;
  try {
    const overview = await listInviteGrants(repoId);
    if (seq !== inviteGrantsSeq || store.getState().activeRepoId !== repoId) {
      return;
    }
    store.setState({
      inviteGrants: Array.isArray(overview?.grants) ? overview.grants : [],
      inviteAudit: Array.isArray(overview?.audit) ? overview.audit : [],
      inviteIsAdmin: Boolean(overview?.is_admin),
    });
  } catch {
    if (seq !== inviteGrantsSeq) return;
    store.setState({ inviteGrants: [], inviteAudit: [], inviteIsAdmin: false });
  }
}

async function loadMcpHubData() {
  if (!hasTauriRuntime()) {
    return;
  }
  const seq = ++mcpHubSeq;
  const cfgSeq = ++mcpConfigSeq;
  const client = store.getState().mcpClient || "claude";
  const [cfgRes, grantsRes, auditRes] = await Promise.allSettled([
    getMcpConfig(client, null),
    listMcpGrants(null),
    readMcpAudit(),
  ]);
  if (seq !== mcpHubSeq) {
    return;
  }
  const patch = {};
  if (cfgRes.status === "fulfilled" && cfgSeq === mcpConfigSeq) {
    patch.mcpConfig = cfgRes.value;
  }
  if (grantsRes.status === "fulfilled") {
    patch.mcpGrants = grantsRes.value;
  }
  if (auditRes.status === "fulfilled") {
    patch.mcpAudit = auditRes.value;
  }
  store.setState(patch);
}

async function loadP2pHubData(repoId = store.getState().activeRepoId) {
  if (!repoId || !hasTauriRuntime()) {
    store.setState({
      p2pStatus: null,
      p2pEquivocations: [],
      p2pLoading: false,
      p2pError: null,
    });
    return;
  }
  const seq = ++p2pHubSeq;
  store.setState({ p2pLoading: true, p2pError: null });
  const [statusResult, equivocationsResult] = await Promise.allSettled([
    getP2pStatus(repoId),
    listP2pEquivocations(repoId),
  ]);
  if (seq !== p2pHubSeq || store.getState().activeRepoId !== repoId) {
    return;
  }
  const errors = [];
  if (statusResult.status === "rejected") {
    errors.push(t("Ağ durumu alınamadı: {detail}", {detail: errMessage(statusResult.reason)}));
  }
  if (equivocationsResult.status === "rejected") {
    errors.push(t("Karantina kayıtları alınamadı: {detail}", {detail: errMessage(equivocationsResult.reason)}));
  }
  store.setState({
    p2pStatus: statusResult.status === "fulfilled" ? statusResult.value : null,
    p2pEquivocations:
      equivocationsResult.status === "fulfilled" ? equivocationsResult.value : [],
    p2pLoading: false,
    p2pError: errors.length > 0 ? errors.join(" ") : null,
  });
}

async function refreshOverview(preferredRepoId = null) {
  if (!hasTauriRuntime()) {
    store.setState({ runtimeReady: false, loading: false, syncLabel: "Önizleme modu" });
    return;
  }

  store.setState({ loading: true, syncLabel: "Yükleniyor..." });
  try {
    const overview = await getOverview();
    const current = store.getState();
    const candidateId = preferredRepoId ?? current.activeRepoId ?? readSelectedProject();
    const stillExists = overview.workspaces.some((ws) => ws.repo_id === candidateId);
    const nextRepoId = stillExists
      ? candidateId
      : overview.workspaces[0]?.repo_id ?? null;
    if (current.activeRepoId !== nextRepoId) store.resetRepoScopedState();
    const expanded =
      current.expandedRepoIds.length > 0
        ? current.expandedRepoIds.filter((id) =>
            overview.workspaces.some((ws) => ws.repo_id === id),
          )
        : nextRepoId
          ? [nextRepoId]
          : [];

    store.setState({
      runtimeReady: true,
      loading: false,
      lastError: null,
      syncLabel: overview.server_url ? "Sunucu yapılandırıldı" : "Yerel çalışma",
      serverUrl: overview.server_url,
      identity: overview.identity,
      workspaces: overview.workspaces,
      projectLinks: overview.project_links ?? overview.workspaces.map(repo => ({ ...repo, connected: true })),
      activeRepoId: nextRepoId,
      expandedRepoIds:
        nextRepoId && !expanded.includes(nextRepoId) ? [...expanded, nextRepoId] : expanded,
    });

    if (nextRepoId) {
      await loadRepoData(nextRepoId);
    } else {
      store.resetRepoScopedState();
    }
  } catch (err) {
    store.setState({
      runtimeReady: true,
      loading: false,
      lastError: errMessage(err),
      syncLabel: "Hata",
    });
    store.pushToast({ kind: "error", message: errMessage(err) });
  }
}

async function refreshAfterProjectSync(repoId) {
  const state = store.getState();
  const repo = state.workspaces.find((workspace) => workspace.repo_id === repoId);
  if (state.activeRepoId === repoId || (repo?.sync_mode === "P2p" && !signalProjectName(repo))) {
    // A signed name can change on sync. Preserve the current selection.
    await refreshOverview();
  }
  flushProjectSignalToasts(repoId);
}

async function openSplitDiffForCommit(oid) {
  const activeRepo = store.selectActiveRepo();
  if (!activeRepo || !oid) {
    return;
  }
  const seq = ++splitDiffSeq;
  const repoId = activeRepo.repo_id;
  const summary =
    store.getState().commitHistory.find((c) => c.oid === oid || c.short_oid === oid) ?? null;

  try {
    const [diffText, proof] = await Promise.all([
      getCommitDiff(repoId, oid),
      getCryptoProof(repoId, oid),
    ]);
    if (seq !== splitDiffSeq || store.getState().activeRepoId !== repoId) {
      return;
    }
    store.setState({
      splitDiffCommit: {
        oid,
        summary: summary ?? { oid, short_oid: oid.slice(0, 8), message_summary: t("Commit Farkı") },
        diff: diffText,
        proof,
      },
    });
  } catch (err) {
    if (seq !== splitDiffSeq || store.getState().activeRepoId !== repoId) {
      return;
    }
    store.pushToast({ kind: "error", message: t("Diff açılamadı: {detail}", {detail: errMessage(err)}) });
  }
}

const approvalModal = initApprovalModal({
  container: approvalEl,
  onBeforeOpen() {
    closeSecurityPopover();
    closeActionModal();
    palette.close();
  },
  async onRefreshQueue() {
    const pending = await listPendingApprovals();
    store.setState({ pendingApprovals: Array.isArray(pending) ? pending : [] });
  },
  onResolved(requestId, approved) {
    store.setState((prev) => ({
      pendingApprovals: prev.pendingApprovals.filter((req) => req.request_id !== requestId),
    }));
    store.pushToast({
      kind: approved ? "success" : "warning",
      message: approved ? t("MCP isteği onaylandı.") : t("MCP isteği reddedildi."),
    });
  },
  onError(err) {
    store.pushToast({ kind: "error", message: t("Onay yanıtı iletilemedi: {detail}", {detail: errMessage(err)}) });
  },
});

const palette = initCommandPalette({
  container: paletteEl,
  searchRemote: hasTauriRuntime() ? async (query) => {
    const results = await searchPalette(query);
    return results.map((item) => item.kind === "repo"
      ? { ...item, subtitle: LABELS.project }
      : item);
  } : null,
  isBlocked: isApprovalBlocking,
  getLocalItems() {
    const state = store.getState();
    const activeRepo = store.selectActiveRepo();
    const items = [...buildDefaultQuickActions(activeRepo)];
    for (const ws of state.workspaces) {
      items.push({
        kind: "repo",
        repo_id: ws.repo_id,
        repo_name: ws.repo_name,
        title: ws.repo_name,
        subtitle: LABELS.project,
        target: ws.repo_id,
      });
    }
    if (activeRepo) {
      for (const ch of state.channels) {
        items.push({
          kind: "channel",
          repo_id: activeRepo.repo_id,
          repo_name: activeRepo.repo_name,
          title: `#${ch.name}`,
          subtitle: t("{repo} şifreli kanal", {repo: activeRepo.repo_name}),
          target: ch.id ?? ch.name,
        });
      }
    }
    return items;
  },
  async onSelect(item) {
    if (item.kind === "action") {
      const target = String(item.target ?? "");
      if (target.startsWith("mode:code:")) {
        actions.onNavigateMode("code", target.split(":")[2]);
      } else if (target.startsWith("mode:")) {
        actions.onNavigateMode(target.split(":")[1]);
      }
      return;
    }

    if (discardBlocked()) return;
    if (item.repo_id && item.repo_id !== store.getState().activeRepoId) {
      await actions.onSelectRepo(item.repo_id, { expand: true });
    }

    if (item.kind === "channel") {
      await actions.onSelectChannel(item.target);
    } else if (item.kind === "file") {
      store.setState({ activeMode: "code", activeCodeTab: "files" });
      await loadFilePreview(item.repo_id, item.target, null);
    } else if (item.kind === "commit") {
      await actions.onJumpToCommit(item.target);
    } else if (item.kind === "repo") {
      store.setState({ activeMode: "chat" });
    }
  },
  onOpenChange(open) {
    store.setState({ paletteOpen: open });
  },
});

function discardBlocked() {
  return contentEl.querySelector(".preferences form[data-dirty]") &&
    !window.confirm(t("Kaydedilmemiş değişiklikler var. Düzenlemeden çıkılsın mı?"));
}

// Coalesce rapid typing while keeping the newest write behind the in-flight one.
const pendingConversations = new Map();
const actions = {
  async onSaveConversation(key, repoId, channel, value) {
    const queued = pendingConversations.get(key);
    if (queued) { queued.value = value; return; }
    const next = {value};
    pendingConversations.set(key, next);
    try {
      while (next.value) {
        const current = next.value;
        next.value = null;
        await saveConversation(repoId, channel, current);
        // Sending reloads the sidebar before the cleared draft reaches disk.
        const state = store.getState();
        if (!next.value && !current.draft && state.activeRepoId === repoId &&
            state.channels.some(ch => ch.id === channel && ch.resume?.draft)) {
          store.setState({ channels: state.channels.map(ch => ch.id === channel
            ? { ...ch, resume: { ...ch.resume, draft: "" } } : ch) });
        }
      }
    } catch {
      store.pushToast({ kind:"warning", message:t("Taslak bu cihazda kaydedilemedi.") });
    } finally {
      pendingConversations.delete(key);
    }
  },
  getState() {
    return store.getState();
  },
  onRerender() {
    renderApp(store.getState());
  },
  onOpenPalette() {
    palette.open();
  },
  onHome(focusId = null) {
    const { projectLinks, identity } = store.getState();
    if (!identity) return store.setState({ activeMode: "chat" });
    if (!projectLinks?.length) return actions.onOpenRepoModal();
    openActionModal({ title: LABELS.projects, icon: "layers", wide: true, buildBody(body, close) {
      let busy = false;
      function button(key, label, icon, run) {
        const el = document.createElement("button");
        el.type = "button";
        el.className = "btn";
        el.dataset.projectAction = key;
        el.append(createIcon(icon, { size: 16 }), label);
        el.addEventListener("click", () => { if (!busy) run(); });
        return el;
      }
      function render(focus, confirmId = null, focusKey = null) {
        body.replaceChildren();
        const links = store.getState().projectLinks;
        for (const repo of links) {
          const id = repo.repo_id;
          if (repo.hidden && repo === links.find(l => l.hidden)) {
            const heading = document.createElement("h3");
            heading.textContent = t("Listeden kaldırılanlar");
            body.append(heading);
          }
          const row = document.createElement("section");
          row.className = "project-local";
          row.dataset.project = id;
          const title = button("open", repo.repo_name, repo.favorite ? "star" : "folder", () => {
            close();
            actions.onSelectRepo(id);
          });
          title.disabled = repo.hidden || !repo.connected;
          title.classList.add("project-local-name");
          const detail = document.createElement("div");
          detail.className = "project-local-detail";
          detail.textContent = repo.local_path;
          row.append(title, detail);
          const controls = document.createElement("div");
          controls.className = "project-local-actions";
          const error = document.createElement("div");
          error.className = "project-list-error";
          error.setAttribute("role", "alert");
          async function change(key) {
            if (key !== "folder" && discardBlocked()) return;
            busy = true;
            row.setAttribute("aria-busy", "true");
            error.textContent = "";
            try {
              if (!await projectMenuAction(id, key) || key === "folder") return;
              await refreshOverview();
              if (body.isConnected) render(id, null, {
                favorite:"unfavorite", unfavorite:"favorite", hide:"restore", restore:"open", reconnect:"open",
              }[key]);
            } catch (err) {
              error.textContent = String(err).includes("project_folder_mismatch")
                ? t("Bu klasördeki proje veya cihaz üyeliği doğrulanamadı.") : errMessage(err);
            } finally {
              busy = false;
              row.removeAttribute("aria-busy");
            }
          }
          const add = (key, label, icon) => controls.append(button(key,label,icon,()=>change(key)));
          if (confirmId === id) {
            const warning = document.createElement("p");
            warning.textContent = t("Yalnızca bu cihazdaki listeden kaldırılır. Dosyalar, üyelik ve erişim izinleri korunur.");
            row.append(warning);
            controls.append(button("cancel", t("İptal"), "x", ()=>render(id,null,"hide")),
              button("confirm", t("Listeden kaldır"), "archive", ()=>change("hide")));
          } else if (repo.hidden) {
            add("restore", t("Geri ekle"), "plus");
          } else {
            const state = store.getState();
            if (repo.connected && state.activeRepoId === id && state.members.some(m => m.is_self && m.role === "Admin")) {
              controls.append(button("rename", t("Proje adını değiştir"), "settings", () => actions.onRenameProject(repo)));
            }
            if (repo.connected) add("folder", t("Klasörü aç"), "folder-open");
            else {
              const missing = document.createElement("strong");
              missing.textContent = t("Klasör bağlantısı yok");
              row.append(missing);
              add("reconnect", t("Klasörü yeniden bağla"), "refresh");
            }
            if (repo.favorite) add("unfavorite", t("Favorilerden çıkar"), "star");
            else add("favorite", t("Favorilere ekle"), "star");
            if (repo.connected && state.activeRepoId === id && state.members.some(m => m.is_self)) {
              controls.append(button("leave", t("Projeden ayrıl"), "user", () => actions.onLeaveProject(store.selectActiveRepo())));
            }
            controls.append(button("hide", t("Listeden kaldır"), "archive", ()=>render(id,id,"cancel")));
          }
          row.append(controls, error);
          body.append(row);
          if (focus === id) queueMicrotask(() => {
            const target = row.querySelector('[data-project-action="'+focusKey+'"]:enabled') || row.querySelector("button:enabled");
            target?.focus();
          });
        }
        const add = button("add", LABELS.openProject, "plus", () => { close(); actions.onOpenRepoModal(); });
        add.classList.add("btn-primary");
        body.append(add);
      }
      render(focusId);
    } });
  },
  serverForm: buildServerForm,
  modeSwitch: createUiModeSwitch,
  onReload: () => refreshOverview(),
  onLanguage(language) {
    store.setState({ language });
    contentEl.querySelector("#ui-language")?.focus();
  },
  onTheme(theme) {
    store.setState({ theme });
    contentEl.querySelector(`[data-choice="${theme}"]`)?.focus();
  },
  onBack() {
    if (discardBlocked()) return;
    const { previousMode, returnKey } = store.getState();
    store.setState({ activeMode: previousMode || "chat" });
    [...document.querySelectorAll("[data-nav-key]")].find(el => el.dataset.navKey === returnKey)?.focus();
  },
  async onSettings(category, settingsTarget = null) {
    const current = store.getState();
    if (projectCategory(category) && !current.activeRepoId && category !== "vault") category = "device";
    if (discardBlocked()) return;
    const entering = current.activeMode !== "settings";
    const scope = projectCategory(category) ? "lastProjectSettings" : "lastUserSettings";
    store.setState({ activeMode: "settings", category, settingsTarget, [scope]: category,
      previousMode: entering ? current.activeMode : current.previousMode,
      returnKey: entering ? document.activeElement?.closest("[data-nav-key]")?.dataset.navKey : current.returnKey });
    if (category === "mcp") await loadMcpHubData();
    if (category === "people" && current.activeRepoId) await loadInviteGrantsData(current.activeRepoId);
    if (category === "p2p" && store.selectActiveRepo()?.sync_mode === "P2p") await loadP2pHubData(current.activeRepoId);
    if (category === "vault") await actions.onRefreshSnapshots();
  },
  onOpenRepoModal() {
    openRepoCreateOrCloneModal();
  },
  async onPickFolder() {
    try {
      return await pickFolderDialog();
    } catch (err) {
      store.pushToast({ kind: "error", message: t("Klasör seçilemedi: {detail}", {detail: errMessage(err)}) });
      return null;
    }
  },
  onShowError(err) {
    store.pushToast({ kind: "error", message: errMessage(err) });
  },
  async onInitIdentityP2p() {
    await initIdentityP2p();
    await refreshOverview();
  },
  onLeaveProject(project, member = null, label = "") {
    if (!project || store.getState().activeRepoId !== project.repo_id) return;
    const id = project.repo_id;
    const canLeave = store.getState().members.some(m => !m.is_self && m.role === "Admin");
    const title = member ? t("Ayrılma isteğini incele") : t("Projeden ayrıl");
    openActionModal({ title, icon: "user", buildBody(body, close) {
      const heading = document.createElement("strong");
      heading.textContent = member ? project.repo_name + " · " + label : project.repo_name;
      const note = document.createElement("p");
      const cancel = document.createElement("button");
      cancel.className = "btn";
      cancel.textContent = t("İptal");
      cancel.onclick = close;
      body.append(heading, note);
      if (!member && !canLeave) {
        note.textContent = t("Projede en az bir yönetici kalmalı.");
        const guide = document.createElement("p");
        guide.textContent = t("Önce Üyeler bölümünde bir üye seçip yöneticiliği devret.");
        body.append(guide, cancel);
        return;
      }
      note.textContent = member
        ? t("Üyenin gönderdiği kodu yapıştır. Onayladığında yeni verilere erişimi sona erer. Yerel dosyaları korunur.")
        : t("Kodu bir yöneticiye ilet. Yönetici onaylayana kadar üyeliğin sürer. Yerel dosyaların korunur.");
      const code = document.createElement("textarea");
      code.className = "input";
      code.rows = 3;
      code.maxLength = 8192;
      code.dataset.leaveCode = "";
      code.setAttribute("aria-label", t("Ayrılma kodu"));
      code.readOnly = !member;
      if (member) body.append(code);
      const status = document.createElement("p");
      status.className = "project-list-error";
      status.setAttribute("role","alert");
      status.dataset.leaveError = "";
      const confirm = document.createElement("button");
      confirm.dataset.leaveConfirm = "";
      confirm.className = member ? "btn btn-danger" : "btn btn-primary";
      confirm.textContent = member ? t("Ayrılmayı onayla") : t("Ayrılma kodu oluştur");
      const bar = document.createElement("div");
      bar.className = "row-wrap";
      bar.append(cancel, confirm);
      body.append(status, bar);
      confirm.onclick = async () => {
        if (store.getState().activeRepoId !== id || confirm.disabled) return;
        if (!member && code.value) return actions.onCopyText(code.value, t("Ayrılma kodu"));
        confirm.disabled = true;
        status.textContent = "";
        try {
          if (member) {
            const epoch = await acceptLeave(id, member.user_pubkey_hash, code.value.trim());
            const current = store.getState();
            if (current.activeRepoId === id && store.selectActiveRepo()?.epoch <= epoch) {
              // The signed transition succeeded. Discard older in-flight reads
              // before projecting it, even if the next full refresh is delayed.
              ++repoLoadSeq;
              store.setState({
                members: current.members.filter(m => m.user_pubkey_hash !== member.user_pubkey_hash),
                workspaces: current.workspaces.map(ws => ws.repo_id === id ? { ...ws, epoch } : ws),
              });
            }
            if (body.isConnected) close();
            await actions.afterRoleChange(project, true);
          } else {
            code.value = await leaveRequest(id, project.epoch);
            status.before(code);
            cancel.textContent = t("Kapat");
            confirm.textContent = t("Kodu kopyala");
            code.select();
          }
        } catch {
          status.textContent = t("İstek doğrulanamadı. Üye listesini yenileyip yeni bir kodla dene.");
        } finally {
          confirm.disabled = false;
        }
      };
    }});
  },
  onRenameProject(repo) {
    const id = repo.repo_id;
    openActionModal({ title: t("Proje adını değiştir"), icon: "settings", buildBody(body, close) {
      const form = document.createElement("form");
      form.className = "field";
      const field = document.createElement("input");
      field.className = "input";
      field.dataset.projectName = "";
      field.setAttribute("aria-label", t("Proje adı"));
      field.required = true;
      field.maxLength = 80;
      field.value = repo.repo_name;
      const note = document.createElement("p");
      note.className = "text-secondary";
      note.textContent = t("Yeni ad tüm üyelere eşitlenir. Klasör adı değişmez.");
      const status = document.createElement("div");
      status.className = "project-list-error";
      status.setAttribute("role", "alert");
      const save = document.createElement("button");
      save.className = "btn btn-primary";
      save.textContent = t("Kaydet");
      const cancel = document.createElement("button");
      cancel.type = "button";
      cancel.className = "btn";
      cancel.textContent = t("İptal");
      cancel.onclick = close;
      const bar = document.createElement("div");
      bar.className = "row-wrap";
      bar.append(cancel, save);
      form.append(note, field, status, bar);
      body.append(form);
      form.onsubmit = async (event) => {
        event.preventDefault();
        const name = field.value.trim();
        if (save.disabled || store.getState().activeRepoId !== id) return;
        if (!name || name === repo.repo_name) { field.focus(); return; }
        field.disabled = save.disabled = true;
        try {
          await projectMenuAction(id, "rename", { name, expected: repo.repo_name });
          if (body.isConnected) close();
          if (repo.sync_mode === "P2p") {
            void syncP2pRepo(id).catch(() => store.pushToast({kind:"warning", message:t("Eşitleme bekleniyor.")}));
          }
          await refreshOverview();
        } catch (error) {
          status.textContent = String(error).includes("project_name_changed") ? t("Proje adı değişti. Güncellemeleri alıp tekrar dene.")
            : String(error).includes("project_name_invalid") ? t("Geçerli bir proje adı gir.") : errMessage(error);
          field.disabled = save.disabled = false;
          field.focus();
        }
      };
    }});
  },
  async onCreateP2pRepo({ path, name, template }) {
    if (!["empty", "web_static", "rust_api"].includes(template)) {
      throw new Error(t("Geçersiz başlangıç şablonu."));
    }
    const repoName = String(name ?? "").trim();
    if (!repoName) {
      throw new Error(t("Proje adı boş olamaz."));
    }
    await createProjectFromTemplate(path, template);
    const workspace = await initRepoP2p(path, repoName, {
      social_history: "FromJoin",
      code_history: "Full",
      strict_human_presence: false,
    });
    // A newly created project has only its owner. Persist the owner profile
    // before the first composer is exposed, even if the window closes immediately.
    const { profileName, profileUsername } = store.getState();
    if (profileName && profileUsername) {
      try {
        await saveMemberProfileDraft(workspace.repo_id, profileName, profileUsername);
        await exchangeMemberProfile(workspace.repo_id, { action: "request" });
      } catch (error) {
        store.pushToast({ kind: "warning", message: t("Profilim bölümünden tekrar dene. {detail}", {detail: errMessage(error)}) });
      }
    }
    closeActionModal();
    store.setState({ activeMode: "chat", activeChannel: "genel" });
    await refreshOverview(workspace.repo_id);
    return workspace;
  },
  async onCloneRepoP2p(ticket, destPath) {
    const workspace = await cloneRepoP2p(ticket, destPath);
    closeActionModal();
    store.setState({ activeMode: "chat", activeChannel: "genel" });
    await refreshOverview(workspace.repo_id);
    await actions.onApplyProfile(workspace.repo_id);
    return workspace;
  },
  async getRepoP2pTicket(repoId) {
    return getRepoP2pTicket(repoId);
  },
  async onRefreshP2p() {
    await loadP2pHubData();
  },
  async onAddP2pPeer(ticket) {
    const repoId = store.getState().activeRepoId;
    if (!repoId) {
      return;
    }
    const status = await addP2pPeer(repoId, ticket);
    store.setState({ p2pStatus: status, p2pError: null });
    await loadP2pHubData(repoId);
  },
  async onRemoveP2pPeer(nodeId) {
    const repoId = store.getState().activeRepoId;
    if (!repoId) {
      return;
    }
    try {
      const status = await removeP2pPeer(repoId, nodeId);
      store.setState({ p2pStatus: status });
      await loadP2pHubData(repoId);
    } catch (err) {
      actions.onShowError(err);
    }
  },
  async onSyncP2pRepo() {
    const repoId = store.getState().activeRepoId;
    if (!repoId) {
      return;
    }
    store.setState({ syncing: true, syncLabel: "Ekip güncellemeleri alınıyor…" });
    try {
      const result = await syncP2pRepo(repoId);
      store.pushToast(result.warnings?.length
        ? { kind: "warning", message: t("Bazı ekip bağlantıları yanıt vermedi. Yalnızca alınabilen güncellemeler gösteriliyor.") }
        : { kind: "success", message: t("Ekip güncellemeleri tamamlandı ({count} yeni etkinlik).", {count: result.new_social_events}) });
      await refreshAfterProjectSync(repoId);
      await loadP2pHubData(repoId);
    } catch (err) {
      store.pushToast({ kind: "error", message: t("P2P eşitlemesi başarısız: {detail}", {detail: errMessage(err)}) });
    } finally {
      store.setState({ syncing: false, syncLabel: "Hazır" });
    }
  },
  async getAiChangeSummary(repoId) {
    const seq = ++timeMachineSeq;
    try {
      const summary = await getAiChangeSummary(repoId);
      if (seq === timeMachineSeq && store.getState().activeRepoId === repoId) {
        store.setState({ aiChangeSummary: summary });
      }
      return summary;
    } catch (err) {
      if (seq === timeMachineSeq && store.getState().activeRepoId === repoId) {
        actions.onShowError(err);
      }
      return null;
    }
  },
  async onRefreshTimeMachine() {
    const repoId = store.getState().activeRepoId;
    if (repoId) {
      await actions.getAiChangeSummary(repoId);
    }
  },
  onReviewMcpConnection(client, name, binPath, disconnect = false) {
    if (store.getState().mcpInstallBusy) return;
    const repoId = store.getState().activeRepoId;
    openActionModal({
      title: disconnect ? t("{name} bağlantısını kes", {name}) : t("{name} bağlantısını incele", {name}),
      icon: "cpu",
      buildBody(body, close) {
        const status = document.createElement("p");
        status.setAttribute("role", "status");
        status.textContent = t("Ayar dosyası aranıyor…");
        const paths = document.createElement("div");
        paths.className = "stack";
        const controls = document.createElement("div");
        controls.className = "row-wrap";
        const cancel = document.createElement("button");
        cancel.type = "button";
        cancel.className = "btn";
        cancel.textContent = t("Vazgeç");
        cancel.addEventListener("click", close);
        const confirm = document.createElement("button");
        confirm.type = "button";
        confirm.className = "btn btn-primary";
        confirm.textContent = disconnect ? t("Bağlantıyı kes") : t("Bağlan");
        confirm.hidden = true;
        controls.append(cancel, confirm);
        body.append(status, paths, controls);

        previewMcpConfig(client).then((preview) => {
          status.textContent = disconnect
            ? t("Netground kaydı kaldırılır. Açık istemciyi yeniden başlatın. Proje izinlerini ayrıca inceleyebilirsiniz.")
            : t("Netground kaydı ayar dosyasına yazılır ve yerel bağlantı test edilir. Proje izinleri ayrı verilir.");
          const config = document.createElement("p");
          config.textContent = t("Ayar dosyası · {path}", {path: preview.config_path});
          const backup = document.createElement("p");
          backup.textContent = preview.backup_directory
            ? t("Varsa mevcut dosyanın yedeği bu klasöre yazılır · {path}", {path: preview.backup_directory})
            : t("Ayar dosyası mevcutsa değişiklikten önce aynı klasöre yedeklenir.");
          paths.append(config, backup);
          confirm.hidden = false;
          confirm.addEventListener("click", async () => {
            if (store.getState().mcpInstallBusy) return;
            if (store.getState().activeRepoId !== repoId) {
              status.textContent = t("Seçili proje değişti. Bağlantıyı yeniden inceleyin.");
              confirm.disabled = true;
              return;
            }
            store.setState({ mcpInstallBusy: true });
            confirm.disabled = true;
            status.textContent = t("Ayarlar güncelleniyor…");
            try {
              const result = disconnect
                ? { disconnected: true, backup_path: await disconnectMcpClient(client, binPath, preview.config_path) }
                : await detectAndInstallMcpClient(client, binPath, repoId, preview.config_path);
              store.setState({ mcpConnectionResults: { ...store.getState().mcpConnectionResults, [client]: result } });
              close();
            } catch (err) {
              const details = document.createElement("details");
              const summary = document.createElement("summary");
              summary.textContent = t("Hata ayrıntısı");
              const error = document.createElement("p");
              error.textContent = errMessage(err);
              details.append(summary, error);
              status.textContent = t("İşlem tamamlanamadı. Ayrıntıları inceleyip yeniden deneyebilirsiniz.");
              paths.append(details);
              confirm.disabled = false;
            } finally {
              store.setState({ mcpInstallBusy: false });
            }
          });
        }).catch((err) => {
          status.textContent = t("İstemcinin ayar dosyası bulunamadı veya okunamadı. Kurulumu kontrol edin.");
          paths.textContent = errMessage(err);
        });
      },
    });
  },
  async restoreTimeMachineCommit(repoId, commitOid) {
    try {
      const result = await restoreTimeMachineCommit(repoId, commitOid);
      store.pushToast({
        kind: "success",
        message:
          t("Geri alma tamamlandı. {updated} dosya güncellendi, {removed} dosya kaldırıldı. Bu işlem yalnızca bu cihazda yapıldı.", {updated: result.updated_files, removed: result.removed_files}),
      });
      await refreshOverview(repoId);
      await actions.getAiChangeSummary(repoId);
      return result;
    } catch (err) {
      actions.onShowError(err);
      return null;
    }
  },
  previewRestore(repoId, commitOid) {
    return getRepoDiff(repoId, null, commitOid);
  },
  onOpenSaveChanges() {
    openProjectChangesModal(true);
  },
  onOpenWork() {
    const id = store.getState().activeRepoId;
    if (!id) return;
    openActionModal({ title: t("Ekip işleri"), icon: "check-circle", wide: true, buildBody(body, close) {
      renderWork(body, store.getState(), {
        active: () => body.isConnected && store.getState().activeRepoId === id,
        read: () => listWork(id),
        write: change => changeWork(id, change),
        show: oid => { close(); actions.onOpenSplitDiff(oid); },
        error: errMessage,
      });
    } });
  },
  onOpenReviews() {
    const id = store.getState().activeRepoId;
    if (!id) return;
    openActionModal({ title: t("İncelemeler"), icon: "message-square", wide: true, buildBody(body, close) {
      const active = () => body.isConnected && store.getState().activeRepoId === id;
      const open = fn => (...args) => {
        if (!active()) return;
        close();
        fn(...args);
      };
      const links = { onJumpToFileLine: open(actions.onJumpToFileLine), onOpenSplitDiff: open(actions.onOpenSplitDiff) };
      async function refresh(focusId) {
        body.setAttribute("aria-busy", "true");
        try {
          const items = await readChannelMessages(id, "genel");
          if (!active()) return;
          const reviews = items.filter(m => m.verified && !m.hidden && !m.retracted && m.kind === "review_comment").reverse();
          const me = store.getState().members.find(m => m.is_self);
          body.replaceChildren();
          if (!reviews.length) body.textContent = t("Henüz satır yorumu yok.");
          for (const done of [false, true]) {
            const group = reviews.filter(m => !!m.marks?.resolved === done);
            if (!group.length) continue;
            const heading = document.createElement("h3");
            heading.textContent = (done ? t("Çözüldü") : t("Bekleyen incelemeler")) + " · " + group.length;
            body.append(heading);
            for (const m of group) {
              const card = buildReviewCard(m, links);
              const text = document.createElement("p");
              text.className = "review-text";
              text.textContent = m.message;
              const footer = document.createElement("div");
              footer.className = "row-wrap";
              footer.append(m.author_hint || m.author_pubkey_hash.slice(0,8));
              card.append(text, footer);
              body.append(card);
              if (["Admin","Moderator"].includes(me?.role) ||
                  (me?.role === "Member" && me.user_pubkey_hash === m.author_pubkey_hash)) {
                const toggle = document.createElement("button");
                toggle.className = "btn btn-sm";
                toggle.textContent = done ? t("Yeniden aç") : t("Çözüldü olarak işaretle");
                toggle.onclick = async () => {
                  if (!active() || body.getAttribute("aria-busy")==="true") return;
                  toggle.disabled = true;
                  try {
                    await setMessageMark(id, "genel", m.message_id, "resolved", !done);
                    if (active()) await refresh(m.message_id);
                  } catch (err) { actions.onShowError(err); }
                  finally { toggle.disabled = false; }
                };
                footer.append(toggle);
                if (focusId === m.message_id) toggle.focus();
              }
            }
          }
        } catch (err) { if (active()) body.textContent = errMessage(err); }
        finally { body.removeAttribute("aria-busy"); }
      }
      refresh();
    } });
  },
  onOpenBranches() {
    const { activeRepoId: id, repoStatus: status, members } = store.getState();
    if (!id || !status) return;
    const { head_branch: current, head_oid: head, branches = {} } = status;
    const dirty = ["added", "modified", "deleted", "untracked"].some(k => status[k]?.length);
    const writer = members.some(m => m.is_self && ["Member","Admin","Moderator"].includes(m.role));
    openActionModal({ title: t("Dallar"), icon: "git-branch", buildBody(body, close) {
      body.classList.add("branch-panel");
      const heading = document.createElement("strong");
      heading.textContent = current || "HEAD";
      body.append(heading);
      const hint = document.createElement("p");
      hint.textContent = !head || !current ? t("Önce bir kayıt oluştur.")
        : !writer ? t("Salt okunur") : dirty ? t("Dal değiştirmeden önce değişiklikleri kaydet.") : "";
      if (hint.textContent) body.append(hint);
      if (!head || !current) return;
      const result = document.createElement("pre");
      result.setAttribute("role", "status");
      const blocked = !writer || dirty;
      let busy = false;
      async function change(target, tip) {
        if (busy || blocked || store.getState().activeRepoId !== id) return;
        busy = true;
        try {
          await switchBranch(id, current, head, target, tip);
          close();
          if (store.getState().activeRepoId !== id) return;
          store.setState({ selectedCommitOid: null, selectedFilePath: null, selectedFileView: null, selectedLineRange: null });
          await refreshOverview(id);
        } catch (err) {
          if (body.isConnected) result.textContent = t("Dal değiştirilemedi. Adı ve çalışma klasörünü kontrol et.");
          else actions.onShowError(err);
        } finally { busy = false; }
      }
      const names = Object.keys(branches).filter(k => k !== current);
      if (names.length) {
        const row = document.createElement("div");
        row.className = "row-wrap";
        const select = document.createElement("select");
        select.className = "input";
        select.setAttribute("aria-label", t("Dallar"));
        for (const name of names) select.add(new Option(name, name));
        select.onchange = () => { result.textContent = ""; };
        const compare = document.createElement("button");
        compare.className = "btn";
        compare.textContent = t("Karşılaştır");
        compare.onclick = async () => {
          const name = select.value;
          compare.disabled = true;
          try {
            const diff = await getRepoDiff(id, head, branches[name]);
            if (select.value === name) result.textContent = diff || t("Fark yok.");
          } catch (err) { actions.onShowError(err); }
          finally { compare.disabled = false; }
        };
        const apply = document.createElement("button");
        apply.className = "btn btn-primary";
        apply.textContent = t("Dal değiştir");
        apply.disabled = blocked;
        apply.onclick = () => change(select.value, branches[select.value]);
        row.append(select, compare, apply);
        body.append(row);
      }
      const form = document.createElement("form");
      form.className = "row-wrap";
      const input = document.createElement("input");
      input.className = "input";
      input.placeholder = t("Yeni dal adı");
      input.setAttribute("aria-label", input.placeholder);
      input.disabled = blocked;
      input.maxLength = 200;
      input.required = true;
      const create = document.createElement("button");
      create.className = "btn";
      create.textContent = t("Dal oluştur");
      create.disabled = blocked;
      form.append(input, create);
      form.onsubmit = event => {
        event.preventDefault();
        if (input.value.trim()) change(input.value.trim(), null);
      };
      body.append(form, result);
    } });
  },
  onOpenCommitPushModal() {
    openProjectChangesModal();
  },
  onToggleInspector() {
    if (!store.selectActiveRepo()) return;
    store.toggleInspector();
    document.getElementById(store.getState().inspectorOpen
      ? "context-close" : "context-toggle")?.focus();
  },
  onToggleRepoExpanded(repoId) {
    store.toggleRepoExpanded(repoId);
  },
  async onSelectRepo(repoId, { expand = true } = {}) {
    if (expand) store.ensureRepoExpanded(repoId);
    const current = store.getState();
    if (current.activeRepoId !== repoId) {
      store.resetRepoScopedState();
      store.setState({ activeRepoId: repoId, activeMode: "chat", activeChannel: "genel" });
      await loadRepoData(repoId, { keepSelectedFile: false });
    } else if (["settings", "security", "mcp"].includes(current.activeMode)) {
      store.setState({ activeMode: "chat" });
    }
  },
  async onSelectRepoSubItem(repoId, mode, codeTab = null) {
    store.ensureRepoExpanded(repoId);
    const switching = store.getState().activeRepoId !== repoId;
    if (switching) {
      store.resetRepoScopedState();
    }
    const scoped = ["p2p", "vault", "security", "mcp"].includes(mode);
    const patch = { activeRepoId: repoId, activeMode: scoped ? "chat" : mode };
    if (switching) patch.activeChannel = "genel";
    if (codeTab) {
      patch.activeCodeTab = codeTab;
    }
    store.setState(patch);
    if (switching) {
      await loadRepoData(repoId, { keepSelectedFile: false });
    }
    if (scoped) {
      if (store.getState().activeRepoId === repoId) await actions.onSettings(mode);
    } else if (mode === "time-machine") {
      await actions.getAiChangeSummary(repoId);
    } else if (!switching && mode === "chat") {
      await actions.onSelectChannel(store.getState().activeChannel);
    } else if (!switching && mode === "code" && codeTab === "diff") {
      await actions.onClearCommitView();
    }
  },
  async onNavigateMode(mode, codeTab = null) {
    if (mode === "settings") return actions.onSettings(store.getState().lastUserSettings || "profile");
    if (["security", "mcp", "vault", "p2p"].includes(mode)) return actions.onSettings(mode);
    if (discardBlocked()) return;
    const patch = { activeMode: mode };
    if (codeTab) patch.activeCodeTab = codeTab;
    store.setState(patch);
    if (mode === "code" && codeTab === "diff") {
      await actions.onClearCommitView();
    } else if (mode === "time-machine") {
      const repoId = store.getState().activeRepoId;
      if (repoId) {
        await actions.getAiChangeSummary(repoId);
      }
    }
  },
  async onSelectFile(relPath) {
    const activeRepo = store.selectActiveRepo();
    if (!activeRepo) {
      return;
    }
    await loadFilePreview(activeRepo.repo_id, relPath, store.getState().selectedCommitOid);
  },
  onSelectLine(lineNum, shiftKey) {
    if (shiftKey && lineAnchor !== null) {
      const startLine = Math.min(lineAnchor, lineNum);
      const endLine = Math.max(lineAnchor, lineNum);
      store.setState({ selectedLineRange: { startLine, endLine } });
    } else {
      lineAnchor = lineNum;
      store.setState({ selectedLineRange: { startLine: lineNum, endLine: lineNum } });
    }
  },
  onClearLineSelection() {
    lineAnchor = null;
    store.setState({ selectedLineRange: null });
  },
  async onSendReviewComment({ commitOid, filePath, startLine, endLine, body, status }) {
    const activeRepo = store.selectActiveRepo();
    if (!activeRepo) {
      return;
    }
    try {
      await sendReviewComment({
        repoId: activeRepo.repo_id,
        commitOid,
        filePath,
        startLine,
        endLine,
        body,
        status,
      });
      lineAnchor = null;
      store.setState({ selectedLineRange: null, activeMode: "chat", activeChannel: "genel" });
      store.pushToast({ kind: "success", message: t("Satır yorumu şifreli sohbete gönderildi.") });
      await actions.onSelectChannel("genel");
    } catch (err) {
      store.pushToast({ kind: "error", message: errMessage(err) });
    }
  },
  async onSelectCommit(oid) {
    const activeRepo = store.selectActiveRepo();
    if (!activeRepo || !oid) {
      return;
    }
    const seq = ++commitProofSeq;
    const repoId = activeRepo.repo_id;
    try {
      const proof = await getCryptoProof(repoId, oid);
      if (seq !== commitProofSeq || store.getState().activeRepoId !== repoId) {
        return;
      }
      store.setState({ selectedCommitOid: oid, cryptoProof: proof, inspectorOpen: true });
    } catch (err) {
      if (seq !== commitProofSeq || store.getState().activeRepoId !== repoId) {
        return;
      }
      store.pushToast({ kind: "error", message: errMessage(err) });
    }
  },
  async onOpenCommitDiffInCode(oid) {
    const activeRepo = store.selectActiveRepo();
    if (!activeRepo || !oid) {
      return;
    }
    const seq = ++commitDiffSeq;
    const pSeq = ++commitProofSeq;
    const repoId = activeRepo.repo_id;
    try {
      const [diff, proof] = await Promise.all([
        getCommitDiff(repoId, oid),
        getCryptoProof(repoId, oid),
      ]);
      if (
        seq !== commitDiffSeq ||
        pSeq !== commitProofSeq ||
        store.getState().activeRepoId !== repoId
      ) {
        return;
      }
      store.setState({
        activeMode: "code",
        activeCodeTab: "diff",
        selectedCommitOid: oid,
        repoDiff: diff,
        cryptoProof: proof,
      });
    } catch (err) {
      if (seq !== commitDiffSeq || store.getState().activeRepoId !== repoId) {
        return;
      }
      store.pushToast({ kind: "error", message: errMessage(err) });
    }
  },
  async onClearCommitView() {
    const activeRepo = store.selectActiveRepo();
    if (!activeRepo) {
      return;
    }
    const seq = ++commitDiffSeq;
    const pSeq = ++commitProofSeq;
    const repoId = activeRepo.repo_id;
    try {
      const [diff, proof, status] = await Promise.all([
        getRepoDiff(repoId, null, null),
        getCryptoProof(repoId, null),
        getRepoStatus(repoId),
      ]);
      if (
        seq !== commitDiffSeq ||
        pSeq !== commitProofSeq ||
        store.getState().activeRepoId !== repoId
      ) {
        return;
      }
      store.setState({ selectedCommitOid: null, repoDiff: diff, cryptoProof: proof, repoStatus: status });
      if (store.getState().selectedFilePath) {
        await loadFilePreview(repoId, store.getState().selectedFilePath, null);
      }
    } catch (err) {
      if (seq !== commitDiffSeq || store.getState().activeRepoId !== repoId) {
        return;
      }
      store.pushToast({ kind: "error", message: errMessage(err) });
    }
  },
  async onFetchRepo() {
    const activeRepo = store.selectActiveRepo();
    if (!activeRepo) {
      return;
    }
    store.setState({ syncing: true, syncLabel: "Güncellemeler alınıyor…" });
    try {
      const res = await fetchRepo(activeRepo.repo_id);
      store.pushToast(res.warnings?.length
        ? { kind: "warning", message: t("Bazı ekip bağlantıları yanıt vermedi. Yalnızca alınabilen güncellemeler gösteriliyor.") }
        : { kind: "info", message: t("Güncelleme kontrolü tamamlandı ({count} yeni ekip etkinliği).", {count: res.new_social_events}) });
      await refreshAfterProjectSync(activeRepo.repo_id);
    } catch (err) {
      store.pushToast({ kind: "error", message: errMessage(err) });
    } finally {
      store.setState({ syncing: false, syncLabel: "Hazır" });
    }
  },
  async onFetchAndRefresh() {
    await actions.onFetchRepo();
  },
  async onPullRepo() {
    const activeRepo = store.selectActiveRepo();
    if (!activeRepo) {
      return;
    }
    store.setState({ syncing: true, syncLabel: "Güncellemeler uygulanıyor…" });
    try {
      const result = await pullRepo(activeRepo.repo_id);
      store.pushToast(result.fetch?.warnings?.length
        ? { kind: "warning", message: t("Bazı ekip bağlantıları yanıt vermedi. Yalnızca alınabilen değişiklikler uygulandı.") }
        : { kind: "info", message: result.checked_out_commit
          ? t("Alınan sürüm proje dosyalarına uygulandı.")
          : t("Uygulanacak yeni bir sürüm bulunamadı.") });
      await refreshOverview(activeRepo.repo_id);
    } catch (err) {
      if (isPullConflictError(err)) {
        openConflictResolver(err);
      } else {
        store.pushToast(formatPullErrorToast(err));
      }
    } finally {
      store.setState({ syncing: false, syncLabel: "Hazır" });
    }
  },
  onChannelMenu(repoId, id) {
    const current = () => {
      const state = store.getState();
      if (state.activeRepoId !== repoId) return;
      return state.channels.find(ch => (ch.id ?? ch.name) === id);
    };
    const channel = current();
    if (!channel) return;
    openActionModal({ title: channel.is_private ? channel.name : "#" + channel.name, icon: channel.is_private ? "lock" : "hash", buildBody(body, close) {
      const list = document.createElement("div");
      list.className = "stack";
      body.append(list);
      function action(label, icon, run) {
        const button = document.createElement("button");
        button.type = "button";
        button.className = "btn";
        button.append(createIcon(icon, { size: 16 }), label);
        button.onclick = () => {
          close();
          const latest = current();
          if (latest && latest.archived === channel.archived && latest.name === channel.name) run(latest);
        };
        list.append(button);
      }
      action(t("Kanalı aç"), channel.is_private ? "lock" : "hash", () => actions.onSelectChannel(id));
      const userHash = store.getState().identity?.pubkey_hash || "local";
      const isFav = getFavoriteChannels(userHash, repoId).includes(id);
      action(isFav ? t("Favorilerden çıkar") : t("Favorilere ekle"), "star", () => {
        const nextFavs = toggleFavoriteChannel(userHash, repoId, id);
        store.setState({ favoriteChannels: nextFavs });
      });
      if (channel.is_private) {
        if (store.getState().members.some(m => m.is_self && m.role === "Admin")) {
          action(t("Özel kanal üyeleri"), "users", ch => actions.onOpenPrivateChannelMembers(ch));
        }
        return;
      }
      if (!canManageChatChannels(store.getState()) || ["genel", "sistem-olaylari"].includes(id)) return;
      if (channel.archived) action(t("Kanalı geri aç"), "history", ch => actions.onOpenChannelEditor(ch));
      else {
        action(t("Kanalı düzenle"), "settings", ch => actions.onOpenChannelEditor(ch));
        action(t("Kanalı arşivle"), "archive", ch => actions.onOpenChannelEditor(ch, true));
      }
    }});
  },

  onOpenAttachmentModal() {
    const repo = store.selectActiveRepo();
    const state = store.getState();
    const channelId = state.activeChannel;
    if (!repo || !channelId) return;
    openActionModal({ title: t("Dosya ekle"), icon: "upload", buildBody(body, close) {
      const form = document.createElement("form");
      form.className = "stack";

      const pathLabel = document.createElement("label");
      pathLabel.htmlFor = "attachment-file-path";
      pathLabel.textContent = t("Dosya yolu");
      const pathRow = document.createElement("div");
      pathRow.className = "row";
      const pathInput = document.createElement("input");
      pathInput.id = pathLabel.htmlFor;
      pathInput.className = "input attachment-path-input";
      pathInput.required = true;
      const pickBtn = document.createElement("button");
      pickBtn.type = "button";
      pickBtn.className = "btn";
      pickBtn.textContent = t("Dosya seç…");
      pickBtn.addEventListener("click", async () => {
        try {
          const picked = await pickAttachmentFileDialog();
          if (picked) pathInput.value = picked;
        } catch (err) {
          error.textContent = String(err?.message || err);
        }
      });
      pathRow.append(pathInput, pickBtn);

      const capLabel = document.createElement("label");
      capLabel.htmlFor = "attachment-caption";
      capLabel.textContent = t("Açıklama (isteğe bağlı)");
      const capInput = document.createElement("input");
      capInput.id = capLabel.htmlFor;
      capInput.className = "input";
      capInput.maxLength = 400;

      const note = document.createElement("p");
      note.className = "text-xs text-muted private-channel-note";
      note.textContent = t("En fazla 16 MiB. Yalnızca PNG, JPEG ve WebP görseller önizlenir; SVG ve diğer dosyalar güvenle indirme kartı olarak gösterilir.");

      const error = document.createElement("div");
      error.setAttribute("role", "alert");

      const toolbar = document.createElement("div");
      toolbar.className = "row-wrap";
      const cancel = document.createElement("button");
      cancel.type = "button";
      cancel.className = "btn";
      cancel.textContent = t("Vazgeç");
      cancel.addEventListener("click", close);
      const submit = document.createElement("button");
      submit.type = "submit";
      submit.className = "btn btn-primary";
      submit.textContent = t("Şifreleyip gönder");
      toolbar.append(cancel, submit);

      form.append(pathLabel, pathRow, capLabel, capInput, note, error, toolbar);
      form.addEventListener("submit", async event => {
        event.preventDefault();
        const filePath = pathInput.value.trim();
        if (!filePath) {
          error.textContent = t("Dosya eklemek için bir dosya seçin.");
          return;
        }
        submit.disabled = true;
        cancel.disabled = true;
        pickBtn.disabled = true;
        error.textContent = "";
        try {
          await sendAttachment(repo.repo_id, channelId, filePath, capInput.value.trim());
          close();
          if (store.getState().activeRepoId === repo.repo_id) {
            await actions.onSelectChannel(channelId);
          }
          store.pushToast({ kind: "success", message: t("Dosya şifrelenip gönderildi.") });
        } catch (err) {
          error.textContent = String(err?.message || err);
        } finally {
          submit.disabled = false;
          cancel.disabled = false;
          pickBtn.disabled = false;
        }
      });
      body.append(form);
    }});
  },

  async onLoadAttachmentPreview(repoId, attachmentId) {
    return getAttachmentPreview(repoId, attachmentId);
  },

  async onSaveAttachment(repoId, attachmentId) {
    try {
      const saved = await saveAttachment(repoId, attachmentId, null);
      if (saved) {
        store.pushToast({ kind: "success", message: t("Dosya kaydedildi.") });
      }
    } catch (err) {
      store.pushToast({ kind: "error", message: String(err?.message || err) });
    }
  },

  onOpenPrivateChannelCreator() {
    const repo = store.selectActiveRepo();
    const state = store.getState();
    if (!repo || !state.members.some(m => m.is_self && m.role === "Admin")) return;
    openActionModal({ title: t("Yeni özel kanal"), icon: "lock", buildBody(body, close) {
      const form = document.createElement("form");
      form.className = "stack";

      const titleLabel = document.createElement("label");
      titleLabel.htmlFor = "priv-ch-title";
      titleLabel.textContent = t("Özel kanal adı");
      const titleInput = document.createElement("input");
      titleInput.id = titleLabel.htmlFor;
      titleInput.className = "input";
      titleInput.required = true;
      titleInput.maxLength = 64;

      const topicLabel = document.createElement("label");
      topicLabel.htmlFor = "priv-ch-topic";
      topicLabel.textContent = t("Kanal konusu");
      const topicInput = document.createElement("input");
      topicInput.id = topicLabel.htmlFor;
      topicInput.className = "input";
      topicInput.maxLength = 240;

      const policyLabel = document.createElement("label");
      policyLabel.htmlFor = "priv-ch-policy";
      policyLabel.textContent = t("Geçmiş erişimi");
      const policySelect = document.createElement("select");
      policySelect.id = policyLabel.htmlFor;
      policySelect.className = "input";
      const fromJoinOpt = document.createElement("option");
      fromJoinOpt.value = "from_join";
      fromJoinOpt.textContent = t("Katılım sonrası (Yeni üyeler geçmişi göremez)");
      const fullOpt = document.createElement("option");
      fullOpt.value = "full";
      fullOpt.textContent = t("Tam geçmiş (Yeni üyeler geçmişi görebilir)");
      policySelect.append(fromJoinOpt, fullOpt);

      const membersHeading = document.createElement("span");
      membersHeading.className = "text-sm font-semibold";
      membersHeading.textContent = t("Özel kanal üyeleri");
      const memberList = document.createElement("div");
      memberList.className = "private-member-list";
      const checkboxes = [];
      for (const member of state.members) {
        const row = document.createElement("label");
        row.className = "private-member-option";
        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.value = member.user_pubkey_hash;
        cb.checked = member.is_self;
        if (member.is_self) cb.disabled = true;
        checkboxes.push(cb);
        const text = document.createElement("span");
        const name = member.confirmed_profile?.display_name || member.display_name || member.user_pubkey_hash.slice(0, 10);
        text.textContent = `${name} (${member.role})`;
        row.append(cb, text);
        memberList.append(row);
      }

      const note = document.createElement("p");
      note.className = "text-xs text-muted private-channel-note";
      note.textContent = t("Özel kanal mesajları ve başlıkları ayrı bir anahtarla şifrelenir. Çıkarılan üyeler yeni anahtar dönemindeki mesajları okuyamaz; ancak daha önce eriştikleri geçmiş mesajlar cihazlarında kalmış olabilir.");

      const error = document.createElement("div");
      error.setAttribute("role", "alert");

      const toolbar = document.createElement("div");
      toolbar.className = "row-wrap";
      const cancel = document.createElement("button");
      cancel.type = "button";
      cancel.className = "btn";
      cancel.textContent = t("Vazgeç");
      cancel.addEventListener("click", close);
      const submit = document.createElement("button");
      submit.type = "submit";
      submit.className = "btn btn-primary";
      submit.textContent = t("Özel kanalı oluştur");
      toolbar.append(cancel, submit);

      form.append(titleLabel, titleInput, topicLabel, topicInput, policyLabel, policySelect, membersHeading, memberList, note, error, toolbar);
      form.addEventListener("submit", async event => {
        event.preventDefault();
        submit.disabled = true;
        cancel.disabled = true;
        error.textContent = "";
        try {
          const selected = checkboxes.filter(cb => cb.checked).map(cb => cb.value);
          const created = await createPrivateChannel(repo.repo_id, titleInput.value.trim(), topicInput.value.trim(), selected, policySelect.value);
          close();
          if (store.getState().activeRepoId === repo.repo_id) {
            const channels = await listChannels(repo.repo_id);
            store.setState({ channels });
            await actions.onSelectChannel(created.id);
          }
          store.pushToast({ kind: "success", message: t("Özel kanal oluşturuldu.") });
        } catch (err) {
          error.textContent = String(err?.message || err);
        } finally {
          submit.disabled = false;
          cancel.disabled = false;
        }
      });
      body.append(form);
    }});
  },

  async onOpenPrivateChannelMembers(channel) {
    const repo = store.selectActiveRepo();
    const state = store.getState();
    if (!repo || !channel?.is_private || !state.members.some(m => m.is_self && m.role === "Admin")) return;
    let activeChannel = channel;
    try {
      const fresh = await listPrivateChannels(repo.repo_id);
      const match = Array.isArray(fresh) ? fresh.find(item => item.id === channel.id) : null;
      if (match) {
        activeChannel = {
          ...channel,
          name: match.title,
          channel_epoch: match.channel_epoch,
          private_members: match.member_hashes,
          details: { ...(channel.details || {}), topic: match.topic },
        };
      }
    } catch {
      // Fall back to the cached channel view if refresh fails offline.
    }
    openActionModal({ title: t("Özel kanal üyeleri"), icon: "lock", buildBody(body, close) {
      const form = document.createElement("form");
      form.className = "stack";

      const metaBadge = document.createElement("p");
      metaBadge.className = "text-xs text-muted";
      metaBadge.textContent = t("Özel kanal · Epoch {epoch}", { epoch: activeChannel.channel_epoch ?? 0 });

      const titleLabel = document.createElement("label");
      titleLabel.htmlFor = "priv-edit-title";
      titleLabel.textContent = t("Özel kanal adı");
      const titleInput = document.createElement("input");
      titleInput.id = titleLabel.htmlFor;
      titleInput.className = "input";
      titleInput.required = true;
      titleInput.maxLength = 64;
      titleInput.value = activeChannel.name || "";

      const topicLabel = document.createElement("label");
      topicLabel.htmlFor = "priv-edit-topic";
      topicLabel.textContent = t("Kanal konusu");
      const topicInput = document.createElement("input");
      topicInput.id = topicLabel.htmlFor;
      topicInput.className = "input";
      topicInput.maxLength = 240;
      topicInput.value = activeChannel.details?.topic || "";

      const currentMembers = new Set(activeChannel.private_members || []);
      const memberList = document.createElement("div");
      memberList.className = "private-member-list";
      const checkboxes = [];
      for (const member of state.members) {
        const row = document.createElement("label");
        row.className = "private-member-option";
        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.value = member.user_pubkey_hash;
        cb.checked = currentMembers.has(member.user_pubkey_hash);
        if (member.is_self && member.role === "Admin") {
          cb.checked = true;
          cb.disabled = true;
        }
        checkboxes.push(cb);
        const text = document.createElement("span");
        const name = member.confirmed_profile?.display_name || member.display_name || member.user_pubkey_hash.slice(0, 10);
        text.textContent = `${name} (${member.role})`;
        row.append(cb, text);
        memberList.append(row);
      }

      const note = document.createElement("p");
      note.className = "text-xs text-muted private-channel-note";
      note.textContent = t("Üye listesi değiştiğinde kanal anahtarı otomatik olarak yenilenir. Çıkarılan üyeler yeni mesajları ve başlık değişikliklerini göremez.");

      const error = document.createElement("div");
      error.setAttribute("role", "alert");

      const toolbar = document.createElement("div");
      toolbar.className = "row-wrap";
      const cancel = document.createElement("button");
      cancel.type = "button";
      cancel.className = "btn";
      cancel.textContent = t("Vazgeç");
      cancel.addEventListener("click", close);
      const submit = document.createElement("button");
      submit.type = "submit";
      submit.className = "btn btn-primary";
      submit.textContent = t("Üyeleri ve anahtarı yenile");
      toolbar.append(cancel, submit);

      form.append(metaBadge, titleLabel, titleInput, topicLabel, topicInput, memberList, note, error, toolbar);
      form.addEventListener("submit", async event => {
        event.preventDefault();
        submit.disabled = true;
        cancel.disabled = true;
        error.textContent = "";
        try {
          const selected = checkboxes.filter(cb => cb.checked).map(cb => cb.value);
          await updatePrivateChannelMembers(repo.repo_id, channel.id, selected, titleInput.value.trim(), topicInput.value.trim());
          close();
          if (store.getState().activeRepoId === repo.repo_id) {
            const channels = await listChannels(repo.repo_id);
            store.setState({ channels });
            await actions.onSelectChannel(channel.id);
          }
          store.pushToast({ kind: "success", message: t("Özel kanal anahtarı yenilendi.") });
        } catch (err) {
          error.textContent = String(err?.message || err);
        } finally {
          submit.disabled = false;
          cancel.disabled = false;
        }
      });
      body.append(form);
    }});
  },

  onOpenChannelEditor(channel = null, archive = false) {
    const repo = store.selectActiveRepo();
    if (!repo || !canManageChatChannels(store.getState())) return;
    const restore = channel?.archived === true;
    const title = restore ? t("Kanalı geri aç") : archive ? t("Kanalı arşivle") : channel ? t("Kanalı düzenle") : t("Kanal ekle");
    openActionModal({ title, icon: restore ? "history" : archive ? "archive" : "hash", buildBody(body, close) {
      const form = document.createElement("form");
      form.className = "stack";
      let name = null;
      let details = null;
      if (archive || restore) {
        const description = document.createElement("p");
        description.textContent = restore
          ? t("#{channel} geçmişi korunacak. Yazma izni olan üyeler tekrar mesaj gönderebilecek.", {channel: channel.name})
          : t("#{channel} okunabilir kalacak. Bu kanala artık yeni mesaj gönderilemeyecek.", {channel: channel.name});
        form.append(description);
      } else {
        const label = document.createElement("label");
        label.htmlFor = "chat-channel-name";
        label.textContent = t("Kanal adı");
        name = document.createElement("input");
        name.id = label.htmlFor;
        name.className = "input";
        name.value = channel?.name ?? "";
        name.required = true;
        name.maxLength = 48;
        name.setAttribute("aria-describedby", "chat-channel-hint chat-channel-error");
        const hint = document.createElement("span");
        hint.id = "chat-channel-hint";
        hint.className = "text-muted text-sm";
        hint.textContent = t("En fazla 48 karakter. En az bir harf veya rakam kullanın.");
        form.append(label, name, hint);
        function property(key, title, limit) {
          const input = document.createElement("input");
          input.className = "input";
          input.id = "channel-" + key;
          if (key === "position") {
            input.type = "number";
            input.min = "0";
            input.max = "65535";
          } else input.maxLength = limit;
          input.value = channel?.details?.[key] ?? (key === "position" ? 0 : "");
          const caption = document.createElement("label");
          caption.htmlFor = input.id;
          caption.textContent = title;
          form.append(caption, input);
          return input;
        }
        const topic = property("topic", t("Kanal konusu"), 160);
        const category = property("category", t("Kategori"), 32);
        const position = property("position", t("Sıra"));
        const orderHint = document.createElement("span");
        orderHint.id = "channel-order-hint";
        orderHint.className = "text-muted text-sm";
        orderHint.textContent = t("Küçük sayılar önce gelir. Aynı sıradaki kanallar ada göre dizilir.");
        position.setAttribute("aria-describedby", orderHint.id);
        form.append(orderHint);
        details = () => ({ topic: topic.value.trim(), category: category.value.trim(), position: Number(position.value) });
      }
      const error = document.createElement("div");
      error.id = "chat-channel-error";
      error.setAttribute("role", "alert");
      const toolbar = document.createElement("div");
      toolbar.className = "row-wrap";
      const cancel = document.createElement("button");
      cancel.type = "button";
      cancel.className = "btn";
      cancel.textContent = t("Vazgeç");
      cancel.addEventListener("click", close);
      const submit = document.createElement("button");
      submit.type = "submit";
      submit.className = "btn btn-primary";
      const submitLabel = restore ? t("Geri aç") : archive ? t("Arşivle") : channel ? t("Kaydet") : t("Kanalı oluştur");
      submit.textContent = submitLabel;
      toolbar.append(cancel, submit);
      if (channel && !archive && !restore) {
        const archiveButton = document.createElement("button");
        archiveButton.type = "button";
        archiveButton.className = "btn";
        archiveButton.textContent = t("Kanalı arşivle");
        archiveButton.addEventListener("click", () => actions.onOpenChannelEditor(channel, true));
        toolbar.append(archiveButton);
      }
      form.append(error, toolbar);
      form.addEventListener("submit", async event => {
        event.preventDefault();
        const buttons = [...toolbar.querySelectorAll("button")];
        buttons.forEach(button => { button.disabled = true; });
        form.setAttribute("aria-busy", "true");
        submit.textContent = t("Kaydediliyor…");
        error.textContent = "";
        try {
          const updated = await updateChatChannel(repo.repo_id, channel?.id ?? channel?.name ?? null,
            name?.value.trim() ?? null, archive, restore, details?.() ?? null);
          close();
          if (store.getState().activeRepoId === repo.repo_id) {
            await actions.onSelectChannel(updated.id);
            const heading = topbarEl?.querySelector("h1");
            if (heading) {
              heading.tabIndex = -1;
              heading.focus();
            }
          }
          const message = restore ? t("Kanal geri açıldı.") : archive ? t("Kanal arşivlendi.") : channel ? t("Kaydedildi") : t("Kanal oluşturuldu.");
          store.pushToast({ kind: "success", message });
          if (repo.sync_mode === "P2p") {
            void syncP2pRepo(repo.repo_id).then(report => {
              if (report.warnings?.length) throw new Error("Synchronization incomplete");
            }).catch(() => store.pushToast({
              kind: "warning", message: t("Kanal bu cihazda kaydedildi. Eşitleme bekleniyor."),
            }));
          }
        } catch (err) {
          const detail = typeof err === "string" ? err : err?.message;
          if (detail?.endsWith("Bu kanal adı zaten kullanılıyor.")) {
            error.textContent = t("Bu kanal adı zaten kullanılıyor.");
          } else if (detail?.includes("invalid channel name")) {
            error.textContent = t("En fazla 48 karakter. En az bir harf veya rakam kullanın.");
          } else if (restore) {
            error.textContent = t("Kanal geri açılamadı. Güncellemeleri alıp yetkinizi kontrol edin.");
          } else {
            error.textContent = detail ?? t("Kanal kaydedilemedi.");
          }
        } finally {
          form.removeAttribute("aria-busy");
          submit.textContent = submitLabel;
          buttons.forEach(button => { button.disabled = false; });
          if (error.textContent) (name ?? submit).focus();
        }
      });
      body.append(form);
    } });
  },
  onSearchChat() {
    const state = store.getState();
    if (!state.activeRepoId) return;
    openActionModal({ title: t("Mesajlarda ara"), icon: "search", wide: true,
      buildBody(body, close) {
        buildChatSearch(body, close, state, () => state.activeRepoId === store.getState().activeRepoId,
          actions.onSelectChannel);
      },
    });
  },
  async onSelectChannel(channelName) {
    const activeRepo = store.selectActiveRepo();
    if (!activeRepo || !hasTauriRuntime()) return;
    const current = store.getState();
    store.setState({
      activeMode: "chat",
      activeChannel: channelName,
      messages: current.activeChannel === channelName ? current.messages : [],
      channelLoadStatus: "loading",
    });
    const seq = ++channelLoadSeq;
    const repoId = activeRepo.repo_id;
    const [messages, channels] = await Promise.allSettled([
      readChannelMessages(repoId, channelName),
      listChannels(repoId),
    ]);
    const latest = store.getState();
    if (seq !== channelLoadSeq || latest.activeRepoId !== repoId ||
        latest.activeChannel !== channelName) return;

    store.setState({
      messages: messages.status === "fulfilled" ? messages.value : [],
      channels: channels.status === "fulfilled" ? channels.value : [],
      channelLoadStatus: messages.status === "fulfilled" ? "ready" : "error",
    });
  },
  async onSetChatMessageHidden(message) {
    const repo = store.selectActiveRepo();
    if (!repo) return;
    try {
      await setChatMessageHidden(repo.repo_id, message.message_id, !message.hidden);
      if (repo.sync_mode === "P2p") {
        try {
          const report = await syncP2pRepo(repo.repo_id);
          if (report.warnings?.length) throw new Error("Synchronization incomplete");
        } catch {
          store.pushToast({ kind: "warning", message: t("Mesaj görünürlüğü bu cihazda kaydedildi. Eşitleme bekleniyor.") });
        }
      }
      const { activeRepoId, activeChannel, activeMode } = store.getState();
      if (activeRepoId === repo.repo_id && activeChannel === message.channel && activeMode === "chat") {
        await actions.onSelectChannel(activeChannel);
      }
    } catch (err) {
      store.pushToast({ kind: "error", message: errMessage(err) });
    }
  },
  onReviseMessage(msg, retract) {
    const repoId = store.selectActiveRepo()?.repo_id;
    const title = retract ? t("Mesajı geri çek") : t("Mesajı düzenle");
    openActionModal({ title, icon: "message-square", buildBody(body, close) {
      const field = document.createElement(retract ? "p" : "textarea");
      if (retract) {
        field.textContent = msg.message;
        field.className = "chat-msg-text";
      } else {
        field.className = "textarea";
        field.setAttribute("aria-label", title);
        field.value = msg.message;
        field.rows = 4;
      }
      const note = document.createElement("p");
      note.className = "text-sm text-muted";
      note.textContent = t("Eski sürümlerde özgün mesaj görünmeye devam edebilir.");
      const row = document.createElement("div");
      row.className = "row-wrap";
      const cancel = document.createElement("button");
      cancel.className = "btn";
      cancel.textContent = t("Vazgeç");
      cancel.addEventListener("click", close);
      const save = document.createElement("button");
      save.className = "btn btn-primary";
      save.textContent = retract ? title : t("Kaydet");
      save.disabled = !retract;
      field.addEventListener("input", () => {
        save.disabled = !field.value.trim() || field.value.trim() === msg.message;
      });
      save.addEventListener("click", async () => {
        if (!repoId || repoId !== store.selectActiveRepo()?.repo_id) return close();
        save.disabled = true;
        field.disabled = true;
        const ok = await actions.onSendChannelMessage(msg.channel, retract ? "" : field.value.trim(), null,
          {target: msg.message_id, generation: msg.generation, retract});
        if (ok) close();
        else save.disabled = field.disabled = false;
      });
      row.append(cancel, save);
      body.append(field, note, row);
    }});
  },
  async onSendChannelMessage(channel, message, replyTo = null, revision = null, mark = null) {
    const activeRepo = store.selectActiveRepo();
    if (!activeRepo) {
      return false;
    }
    try {
      const handles = new Set([...message.matchAll(/(?:^|\s)@([a-zA-Z0-9_]{3,32})(?![a-zA-Z0-9_])/g)]
        .map(match => match[1].toLowerCase()));
      const mentions = revision ? [] : store.getState().members
        .filter(member => handles.has(member.confirmed_profile?.requested_username))
        .map(member => member.user_pubkey_hash);
      if (mark) {
        const current = store.getState();
        if (mark.repoId !== activeRepo.repo_id || channel !== current.activeChannel ||
            current.activeMode !== "chat") return false;
        await setMessageMark(mark.repoId, channel, mark.target, mark.kind, mark.enabled);
      } else {
        await sendChannelMessage(activeRepo.repo_id, channel, message, replyTo, revision, mentions);
      }
      // An announcement alone cannot deliver a message to a peer that has
      // no return ticket for this device. Push the saved event asynchronously.
      if (activeRepo.sync_mode === "P2p") {
        void syncP2pRepo(activeRepo.repo_id).then(report => {
          if (report.warnings?.length) throw new Error("Synchronization incomplete");
        }).catch(() => store.pushToast({
          kind: "warning", message: t("Mesaj bu cihazda kaydedildi. Eşitleme bekleniyor."),
        }));
      }
      const latest = store.getState();
      if (latest.activeRepoId === activeRepo.repo_id && latest.activeChannel === channel &&
          latest.activeMode === "chat") {
        await actions.onSelectChannel(channel);
      }
      return true;
    } catch (err) {
      store.pushToast({ kind: "error", message: errMessage(err) });
      return false;
    }
  },
  async onSendCommitPing(message, commitOid) {
    const activeRepo = store.selectActiveRepo();
    if (!activeRepo) {
      return false;
    }
    try {
      await sendCommitPing(activeRepo.repo_id, message, commitOid);
      store.pushToast({ kind: "success", message: t("Şifreli Commit Ping gönderildi.") });
      await actions.onSelectChannel(store.getState().activeChannel);
      return true;
    } catch (err) {
      store.pushToast({ kind: "error", message: errMessage(err) });
      return false;
    }
  },
  onOpenSplitDiff(oid) {
    openSplitDiffForCommit(oid);
  },
  onCloseSplitDiff() {
    store.setState({ splitDiffCommit: null });
  },
  async onJumpToCommit(oid) {
    await actions.onOpenCommitDiffInCode(oid);
  },
  async onJumpToFileLine(filePath, lineRange, commitOid) {
    const activeRepo = store.selectActiveRepo();
    if (!activeRepo || !filePath) {
      return;
    }
    const repoId = activeRepo.repo_id;
    const targetRev = commitOid || null;
    const pSeq = ++commitProofSeq;
    store.setState({
      activeMode: "code",
      activeCodeTab: "files",
      selectedCommitOid: targetRev,
      cryptoProof: null,
    });
    const proofPromise = getCryptoProof(repoId, targetRev)
      .then((proof) => {
        if (pSeq === commitProofSeq && store.getState().activeRepoId === repoId) {
          store.setState({ cryptoProof: proof });
        }
      })
      .catch((err) => {
        if (pSeq === commitProofSeq && store.getState().activeRepoId === repoId) {
          store.pushToast({ kind: "error", message: errMessage(err) });
        }
      });
    await Promise.all([
      loadFilePreview(repoId, filePath, targetRev),
      proofPromise,
    ]);
    if (
      pSeq === commitProofSeq &&
      store.getState().activeRepoId === repoId &&
      Array.isArray(lineRange) &&
      lineRange.length === 2
    ) {
      lineAnchor = lineRange[0];
      store.setState({
        selectedLineRange: { startLine: lineRange[0], endLine: lineRange[1] },
      });
    }
  },
  async onRefreshSnapshots() {
    const activeRepo = store.selectActiveRepo();
    if (activeRepo?.sync_mode !== "Server" || !hasTauriRuntime()) {
      return;
    }
    try {
      const snapshots = await listSnapshots(activeRepo.repo_id);
      if (store.getState().activeRepoId === activeRepo.repo_id) store.setState({ snapshots });
    } catch (err) {
      store.pushToast({ kind: "error", message: errMessage(err) });
    }
  },
  async onCreateSnapshot(label) {
    const activeRepo = store.selectActiveRepo();
    if (!activeRepo) {
      return;
    }
    try {
      await createSnapshot(activeRepo.repo_id, label);
      store.pushToast({ kind: "success", message: t("Sunucuda yedek oluşturuldu.") });
      await actions.onRefreshSnapshots();
    } catch (err) {
      store.pushToast({ kind: "error", message: errMessage(err) });
    }
  },
  async onExportColdBackup(outFile) {
    const activeRepo = store.selectActiveRepo();
    if (!activeRepo) {
      return;
    }
    try {
      const res = await exportColdBackup(activeRepo.repo_id, outFile);
      store.pushToast({
        kind: "success",
        message: t("Yedek kaydedildi: {bytes} bayt ({chunks} parça).", {bytes: res.archive_bytes, chunks: res.chunk_count}),
      });
    } catch (err) {
      store.pushToast({ kind: "error", message: t("Yedek tamamlanamadı. {detail}", {detail: errMessage(err)}) });
    }
  },
  async onRestoreColdBackup(params) {
    try {
      const res = await restoreColdBackup(params);
      store.pushToast({
        kind: "success",
        message: t("{repo} bu cihazda geri yüklendi.", {repo: res.repo_name}),
      });
      await refreshOverview(res.repo_id);
    } catch (err) {
      store.pushToast({ kind: "error", message: t("Proje geri yüklenemedi. Dosya yollarını ve kurtarma kitini kontrol edin.") });
    }
  },
  async onExportInviteBundle(outPath) {
    try {
      const json = await exportInviteBundle(outPath);
      store.pushToast({ kind: "success", message: t("Davet paketi dışa aktarıldı.") });
      return json;
    } catch (err) {
      store.pushToast({ kind: "error", message: errMessage(err) });
      return "";
    }
  },
  async onExportRecoveryKit(passphrase, outPath) {
    try {
      const dest = await exportRecoveryKit(passphrase, outPath);
      store.pushToast({ kind: "success", message: `Kurtarma kiti kaydedildi: ${dest}` });
    } catch (err) {
      store.pushToast({ kind: "error", message: errMessage(err) });
    }
  },
  async onUpdateRepoPolicy(patch) {
    const activeRepo = store.selectActiveRepo();
    if (!activeRepo) {
      return;
    }
    try {
      const res = await updateRepoPolicy(activeRepo.repo_id, patch);
      store.pushToast({
        kind: "success",
        message: t("Politika güncellendi (Epoch {epoch}).", {epoch: res.epoch}),
      });
      await refreshOverview(activeRepo.repo_id);
    } catch (err) {
      store.pushToast({ kind: "error", message: errMessage(err) });
    }
  },
  onMemberCard(member) {
    const state = store.getState();
    openActionModal({ title: t("Üye profili"), icon: "user", buildBody(body, closeCard) {
      renderMemberCard(body, member, state, { ...actions, closeCard,
        onSettings(...args) { closeCard(); actions.onSettings(...args); },
      });
    } });
  },
  onOpenMemberAdmission() {
    actions.onSettings("people", "invite");
  },
  async onInviteMember(inviteJson, role) {
    const activeRepo = store.selectActiveRepo();
    if (!activeRepo) return false;
    try {
      await inviteMember(activeRepo.repo_id, inviteJson, role);
      store.pushToast({ kind: "success", message: t("Üye için erişim kaydedildi.") });
      if (store.getState().activeRepoId === activeRepo.repo_id) {
        await refreshOverview(activeRepo.repo_id);
        await loadInviteGrantsData(activeRepo.repo_id);
      }
      return true;
    } catch (err) {
      store.pushToast({ kind: "error", message: errMessage(err) });
      return false;
    }
  },
  async onRefreshInviteGrants() {
    const activeRepo = store.selectActiveRepo();
    if (!activeRepo) return;
    await loadInviteGrantsData(activeRepo.repo_id);
  },
  async onCreateInviteGrant(role, ttlHours, maxUses, audienceInviteJson, note) {
    const activeRepo = store.selectActiveRepo();
    if (!activeRepo) return null;
    try {
      const created = await createInviteGrant(
        activeRepo.repo_id,
        role,
        Number(ttlHours),
        Number(maxUses),
        audienceInviteJson || null,
        note || null,
      );
      store.pushToast({ kind: "success", message: t("Süreli davet oluşturuldu.") });
      await loadInviteGrantsData(activeRepo.repo_id);
      return created;
    } catch (err) {
      store.pushToast({ kind: "error", message: errMessage(err) });
      return null;
    }
  },
  async onRevokeInviteGrant(inviteId, reason = "manual") {
    const activeRepo = store.selectActiveRepo();
    if (!activeRepo) return false;
    try {
      await revokeInviteGrant(activeRepo.repo_id, inviteId, reason);
      store.pushToast({ kind: "warning", message: t("Davet iptal edildi.") });
      await loadInviteGrantsData(activeRepo.repo_id);
      return true;
    } catch (err) {
      store.pushToast({ kind: "error", message: errMessage(err) });
      return false;
    }
  },
  async onAdmitMemberWithInvite(inviteId, memberInviteJson) {
    const activeRepo = store.selectActiveRepo();
    if (!activeRepo) return false;
    try {
      await admitMemberWithInvite(activeRepo.repo_id, inviteId, memberInviteJson);
      store.pushToast({ kind: "success", message: t("Üye süreli davetle eklendi.") });
      if (store.getState().activeRepoId === activeRepo.repo_id) {
        await refreshOverview(activeRepo.repo_id);
        await loadInviteGrantsData(activeRepo.repo_id);
      }
      return true;
    } catch (err) {
      store.pushToast({ kind: "error", message: errMessage(err) });
      return false;
    }
  },
  async onRevokeMember(pubkeyHashHex) {
    const activeRepo = store.selectActiveRepo();
    if (!activeRepo) {
      return;
    }
    try {
      await revokeMember(activeRepo.repo_id, pubkeyHashHex);
      store.pushToast({ kind: "warning", message: t("Üyenin proje erişimi kaldırıldı.") });
      await refreshOverview(activeRepo.repo_id);
      const current = store.getState();
      if (current.activeMode === "settings" && current.category === "p2p" && current.activeRepoId === activeRepo.repo_id) {
        await loadP2pHubData(activeRepo.repo_id);
      }
      return true;
    } catch (err) {
      store.pushToast({ kind: "error", message: errMessage(err) });
      return false;
    }
  },
  async onUpdateTaskLabels(change) {
    const project = store.selectActiveRepo();
    if (!project) throw new Error(t("Önce bir proje seç."));
    await updateTaskLabels(project.repo_id, change);
    const taskLabels = await listTaskLabels(project.repo_id);
    if (store.getState().activeRepoId === project.repo_id) store.setState({ taskLabels });
    if (project.sync_mode === "P2p") {
      try {
        const report = await syncP2pRepo(project.repo_id);
        if (report.warnings?.length) throw new Error("Synchronization incomplete");
      } catch {
        store.pushToast({ kind: "warning", message: t("Görev etiketleri bu cihazda kaydedildi. Eşitleme bekleniyor.") });
      }
    }
  },
  async onTransferAdmin(project, target) {
    if (store.getState().activeRepoId !== project.repo_id) throw new Error(t("Önce bir proje seç."));
    await transferAdmin(project.repo_id, target, project.epoch);
    await actions.afterRoleChange(project);
  },
  async onSetMemberRole(pubkeyHashHex, role) {
    const project = store.selectActiveRepo();
    if (!project) throw new Error(t("Önce bir proje seç."));
    await setMemberRole(project.repo_id, pubkeyHashHex, role);
    await actions.afterRoleChange(project);
  },
  async afterRoleChange(project, leaving = false) {
    // The signed change is already committed. Never keep the old permission
    // controls visible until a disconnected peer responds.
    await refreshOverview();
    if (leaving) store.pushToast({kind:"success", message:t("Üyenin proje erişimi kaldırıldı.")});
    let syncPending = false;
    if (project.sync_mode === "P2p") {
      try {
        const result = await syncP2pRepo(project.repo_id);
        syncPending = Boolean(result.warnings?.length);
      } catch {
        syncPending = true;
      }
    }
    if (syncPending || !leaving) store.pushToast(syncPending
      ? { kind: "warning", message: leaving ? t("Eşitleme bekleniyor.") : t("Rol bu cihazda kaydedildi. Eşitleme bekleniyor.") }
      : { kind: "success", message: t("Üye rolü kaydedildi.") });
  },
  async onLoadMcpConfig(client, binPath) {
    const seq = ++mcpConfigSeq;
    store.setState({ mcpClient: client });
    try {
      const cfg = await getMcpConfig(client, binPath);
      if (seq !== mcpConfigSeq) {
        return;
      }
      store.setState({ mcpConfig: cfg });
    } catch (err) {
      if (seq !== mcpConfigSeq) {
        return;
      }
      store.pushToast({ kind: "error", message: errMessage(err) });
    }
  },
  async onRefreshMcpHub() {
    await loadMcpHubData();
  },
  onReviewFullMcpGrant(agentId, repoId, repoName) {
    openActionModal({
      title: t("Tam proje erişimi ver"),
      icon: "cpu",
      buildBody(body, close) {
        const summary = document.createElement("p");
        summary.textContent = t("{agent}, {repo} projesinde tüm MCP araçlarını kullanabilir. Projenin zorunlu insan onayı kapalıysa commit ve gönderme, ekip bildirimi ve yedek oluşturma ayrı onay istemez.", {agent: agentId, repo: repoName});
        const policy = document.createElement("p");
        policy.textContent = t("Bu izin seçilen proje ve ajanla sınırlıdır. Üye yönetimi ayrı yetkilere tabidir. Erişimi bu ekrandan iptal edebilirsin.");
        const controls = document.createElement("div");
        controls.className = "row-wrap";
        const cancel = document.createElement("button");
        cancel.type = "button";
        cancel.className = "btn";
        cancel.textContent = t("Vazgeç");
        cancel.addEventListener("click", close);
        const confirm = document.createElement("button");
        confirm.type = "button";
        confirm.className = "btn btn-primary";
        confirm.textContent = t("Tam proje erişimi ver");
        confirm.addEventListener("click", async () => {
          confirm.disabled = true;
          if (await actions.onSetMcpGrant(agentId, repoId, "project-full")) {
            close();
          } else {
            confirm.disabled = false;
          }
        });
        controls.append(cancel, confirm);
        body.append(summary, policy, controls);
      },
    });
  },
  async onSetMcpGrant(agentId, repoId, tier) {
    try {
      await setMcpGrant(agentId, repoId, tier);
      const label = tier === "project-full" ? t("Tam proje erişimi") : tier;
      store.pushToast({ kind: "success", message: t("{agent} için izin kaydedildi. {label}", {agent: agentId, label}) });
      await loadMcpHubData();
      return true;
    } catch (err) {
      store.pushToast({ kind: "error", message: errMessage(err) });
      return false;
    }
  },
  async onRevokeMcpGrant(agentId, repoId) {
    try {
      await revokeMcpGrant(agentId, repoId);
      store.pushToast({ kind: "warning", message: `${agentId} depo izni iptal edildi.` });
      await loadMcpHubData();
    } catch (err) {
      store.pushToast({ kind: "error", message: errMessage(err) });
    }
  },
  async onRefreshMcpAudit() {
    try {
      const audit = await readMcpAudit();
      store.setState({ mcpAudit: audit });
    } catch (err) {
      store.pushToast({ kind: "error", message: errMessage(err) });
    }
  },
  onUpdateAiDraft(patch) {
    store.setState(patch);
  },
  onCopyText(text, label) {
    copyToClipboard(text, label);
  },
  async onSaveProfile(profileName, profileUsername, first = false) {
    const repoId = store.getState().activeRepoId;
    if (first) {
      await actions.onInitIdentityP2p();
      document.getElementById("setup-recovery")?.focus();
    } else if (repoId) {
      await saveMemberProfileDraft(repoId, profileName, profileUsername);
      await actions.onExchangeMemberProfile(repoId, { action: "request" });
      await actions.onRefreshMemberProfiles(repoId);
      const { members, activeRepoId } = store.getState();
      if (activeRepoId !== repoId) return t("Önceki projede kaydedildi.");
      const self = members.find(m => m.is_self);
      const status = profileStatus(self, members);
      if (status !== t("Kaydedildi")) return status || t("Onay doğrulanamadı. Tekrar dene.");
    }
    store.setState({ profileName, profileUsername });
    return t("Kaydedildi");
  },
  async onApplyProfile(repoId) {
    const state = store.getState();
    const self = state.members.find(m => m.is_self);
    if (!state.profileUsername || !state.profileName || repoId !== state.activeRepoId ||
        self?.confirmed_profile || self?.profile_draft) return;
    try {
      const message = await actions.onSaveProfile(state.profileName, state.profileUsername);
      if (message !== t("Kaydedildi")) store.pushToast({ kind: "warning", message });
    } catch (error) {
      store.pushToast({ kind: "warning", message: t("Profilim bölümünden tekrar dene. {detail}", {detail: errMessage(error)}) });
    }
  },
  async onExchangeMemberProfile(repoId, exchange) {
    const code = await exchangeMemberProfile(repoId, exchange);
    if (exchange.action !== "export" && hasTauriRuntime()) {
      const project = store.getState().workspaces.find((item) => item.repo_id === repoId);
      if (project?.sync_mode === "P2p") {
        void syncP2pRepo(repoId).catch(() => fetchRepo(repoId)).catch(() => {});
      } else {
        void fetchRepo(repoId).catch(() => {});
      }
    }
    return code;
  },
  async onPickAvatarFile() {
    return pickAttachmentFileDialog();
  },
  async onSetProfileAvatar(repoId, filePath) {
    await setProfileAvatar(repoId, filePath);
    const memberAvatars = await listMemberAvatars(repoId);
    if (store.getState().activeRepoId === repoId) {
      store.setState({ memberAvatars });
    }
    store.pushToast({
      kind: "success",
      message: filePath ? t("Avatar güncellendi.") : t("Avatar kaldırıldı."),
    });
  },
  onSetSoundEnabled(enabled) {
    const userHash = store.getState().identity?.pubkey_hash || "local";
    setSoundEnabled(userHash, enabled);
  },
  onSetChannelNotificationRule(repoId, channelId, rule) {
    const userHash = store.getState().identity?.pubkey_hash || "local";
    setChannelNotificationRule(userHash, repoId, channelId, rule);
  },
  onSetShortcut(actionKey, rawCombo) {
    const userHash = store.getState().identity?.pubkey_hash || "local";
    return setShortcut(userHash, actionKey, rawCombo);
  },
  async onRefreshMemberProfiles(repoId) {
    const channel = store.getState().activeChannel;
    const [members, messages, taskLabels, memberAvatars, memberActivity] = await Promise.all([
      listRepoMembers(repoId),
      readChannelMessages(repoId, channel),
      listTaskLabels(repoId),
      listMemberAvatars(repoId).catch(() => []),
      listMemberActivity(repoId).catch(() => []),
    ]);
    const current = store.getState();
    if (current.activeRepoId === repoId) {
      store.setState(
        channel === current.activeChannel
          ? { members, messages, taskLabels, memberAvatars, memberActivity }
          : { members, taskLabels, memberAvatars, memberActivity },
      );
    }
  },
};

function renderApp(state) {
  const search = document.querySelector(".chat-search");
  if (search && (search.dataset.repoId !== state.activeRepoId || state.channelLoadStatus === "error")) {
    closeActionModal();
  }
  for (const el of document.querySelectorAll("[data-i18n-aria]")) el.setAttribute("aria-label", t(el.dataset.i18nAria));
  const activeRepo =
    state.workspaces.find((ws) => ws.repo_id === state.activeRepoId) ?? null;

  if (appShell) {
    appShell.classList.toggle("in-settings", state.activeMode === "settings");
    appShell.classList.toggle("inspector-collapsed", !state.inspectorOpen || !activeRepo);
  }
  if (syncBarEl) {
    syncBarEl.hidden = !state.syncing && !state.loading;
  }

  renderWorkspaceRail(railEl, state, actions);
  renderSidebar(sidebarEl, state, actions);
  renderTopbar(state, activeRepo);
  renderInspector(inspectorEl, activeRepo, state, actions);
  renderToasts(state.toasts);
  approvalModal.update(state.pendingApprovals);

  if (contentEl) {
    const needsOnboarding =
      !state.runtimeReady || !state.identity || state.workspaces.length === 0;
    if (state.activeMode === "settings") {
      renderSettingsView(contentEl, state, actions);
    } else if (state.activeMode === "time-machine") {
      renderTimeMachineView(contentEl, activeRepo, state, actions);
    } else if (needsOnboarding) {
      renderOnboardingView(contentEl, state);
    } else if (state.activeMode === "chat") {
      renderChatView(contentEl, activeRepo, state, actions);
    } else {
      renderCodeView(contentEl, activeRepo, state, actions);
    }
  }
}

function anyChanged(next, prev, keys) {
  for (const key of keys) {
    if (next[key] !== prev[key]) {
      return true;
    }
  }
  return false;
}

store.subscribe((nextState, prevState) => {
  if (nextState.language !== prevState.language) { renderApp(nextState); return; }
  const activeRepo =
    nextState.workspaces.find((ws) => ws.repo_id === nextState.activeRepoId) ?? null;

  if (nextState.toasts !== prevState.toasts) {
    renderToasts(nextState.toasts);
  }
  if (nextState.pendingApprovals !== prevState.pendingApprovals) {
    approvalModal.update(nextState.pendingApprovals);
  }
  if (appShell) {
    appShell.classList.toggle("in-settings", nextState.activeMode === "settings");
    appShell.classList.toggle("inspector-collapsed", !nextState.inspectorOpen || !activeRepo);
  }
  if (
    syncBarEl &&
    anyChanged(nextState, prevState, ["syncing", "loading"])
  ) {
    syncBarEl.hidden = !nextState.syncing && !nextState.loading;
  }

  if (
    anyChanged(nextState, prevState, [
      "workspaces",
      "activeRepoId",
      "activeMode",
      "uiMode",
      "pendingApprovals",
    ])
  ) {
    renderWorkspaceRail(railEl, nextState, actions);
  }

  if (
    anyChanged(nextState, prevState, [
      "runtimeReady",
      "syncing",
      "syncLabel",
      "lastError",
      "serverUrl",
      "identity",
      "members",
      "profileName",
      "workspaces",
      "expandedRepoIds",
      "activeRepoId",
      "activeMode",
      "uiMode",
      "activeCodeTab",
      "activeChannel",
      "channels",
      "favoriteChannels",
      "memberAvatars",
      "members",
      "cryptoProof",
    ])
  ) {
    renderSidebar(sidebarEl, nextState, actions);
  }

  if (
    anyChanged(nextState, prevState, [
      "activeRepoId",
      "activeMode",
      "uiMode",
      "activeChannel",
      "channels",
      "activeCodeTab",
      "inspectorOpen",
      "workspaces",
      "cryptoProof",
    ])
  ) {
    renderTopbar(nextState, activeRepo);
  }

  if (
    anyChanged(nextState, prevState, [
      "activeRepoId",
      "activeMode",
      "uiMode",
      "workspaces",
      "members",
      "memberAvatars",
      "memberActivity",
      "taskLabels",
      "inspectorOpen",
      "cryptoProof",
      "repoStatus",
      "selectedFileView",
    ])
  ) {
    renderInspector(inspectorEl, activeRepo, nextState, actions);
  }

  const contentKeys = [
    "category", "settingsTarget", "theme",
    "runtimeReady",
    "identity",
    "serverUrl",
    "workspaces",
    "activeRepoId",
    "activeMode",
    "uiMode",
    "activeCodeTab",
    "activeChannel",
  ];
  let shouldRenderContent = anyChanged(nextState, prevState, contentKeys);
  if (!shouldRenderContent) {
    if (nextState.activeMode === "code") {
      shouldRenderContent = anyChanged(nextState, prevState, [
        "syncing",
        "repoFiles",
        "selectedFilePath",
        "selectedFileView",
        "selectedLineRange",
        "repoStatus",
        "repoDiff",
        "commitHistory",
        "selectedCommitOid",
        "cryptoProof",
      ]);
    } else if (nextState.activeMode === "chat") {
      shouldRenderContent = anyChanged(nextState, prevState, [
        "syncing",
        "messages", "members", "channels", "memberAvatars",
        "channelLoadStatus",
        "splitDiffCommit",
      ]);
    } else if (nextState.activeMode === "settings" && nextState.category === "vault") {
      shouldRenderContent = anyChanged(nextState, prevState, ["snapshots"]);
    } else if (nextState.activeMode === "settings" && ["security", "people", "labels", "profile"].includes(nextState.category)) {
      shouldRenderContent = anyChanged(nextState, prevState, [
        "members",
        "memberAvatars",
        "memberActivity",
        "taskLabels",
        "inviteGrants",
        "inviteAudit",
        "inviteIsAdmin",
      ]);
    } else if (nextState.activeMode === "settings" && nextState.category === "mcp") {
      shouldRenderContent = anyChanged(nextState, prevState, [
        "mcpClient",
        "mcpConfig",
        "mcpGrants",
        "mcpAudit",
        "repoFiles",
        "aiSelectedPaths",
        "aiIncludeDiff",
        "aiMode",
        "aiPreview",
        "aiResponse",
        "pendingApprovals",
        "mcpInstallBusy",
        "mcpConnectionResults",
      ]);
    } else if (nextState.activeMode === "settings" && nextState.category === "p2p") {
      shouldRenderContent = anyChanged(nextState, prevState, [
        "p2pStatus",
        "p2pEquivocations",
        "p2pLoading",
        "p2pError",
        "syncing",
        "identity",
      ]);
    } else if (nextState.activeMode === "time-machine") {
      shouldRenderContent = anyChanged(nextState, prevState, [
        "aiChangeSummary",
        "commitHistory",
        "repoStatus",
        "syncing",
      ]);
    }
  }

  if (shouldRenderContent && contentEl) {
    const needsOnboarding =
      !nextState.runtimeReady ||
      !nextState.identity ||
      nextState.workspaces.length === 0;
    if (nextState.activeMode === "settings") {
      const editing = nextState.category === prevState.category &&
        nextState.activeRepoId === prevState.activeRepoId &&
        contentEl.querySelector(".preferences form[data-dirty]");
      if (!editing) renderSettingsView(contentEl, nextState, actions);
    } else if (nextState.activeMode === "time-machine") {
      renderTimeMachineView(contentEl, activeRepo, nextState, actions);
    } else if (needsOnboarding) {
      renderOnboardingView(contentEl, nextState);
    } else if (nextState.activeMode === "chat") {
      renderChatView(contentEl, activeRepo, nextState, actions);
    } else {
      renderCodeView(contentEl, activeRepo, nextState, actions);
    }
  }
});

document.addEventListener("keydown", (event) => {
  if (event.isComposing || event.keyCode === 229) return;
  if (isApprovalBlocking()) {
    return;
  }
  if (event.defaultPrevented || activeActionModalClose || store.getState().paletteOpen) return;
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "f" &&
      store.getState().activeMode === "chat") {
    event.preventDefault();
    actions.onSearchChat();
    return;
  }
  if (event.key === "Escape" && store.getState().activeMode === "settings") {
    event.preventDefault();
    actions.onBack();
    return;
  }
  if (event.key === "Escape" && inspectorEl?.contains(document.activeElement)) {
    event.preventDefault();
    actions.onToggleInspector();
    return;
  }
  const target = event.target;
  const inInput =
    target instanceof HTMLElement &&
    (target.tagName === "INPUT" ||
      target.tagName === "TEXTAREA" ||
      target.tagName === "SELECT" ||
      target.isContentEditable);

  const shortcuts = getShortcuts(store.getState().identity?.pubkey_hash || "local");
  if (!inInput && matchesShortcutEvent(event, shortcuts.toggle_inspector)) {
    event.preventDefault();
    actions.onToggleInspector();
    return;
  }
  if (!inInput && matchesShortcutEvent(event, shortcuts.open_settings)) {
    event.preventDefault();
    actions.onNavigateMode("settings");
    return;
  }
  if (!inInput && matchesShortcutEvent(event, shortcuts.focus_composer)) {
    const composer = document.querySelector(".chat-composer textarea");
    if (composer) {
      event.preventDefault();
      composer.focus();
      return;
    }
  }
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "b" && !inInput) {
    event.preventDefault();
    actions.onToggleInspector();
  } else if ((event.ctrlKey || event.metaKey) && !inInput) {
    if (event.key === "1") {
      event.preventDefault();
      actions.onNavigateMode("code", "files");
    } else if (event.key === "2") {
      event.preventDefault();
      actions.onNavigateMode("chat");
    } else if (event.key === "3") {
      event.preventDefault();
      actions.onNavigateMode("vault");
    } else if (event.key === "4") {
      event.preventDefault();
      actions.onNavigateMode("security");
    } else if (event.key === "5") {
      event.preventDefault();
      actions.onNavigateMode("mcp");
    }
  }
});

async function bootstrap() {
  renderApp(store.getState());

  if (!hasTauriRuntime()) {
    store.setState({ runtimeReady: false, syncLabel: "Önizleme modu" });
    return;
  }

  await listenEvent(EVENTS.APPROVAL_REQUESTED, (event) => {
    const req = event?.payload;
    if (!req || typeof req !== "object" || !req.request_id) {
      return;
    }
    store.setState((prev) => {
      if (prev.pendingApprovals.some((item) => item.request_id === req.request_id)) {
        return prev;
      }
      return { pendingApprovals: [...prev.pendingApprovals, req] };
    });
    store.pushToast({
      kind: "warning",
      message: t("Canlı MCP onay isteği alındı: {agent}", {agent: req.agent_id || t("Ajan")}),
    });
  });

  await listenEvent(EVENTS.REPO_SIGNAL, async (event) => {
    const payload = event?.payload;
    if (!payload || typeof payload !== "object") {
      return;
    }
    const signalRepoId = typeof payload.repo_id === "string" ? payload.repo_id : null;
    if (!signalRepoId) {
      return;
    }
    const signalKind = typeof payload.kind === "string" ? payload.kind : "";
    const signalSeq =
      typeof payload.seq === "number" && Number.isFinite(payload.seq) ? payload.seq : null;

    const state = store.getState();
    const matchedRepo = state.workspaces.find((ws) => ws.repo_id === signalRepoId) ?? null;
    const repoName = signalProjectName(matchedRepo);
    const toastKey = `${signalRepoId}:${signalKind}`;

    const social = signalKind === "SocialEventAppended";
    const active = state.activeRepoId === signalRepoId;
    const quiet = social && localStorage.getItem(chatDndKey(state)) === "1";
    if (active && signalKind === "EpochUpdated" && document.querySelector(".chat-search")) closeActionModal();
    if (!quiet && signalKind !== "ProfilesUpdated" && shouldEmitSignalToast(toastKey, signalSeq)) {
      // Project signals do not include a channel. Compare unread counts after the authorized fetch.
      if (active && (social || signalKind === "p2p_updated") && state.channels.some(ch => ch.resume?.muted)) {
        signalToastState.get(toastKey).pending = { repoId: signalRepoId, kind: signalKind,
          previous: new Map(state.channels.map(ch => [ch.id, ch.unread ?? 0])) };
      } else if (social && !active) {
        const channels = await listChannels(signalRepoId).catch(() => null);
        if (channels && !channels.some(ch => ch.resume?.muted)) showProjectSignalToast(repoName, signalKind);
      } else if (!repoName && matchedRepo?.sync_mode === "P2p" && state.activeRepoId === signalRepoId) {
        signalToastState.get(toastKey).pending = { repoId: signalRepoId, kind: signalKind };
      } else {
        showProjectSignalToast(repoName, signalKind);
      }
    }

    if (state.activeRepoId && signalRepoId === state.activeRepoId) {
      scheduleActiveRepoSignalSync(signalRepoId);
    }
  });

  try {
    const pending = await listPendingApprovals();
    if (Array.isArray(pending) && pending.length > 0) {
      store.setState((prev) => {
        const seen = new Set(prev.pendingApprovals.map((item) => item.request_id));
        const merged = [...prev.pendingApprovals];
        for (const item of pending) {
          if (item && item.request_id && !seen.has(item.request_id)) {
            seen.add(item.request_id);
            merged.push(item);
          }
        }
        return { pendingApprovals: merged };
      });
    }
  } catch (err) {
    store.pushToast({
      kind: "error",
      message: t("Bekleyen MCP onayları alınamadı: {detail}", {detail: errMessage(err)}),
    });
  }

  await refreshOverview();
}

bootstrap();
