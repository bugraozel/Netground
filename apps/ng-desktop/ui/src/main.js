/**
 * Netground Desktop Application Bootstrap (`apps/ng-desktop/ui/src/main.js`).
 * Wires all 4 zones, Command Palette (`Ctrl+K`), live MCP `WriteGuarded` Approval Modal,
 * Tauri backend events (`netground://approval-requested`, `netground://repo-signal`),
 * Zero-Trust Onboarding / Settings, and Repo / Commit modals.
 */

import { initApprovalModal } from "./approval_modal.js";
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
  getP2pStatus,
  getRepoP2pTicket,
  getRepoDiff,
  getRepoStatus,
  hasTauriRuntime,
  initIdentity,
  initIdentityP2p,
  initRepo,
  initRepoP2p,
  inviteMember,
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
  setMemberRole,
  removeP2pPeer,
  restoreTimeMachineCommit,
  saveProjectChanges,
  searchPalette,
  sendChannelMessage,
  sendCommitPing,
  sendReviewComment,
  setMcpGrant,
  setServerUrl,
  syncP2pRepo,
  updateRepoPolicy,
} from "./bridge.js";
import { buildDefaultQuickActions, initCommandPalette } from "./command_palette.js";
import { createIcon } from "./icons.js";
import { closeSecurityPopover } from "./security_popover.js";
import { readSelectedProject, store } from "./state.js";
import { LABELS } from "./labels.js";
import { renderChatView } from "./views/chat_view.js";
import { renderCodeView } from "./views/code_view.js";
import { renderInspector } from "./views/inspector.js";
import { renderMcpAiView } from "./views/mcp_ai_view.js";
import { buildProjectPicker, renderP2pView } from "./views/p2p_view.js";
import { renderSidebar, renderWorkspaceRail } from "./views/sidebar.js";
import { renderTimeMachineView } from "./views/time_machine_view.js";
import { renderSecurityView, renderVaultView } from "./views/vault_security_view.js";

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
    return `${repoName}: yeni şifreli commit / güncelleme (Fetchle & İncele)`;
  }
  if (kind === "SocialEventAppended") {
    return `${repoName}: yeni şifreli ekip mesajı`;
  }
  if (kind === "EpochUpdated") {
    return `${repoName}: ekip üyeliği veya politika güncellendi`;
  }
  if (kind === "SnapshotCreated") {
    return `${repoName}: yeni sunucu snapshot oluşturuldu`;
  }
  return `${repoName}: yeni şifreli güncelleme alındı`;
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

function scheduleActiveRepoSignalSync(repoId) {
  if (!repoId) {
    return;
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
            message: `Otomatik fetch başarısız: ${errMessage(err)}`,
          });
        }
        continue;
      }
      if (store.getState().activeRepoId === targetRepoId) {
        await loadRepoData(targetRepoId);
      }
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
  return err instanceof Error ? err.message : String(err);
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
  label.append(input, "Teknik ayrıntıları göster");
  return label;
}

function formatPullErrorToast(err) {
  const raw = errMessage(err);
  const lower = raw.toLowerCase();
  if (lower.includes("uncommitted changes blocking checkout")) {
    return {
      kind: "warning",
      message: `Pull durduruldu: Yerel dosyalarda kaydedilmemiş değişiklikler var, yerel dosyalarınız korundu ve üzerine yazılmadı. (${raw})`,
      timeoutMs: 9000,
    };
  }
  if (lower.includes("untracked local files collide")) {
    return {
      kind: "warning",
      message: `Pull durduruldu: Takip edilmeyen yerel dosyalar gelen dosyalarla çakışıyor, yerel dosyalarınız korundu ve üzerine yazılmadı. (${raw})`,
      timeoutMs: 9000,
    };
  }
  if (lower.includes("non-fast-forward checkout refused")) {
    return {
      kind: "warning",
      message: `Pull durduruldu: Yerel geçmiş ile uzak dal ayrışmış (fast-forward yapılamıyor). Yerel commitleriniz ve dosyalarınız korundu. (${raw})`,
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
    return "Uzak sunucular için güvenli https bağlantısı zorunludur (127.0.0.1 / localhost dışında düz http kullanılamaz).";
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

async function copyToClipboard(text, label = "Metin") {
  const str = String(text ?? "");
  if (!str) {
    return;
  }
  try {
    if (globalThis.navigator?.clipboard?.writeText) {
      await globalThis.navigator.clipboard.writeText(str);
      store.pushToast({ kind: "success", message: `${label} panoya kopyalandı.` });
    } else {
      store.pushToast({
        kind: "warning",
        message: `${label} otomatik kopyalanamadı; metni seçip Ctrl+C ile kopyalayın.`,
      });
    }
  } catch (err) {
    store.pushToast({ kind: "error", message: `${label} kopyalanamadı: ${errMessage(err)}` });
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
  const t = document.createElement("span");
  t.textContent = title;
  h2.appendChild(t);

  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.className = "btn btn-ghost btn-icon";
  closeBtn.setAttribute("aria-label", "Pencereyi kapat");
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
    if (prevActive && typeof prevActive.focus === "function") {
      prevActive.focus();
    }
  };

  const firstInput = body.querySelector("input, textarea, select, button");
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
  label.textContent = "Klasör Seç...";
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
    title: "Yeni Şifreli Depo veya Klonla",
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
          "Depo oluşturmak veya klonlamak için önce Kök Kimlik oluşturmalısınız (127.0.0.1:8443 sunucusunun açık olduğundan emin olun).";
        warn.appendChild(msg);

        const goBtn = document.createElement("button");
        goBtn.type = "button";
        goBtn.className = "btn btn-primary";
        goBtn.textContent = "Kurulum Ekranına Git";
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
      initTab.textContent = "Yeni Depo Başlat";

      const cloneTab = document.createElement("button");
      cloneTab.type = "button";
      cloneTab.className = "mode-tab";
      cloneTab.textContent = "Depo Klonla";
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
        nLbl.textContent = "Depo Adı";
        const nameInput = document.createElement("input");
        nameInput.id = "repo-init-name";
        nameInput.type = "text";
        nameInput.className = "input";
        nameInput.placeholder = "ornek-proje";
        nameInput.required = true;
        nameField.append(nLbl, nameInput);

        const pathField = document.createElement("div");
        pathField.className = "field";
        const pLbl = document.createElement("label");
        pLbl.className = "field-label";
        pLbl.htmlFor = "repo-init-path";
        pLbl.textContent = "Yerel Klasör Yolu";
        const pathInput = document.createElement("input");
        pathInput.id = "repo-init-path";
        pathInput.type = "text";
        pathInput.className = "input mono";
        pathInput.placeholder = "C:\\projeler\\ornek-proje";
        pathInput.required = true;
        pathField.appendChild(pLbl);
        appendFolderPicker(pathField, pathInput);

        const polGrid = document.createElement("div");
        polGrid.className = "form-grid";

        const socSel = document.createElement("select");
        socSel.className = "select";
        for (const [val, txt] of [
          ["FromJoin", "Sosyal Geçmiş: Katılım Sonrası"],
          ["Full", "Sosyal Geçmiş: Tam"],
        ]) {
          const o = document.createElement("option");
          o.value = val;
          o.textContent = txt;
          socSel.appendChild(o);
        }

        const codeSel = document.createElement("select");
        codeSel.className = "select";
        for (const [val, txt] of [
          ["Full", "Kod Geçmişi: Tam"],
          ["FreshBaseline", "Kod Geçmişi: Yeni Başlangıç"],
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
        strictLbl.textContent = "Katı İmzalama Modu (Strict Human Presence)";
        strictRow.append(strictCb, strictLbl);

        const initErr = document.createElement("div");
        initErr.className = "status-banner status-banner--error";
        initErr.setAttribute("role", "alert");
        initErr.hidden = true;

        const submitBtn = document.createElement("button");
        submitBtn.type = "submit";
        submitBtn.className = "btn btn-primary";
        submitBtn.textContent = "Şifreli Depoyu Oluştur";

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
            store.pushToast({ kind: "success", message: `${ws.repo_name} deposu oluşturuldu.` });
            close();
            await refreshOverview(ws.repo_id);
          } catch (err) {
            const msg = errMessage(err);
            initErr.textContent = `Depo oluşturulamadı: ${msg}`;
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
        iLbl.textContent = "Repo ID (UUID)";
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
        dLbl.textContent = "Hedef Klasör";
        const destInput = document.createElement("input");
        destInput.id = "repo-clone-dest";
        destInput.type = "text";
        destInput.className = "input mono";
        destInput.placeholder = "C:\\projeler\\klon-depo";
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
        submitBtn.textContent = "Depoyu Klonla";

        form.append(idField, destField, cloneErr, submitBtn);
        form.addEventListener("submit", async (event) => {
          event.preventDefault();
          cloneErr.hidden = true;
          cloneErr.textContent = "";
          submitBtn.disabled = true;
          try {
            const repoId = idInput.value.trim();
            await cloneRepo(repoId, destInput.value.trim());
            store.pushToast({ kind: "success", message: "Depo başarıyla klonlandı." });
            close();
            await refreshOverview(repoId);
          } catch (err) {
            const msg = errMessage(err);
            cloneErr.textContent = `Depo klonlanamadı: ${msg}`;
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
  text.textContent = "Güncellemeler uygulanamadı. Yerel dosyalarınız korundu.";
  detail.appendChild(text);

  openActionModal({
    title: "Güvenli Çakışma Çözümü",
    icon: "git-compare",
    buildBody(body, close) {
      const description = document.createElement("p");
      description.className = "text-sm text-secondary";
      description.textContent =
        "Devam etmeden önce yerel değişikliklerinizi kaydedin, farkları inceleyin veya güvenli geri alma seçeneklerini açın.";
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
      compare.textContent = "Yerel değişiklikleri gör";
      compare.addEventListener("click", () => {
        close();
        actions.onNavigateMode("code", "diff");
      });

      const restore = document.createElement("button");
      restore.type = "button";
      restore.className = "btn";
      restore.textContent = "Geri alma seçenekleri";
      restore.addEventListener("click", () => {
        close();
        actions.onNavigateMode("time-machine");
      });

      const keep = document.createElement("button");
      keep.type = "button";
      keep.className = "btn";
      keep.textContent = "Yerel çalışmayı koru";
      keep.addEventListener("click", close);
      const diagnostics = document.createElement("details");
      const summary = document.createElement("summary");
      const reason = document.createElement("p");
      summary.textContent = "Çakışma ayrıntıları";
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
        ? "Bu kayıt bu cihazda kalır. Ekibinize göndermek için daha sonra paylaşabilirsiniz."
        : "Bu işlem projenin paylaşım politikasına göre kayıtlı geçmişi gönderir. Yalnızca kayıtlı dosya sürümleri gönderilir.";
      form.append(guide);

      const messageLabel = document.createElement("label");
      messageLabel.htmlFor = "project-change-message";
      messageLabel.textContent = saveLocally ? "Değişiklik özeti" : "Ekip sohbetine not (isteğe bağlı)";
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
        summary.textContent = "Yazar bilgileri";
        name.className = email.className = "input";
        name.setAttribute("aria-label", "Yazar adı");
        name.value = state.identity?.short_fingerprint || "Netground Kullanıcısı";
        email.type = "email";
        email.setAttribute("aria-label", "Yazar e-postası");
        email.value = "dev@netground.local";
        details.append(summary, name, email);
        form.append(details);
      } else {
        const last = state.commitHistory.find(commit => commit.oid === head);
        const preview = document.createElement("p");
        preview.textContent = head
          ? `Son kayıt: ${last?.message_summary || head.slice(0, 8)}`
          : "Paylaşmak için önce değişikliklerinizi kaydedin.";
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
        summary.textContent = "Hata ayrıntıları";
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
          error.textContent = "Özeti ve yazar bilgilerini doldurun.";
          return;
        }
        submit.disabled = true;
        error.hidden = true;
        store.setState({ syncing: true, syncLabel: saveLocally ? "Kaydediliyor…" : "Paylaşım hazırlanıyor…" });
        try {
          if (saveLocally) {
            await saveProjectChanges(activeRepo.repo_id, description, name.value.trim(), email.value.trim());
            store.pushToast({ kind: "success", message: "Değişiklikler bu cihaza kaydedildi." });
          } else {
            const result = await publishSavedChanges(activeRepo.repo_id, head, description || null);
            const warnings = result.warnings ?? [];
            if (warnings.length) {
              if (result.receipt?.ping_seq != null) message.value = "";
              showError("Paylaşım bazı bağlantılarda tamamlanamadı. Kayıt bu cihazda duruyor.", warnings.join("\n"));
              return;
            } else if (activeRepo.sync_mode === "P2p") {
              store.pushToast({ kind: "info", message: "Kayıt paylaşım için hazır. Ekip cihazlarına ulaşma durumu henüz doğrulanmadı." });
            } else {
              store.pushToast({ kind: "success", message: "Kayıt proje sunucusuna gönderildi." });
            }
          }
          close();
          if (store.getState().activeRepoId === activeRepo.repo_id) await refreshOverview(activeRepo.repo_id);
        } catch (err) {
          showError(saveLocally ? "Yerel kayıt tamamlanamadı." : "Paylaşım doğrulanamadı. Kayıt bu cihazda duruyor.", errMessage(err));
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
  title.textContent = state.identity ? "Projeleriniz" : "Netground’a hoş geldiniz";
  const sub = document.createElement("div");
  sub.className = "text-sm text-secondary";
  sub.textContent =
    "Dosyalarınızı ve ekip sohbetinizi bir projede bir araya getirin.";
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
      ? "Projeleriniz yükleniyor…"
      : "Bu önizlemede proje verisi yok. Projelerinize Netground masaüstü uygulamasından ulaşabilirsiniz.";
    banner.appendChild(txt);
    step.appendChild(banner);
    card.appendChild(step);
    wrap.appendChild(card);
    container.replaceChildren(wrap);
    return;
  }

  if (!state.identity) {
    const localForm = document.createElement("form");
    localForm.className = "onboarding-step stack";
    const nameLabel = document.createElement("label");
    nameLabel.htmlFor = "onboard-profile-name";
    nameLabel.textContent = "Bu cihazda görünecek ad";
    const name = document.createElement("input");
    name.type = "text";
    name.id = nameLabel.htmlFor;
    name.className = "input";
    name.maxLength = 64;
    name.required = true;
    name.value = state.profileName;
    const note = document.createElement("p");
    note.textContent = "Yerel profilinizle internet bağlantısı olmadan proje oluşturabilirsiniz. Ekip üyeliği ve paylaşım için ayrıca bağlantı kurulur.";
    const error = document.createElement("p");
    error.setAttribute("role", "alert");
    error.hidden = true;
    const submit = document.createElement("button");
    submit.type = "submit";
    submit.className = "btn btn-primary";
    submit.textContent = "Profil oluştur";
    localForm.append(nameLabel, name, note, error, submit);
    localForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const profileName = name.value.trim();
      if (!profileName) {
        name.focus();
        return;
      }
      submit.disabled = true;
      error.hidden = true;
      try {
        await actions.onInitIdentityP2p();
        store.setState({ profileName });
        document.getElementById("setup-recovery")?.focus();
      } catch {
        error.textContent = "Profil oluşturulamadı. Yeniden deneyin.";
        error.hidden = false;
      } finally {
        submit.disabled = false;
      }
    });
    card.append(localForm);

    const step1 = document.createElement("details");
    step1.className = "onboarding-step";
    const summary = document.createElement("summary");
    summary.textContent = "Ekibim kendi sunucusunu kullanıyor";
    step1.append(summary);
    const parts = parseServerUrlParts(state.serverUrl || DEFAULT_SERVER_HOST);
    const form = document.createElement("form");
    form.className = "stack";

    const urlField = document.createElement("div");
    urlField.className = "field";
    const uLbl = document.createElement("label");
    uLbl.className = "field-label";
    uLbl.htmlFor = "onboard-server-host";
    uLbl.textContent = "Sunucu Adresi";
    const urlGroup = document.createElement("div");
    urlGroup.className = "url-input-group";
    const schemeSel = document.createElement("select");
    schemeSel.id = "onboard-server-scheme";
    schemeSel.className = "select";
    schemeSel.setAttribute("aria-label", "Sunucu protokolü");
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
    iLbl.textContent = "Davet Kodu (isteğe bağlı)";
    const invInput = document.createElement("input");
    invInput.id = "onboard-invite-code";
    invInput.type = "text";
    invInput.className = "input mono";
    invInput.placeholder = "Sunucu davet kodu gerektiriyorsa girin";
    invField.append(iLbl, invInput);

    const onboardErr = document.createElement("div");
    onboardErr.className = "status-banner status-banner--error";
    onboardErr.setAttribute("role", "alert");
    onboardErr.hidden = true;

    const submitBtn = document.createElement("button");
    submitBtn.type = "submit";
    submitBtn.className = "btn btn-primary";
    submitBtn.textContent = "Kök Kimliği Oluştur";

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
        store.pushToast({ kind: "success", message: "Hibrit PQC kök kimliği oluşturuldu." });
        await refreshOverview();
      } catch (err) {
        const msg = errMessage(err);
        const friendly = formatServerUrlError(err);
        onboardErr.textContent = isInsecureRemoteHttpError(msg)
          ? friendly
          : `Sunucuya bağlanılamadı veya kimlik oluşturulamadı (${targetUrl}): ${msg}. Sunucuyu 'cargo run -p ng-server' ile çalıştırdığınızdan emin olun.`;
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
    note.textContent = "Kurtarma kiti, bu cihazı kaybederseniz kimliğinizi geri yüklemenize yardımcı olur. Kit ve parolasını güvenli yerlerde saklayın.";
    const button = document.createElement("button");
    button.type = "button";
    button.id = "setup-recovery";
    button.className = "btn";
    button.textContent = "Kurtarma kitini hazırla";
    button.addEventListener("click", () => {
      actions.onNavigateMode("security");
      document.getElementById("recovery-kit-heading")?.focus();
    });
    recovery.append(note, button);
    card.append(recovery, buildProjectPicker(state, actions, { onServer: openServerProjectModal }));
  }

  const restore = document.createElement("button");
  restore.type = "button";
  restore.className = "btn";
  restore.textContent = "Yedekten proje aç";
  restore.addEventListener("click", () => actions.onNavigateMode("vault"));
  card.appendChild(restore);
  wrap.appendChild(card);
  container.replaceChildren(wrap);
}

function renderSettingsView(container, state) {
  const wrap = document.createElement("div");
  wrap.className = "panel-scroll";

  const card = document.createElement("div");
  card.className = "card";
  const head = document.createElement("div");
  head.className = "card-header";
  const title = document.createElement("h2");
  title.className = "card-title";
  title.appendChild(createIcon("settings", { size: 16 }));
  const t = document.createElement("span");
  t.textContent = "Bu cihazdaki ayarlar";
  title.appendChild(t);
  head.appendChild(title);

  const body = document.createElement("div");
  body.className = "card-body";

  const parts = parseServerUrlParts(state.serverUrl || DEFAULT_SERVER_HOST);
  const form = document.createElement("form");
  form.className = "stack";

  const urlField = document.createElement("div");
  urlField.className = "field";
  const uLbl = document.createElement("label");
  uLbl.className = "field-label";
  uLbl.htmlFor = "settings-server-host";
  uLbl.textContent = "Netground Sunucu Adresi";
  const urlGroup = document.createElement("div");
  urlGroup.className = "url-input-group";
  const schemeSel = document.createElement("select");
  schemeSel.id = "settings-server-scheme";
  schemeSel.className = "select";
  schemeSel.setAttribute("aria-label", "Sunucu protokolü");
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
  saveBtn.textContent = "Sunucu Adresini Kaydet";

  form.append(urlField, settingsErr, saveBtn);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    settingsErr.hidden = true;
    settingsErr.textContent = "";
    const url = composeServerUrl(schemeSel.value, hostInput.value);
    if (!url) {
      return;
    }
    saveBtn.disabled = true;
    try {
      const normalized = await setServerUrl(url);
      store.setState({ serverUrl: normalized });
      store.pushToast({ kind: "success", message: `Sunucu adresi güncellendi: ${normalized}` });
    } catch (err) {
      const friendly = formatServerUrlError(err);
      settingsErr.textContent = friendly;
      settingsErr.hidden = false;
      store.pushToast({ kind: "error", message: friendly });
    } finally {
      saveBtn.disabled = !state.runtimeReady;
    }
  });

  const connection = document.createElement("details");
  const connectionLabel = document.createElement("summary");
  connectionLabel.textContent = "Sunucu bağlantısı";
  connection.append(connectionLabel, form);
  const modeCard = document.createElement("section");
  modeCard.className = "settings-mode-card";
  const modeTitle = document.createElement("div");
  modeTitle.className = "font-semibold";
  modeTitle.textContent = "Görünüm";
  const modeHint = document.createElement("div");
  modeHint.className = "text-xs text-muted";
  modeHint.textContent = "Tercihiniz bu cihazda saklanır.";
  modeCard.append(modeTitle, modeHint, createUiModeSwitch(state));
  body.append(modeCard, connection);

  const projectSettings = document.createElement("section");
  projectSettings.className = "settings-mode-card";
  const projectHeading = document.createElement("h3");
  projectHeading.className = "font-semibold";
  projectHeading.textContent = "Proje ve güvenlik";
  const categories = document.createElement("div");
  categories.className = "row-wrap";
  const categoriesList = [
    [LABELS.security, "security"],
    [LABELS.backup, "vault"],
    [LABELS.connectAi, "mcp"],
  ];
  if (state.workspaces.some(project => project.repo_id === state.activeRepoId && project.sync_mode === "P2p")) {
    categoriesList.push(["Ekip bağlantıları", "p2p"]);
  }
  for (const [label, view] of categoriesList) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "btn btn-sm";
    button.textContent = label;
    button.addEventListener("click", () => actions.onNavigateMode(view));
    categories.appendChild(button);
  }
  projectSettings.append(projectHeading, categories);
  body.appendChild(projectSettings);

  const extraRow = document.createElement("div");
  extraRow.className = "row-wrap";
  const repoBtn = document.createElement("button");
  repoBtn.type = "button";
  repoBtn.className = "btn";
  repoBtn.disabled = !state.identity;
  repoBtn.appendChild(createIcon("plus", { size: 14 }));
  const rl = document.createElement("span");
  rl.textContent = LABELS.openProject;
  repoBtn.appendChild(rl);
  repoBtn.addEventListener("click", () => openRepoCreateOrCloneModal());

  const refreshBtn = document.createElement("button");
  refreshBtn.type = "button";
  refreshBtn.className = "btn";
  refreshBtn.disabled = !state.runtimeReady;
  refreshBtn.appendChild(createIcon("refresh", { size: 14 }));
  const rfl = document.createElement("span");
  rfl.textContent = "Durumu Yenile";
  refreshBtn.appendChild(rfl);
  refreshBtn.addEventListener("click", () => refreshOverview());

  extraRow.append(repoBtn, refreshBtn);
  body.appendChild(extraRow);

  card.append(head, body);
  wrap.appendChild(card);
  container.replaceChildren(wrap);
}

function renderTopbar(state, activeRepo) {
  if (!topbarEl) {
    return;
  }

  const left = document.createElement("div");
  left.className = "topbar-left";

  const title = document.createElement("div");
  title.className = "topbar-title";

  const headings = {
    security: LABELS.security,
    mcp: LABELS.connectAi,
    settings: LABELS.settings,
    p2p: LABELS.invite,
    vault: LABELS.backup,
    "time-machine": LABELS.recovery,
    chat: `#${state.activeChannel}`,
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
    closeBtn.setAttribute("aria-label", "Bildirimi kapat");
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
  ]);

  if (seq !== repoLoadSeq || store.getState().activeRepoId !== repoId) {
    return;
  }

  const patch = { lastError: null };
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
  if (channelsRes.status === "fulfilled") {
    patch.channels = channelsRes.value;
  }
  if (
    chSeq === channelLoadSeq &&
    store.getState().activeChannel === targetChannel
  ) {
    patch.channelLoadStatus = messagesRes.status === "fulfilled" ? "ready" : "error";
    if (messagesRes.status === "fulfilled") patch.messages = messagesRes.value;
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
    store.pushToast({ kind: "error", message: `Dosya okunamadı: ${errMessage(err)}` });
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
    errors.push(`Ağ durumu alınamadı: ${errMessage(statusResult.reason)}`);
  }
  if (equivocationsResult.status === "rejected") {
    errors.push(`Karantina kayıtları alınamadı: ${errMessage(equivocationsResult.reason)}`);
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
        summary: summary ?? { oid, short_oid: oid.slice(0, 8), message_summary: "Commit Farkı" },
        diff: diffText,
        proof,
      },
    });
  } catch (err) {
    if (seq !== splitDiffSeq || store.getState().activeRepoId !== repoId) {
      return;
    }
    store.pushToast({ kind: "error", message: `Diff açılamadı: ${errMessage(err)}` });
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
      message: approved ? "MCP isteği onaylandı." : "MCP isteği reddedildi.",
    });
  },
  onError(err) {
    store.pushToast({ kind: "error", message: `Onay yanıtı iletilemedi: ${errMessage(err)}` });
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
          subtitle: `${activeRepo.repo_name} şifreli kanal`,
          target: ch.name,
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
      await actions.onNavigateMode("chat");
    }
  },
  onOpenChange(open) {
    store.setState({ paletteOpen: open });
  },
});

const actions = {
  getState() {
    return store.getState();
  },
  onRerender() {
    renderApp(store.getState());
  },
  onOpenPalette() {
    palette.open();
  },
  onOpenRepoModal() {
    openRepoCreateOrCloneModal();
  },
  async onPickFolder() {
    try {
      return await pickFolderDialog();
    } catch (err) {
      store.pushToast({ kind: "error", message: `Klasör seçilemedi: ${errMessage(err)}` });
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
  async onCreateP2pRepo({ path, name, template }) {
    if (!["empty", "web_static", "rust_api"].includes(template)) {
      throw new Error("Geçersiz başlangıç şablonu.");
    }
    const repoName = String(name ?? "").trim();
    if (!repoName) {
      throw new Error("Proje adı boş olamaz.");
    }
    await createProjectFromTemplate(path, template);
    const workspace = await initRepoP2p(path, repoName, {
      social_history: "FromJoin",
      code_history: "Full",
      strict_human_presence: false,
    });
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
        ? { kind: "warning", message: "Bazı ekip bağlantıları yanıt vermedi. Yalnızca alınabilen güncellemeler gösteriliyor." }
        : { kind: "success", message: `Ekip güncellemeleri tamamlandı (${result.new_social_events} yeni etkinlik).` });
      await loadRepoData(repoId);
      await loadP2pHubData(repoId);
    } catch (err) {
      store.pushToast({ kind: "error", message: `P2P eşitlemesi başarısız: ${errMessage(err)}` });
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
      title: disconnect ? `${name} bağlantısını kes` : `${name} bağlantısını incele`,
      icon: "cpu",
      buildBody(body, close) {
        const status = document.createElement("p");
        status.setAttribute("role", "status");
        status.textContent = "Ayar dosyası aranıyor…";
        const paths = document.createElement("div");
        paths.className = "stack";
        const controls = document.createElement("div");
        controls.className = "row-wrap";
        const cancel = document.createElement("button");
        cancel.type = "button";
        cancel.className = "btn";
        cancel.textContent = "Vazgeç";
        cancel.addEventListener("click", close);
        const confirm = document.createElement("button");
        confirm.type = "button";
        confirm.className = "btn btn-primary";
        confirm.textContent = disconnect ? "Bağlantıyı kes" : "Bağlan";
        confirm.hidden = true;
        controls.append(cancel, confirm);
        body.append(status, paths, controls);

        previewMcpConfig(client).then((preview) => {
          status.textContent = disconnect
            ? "Netground kaydı kaldırılır. Açık istemciyi yeniden başlatın. Proje izinlerini ayrıca inceleyebilirsiniz."
            : "Netground kaydı ayar dosyasına yazılır ve yerel bağlantı test edilir. Proje izinleri ayrı verilir.";
          const config = document.createElement("p");
          config.textContent = `Ayar dosyası · ${preview.config_path}`;
          const backup = document.createElement("p");
          backup.textContent = preview.backup_directory
            ? `Varsa mevcut dosyanın yedeği bu klasöre yazılır · ${preview.backup_directory}`
            : "Ayar dosyası mevcutsa değişiklikten önce aynı klasöre yedeklenir.";
          paths.append(config, backup);
          confirm.hidden = false;
          confirm.addEventListener("click", async () => {
            if (store.getState().mcpInstallBusy) return;
            if (store.getState().activeRepoId !== repoId) {
              status.textContent = "Seçili proje değişti. Bağlantıyı yeniden inceleyin.";
              confirm.disabled = true;
              return;
            }
            store.setState({ mcpInstallBusy: true });
            confirm.disabled = true;
            status.textContent = "Ayarlar güncelleniyor…";
            try {
              const result = disconnect
                ? { disconnected: true, backup_path: await disconnectMcpClient(client, binPath, preview.config_path) }
                : await detectAndInstallMcpClient(client, binPath, repoId, preview.config_path);
              store.setState({ mcpConnectionResults: { ...store.getState().mcpConnectionResults, [client]: result } });
              close();
            } catch (err) {
              const details = document.createElement("details");
              const summary = document.createElement("summary");
              summary.textContent = "Hata ayrıntısı";
              const error = document.createElement("p");
              error.textContent = errMessage(err);
              details.append(summary, error);
              status.textContent = "İşlem tamamlanamadı. Ayrıntıları inceleyip yeniden deneyebilirsiniz.";
              paths.append(details);
              confirm.disabled = false;
            } finally {
              store.setState({ mcpInstallBusy: false });
            }
          });
        }).catch((err) => {
          status.textContent = "İstemcinin ayar dosyası bulunamadı veya okunamadı. Kurulumu kontrol edin.";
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
          `Geri alma tamamlandı. ${result.updated_files} dosya güncellendi, ` +
          `${result.removed_files} dosya kaldırıldı. Bu işlem yalnızca bu cihazda yapıldı.`,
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
    const patch = { activeRepoId: repoId, activeMode: mode };
    if (switching) patch.activeChannel = "genel";
    if (codeTab) {
      patch.activeCodeTab = codeTab;
    }
    store.setState(patch);
    if (switching) {
      await loadRepoData(repoId, { keepSelectedFile: false });
    }
    if (mode === "p2p") {
      await loadP2pHubData(repoId);
    } else if (mode === "time-machine") {
      await actions.getAiChangeSummary(repoId);
    } else if (!switching && mode === "vault") {
      await actions.onRefreshSnapshots();
    } else if (!switching && mode === "chat") {
      await actions.onSelectChannel(store.getState().activeChannel);
    } else if (!switching && mode === "code" && codeTab === "diff") {
      await actions.onClearCommitView();
    }
  },
  async onNavigateMode(mode, codeTab = null) {
    const patch = { activeMode: mode };
    if (codeTab) {
      patch.activeCodeTab = codeTab;
    }
    store.setState(patch);
    if (mode === "mcp") {
      await loadMcpHubData();
    } else if (mode === "vault") {
      await actions.onRefreshSnapshots();
    } else if (mode === "p2p") {
      await loadP2pHubData();
    } else if (mode === "code" && codeTab === "diff") {
      await actions.onClearCommitView();
    } else if (mode === "time-machine") {
      const repoId = store.getState().activeRepoId;
      if (repoId) {
        await actions.getAiChangeSummary(repoId);
      }
    }
  },
  async onSwitchCodeTab(tab) {
    store.setState({ activeCodeTab: tab });
    if (tab === "diff") await actions.onClearCommitView();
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
      store.pushToast({ kind: "success", message: "Satır yorumu şifreli sohbete gönderildi." });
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
        ? { kind: "warning", message: "Bazı ekip bağlantıları yanıt vermedi. Yalnızca alınabilen güncellemeler gösteriliyor." }
        : { kind: "info", message: `Güncelleme kontrolü tamamlandı (${res.new_social_events} yeni ekip etkinliği).` });
      await loadRepoData(activeRepo.repo_id);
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
        ? { kind: "warning", message: "Bazı ekip bağlantıları yanıt vermedi. Yalnızca alınabilen değişiklikler uygulandı." }
        : { kind: "info", message: result.checked_out_commit
          ? "Alınan sürüm proje dosyalarına uygulandı."
          : "Uygulanacak yeni bir sürüm bulunamadı." });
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
      messages: messages.status === "fulfilled" ? messages.value : latest.messages,
      channels: channels.status === "fulfilled" ? channels.value : latest.channels,
      channelLoadStatus: messages.status === "fulfilled" ? "ready" : "error",
    });
  },
  async onSendChannelMessage(channel, message) {
    const activeRepo = store.selectActiveRepo();
    if (!activeRepo) {
      return false;
    }
    try {
      await sendChannelMessage(activeRepo.repo_id, channel, message);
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
      store.pushToast({ kind: "success", message: "Şifreli Commit Ping gönderildi." });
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
      store.pushToast({ kind: "success", message: "Sunucuda yedek oluşturuldu." });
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
        message: `Yedek kaydedildi: ${res.archive_bytes} bayt (${res.chunk_count} parça).`,
      });
    } catch (err) {
      store.pushToast({ kind: "error", message: "Yedek tamamlanamadı. " + errMessage(err) });
    }
  },
  async onRestoreColdBackup(params) {
    try {
      const res = await restoreColdBackup(params);
      store.pushToast({
        kind: "success",
        message: `${res.repo_name} bu cihazda geri yüklendi.`,
      });
      await refreshOverview(res.repo_id);
    } catch (err) {
      store.pushToast({ kind: "error", message: "Proje geri yüklenemedi. Dosya yollarını ve kurtarma kitini kontrol edin." });
    }
  },
  async onExportInviteBundle(outPath) {
    try {
      const json = await exportInviteBundle(outPath);
      store.pushToast({ kind: "success", message: "Davet paketi dışa aktarıldı." });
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
        message: `Politika güncellendi (Epoch ${res.epoch}).`,
      });
      await refreshOverview(activeRepo.repo_id);
    } catch (err) {
      store.pushToast({ kind: "error", message: errMessage(err) });
    }
  },
  onOpenMemberAdmission() {
    actions.onNavigateMode("security");
    document.getElementById("member-admission-heading")?.focus();
  },
  async onInviteMember(inviteJson, role) {
    const activeRepo = store.selectActiveRepo();
    if (!activeRepo) return false;
    try {
      await inviteMember(activeRepo.repo_id, inviteJson, role);
      store.pushToast({ kind: "success", message: "Üye için erişim kaydedildi." });
      if (store.getState().activeRepoId === activeRepo.repo_id) {
        await refreshOverview(activeRepo.repo_id);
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
      store.pushToast({ kind: "warning", message: "Üyenin proje erişimi kaldırıldı." });
      await refreshOverview(activeRepo.repo_id);
      if (store.getState().activeMode === "p2p") {
        await loadP2pHubData(activeRepo.repo_id);
      }
    } catch (err) {
      store.pushToast({ kind: "error", message: errMessage(err) });
    }
  },
  async onSetMemberRole(pubkeyHashHex, role) {
    const project = store.selectActiveRepo();
    if (!project) throw new Error("Önce bir proje seç.");
    await setMemberRole(project.repo_id, pubkeyHashHex, role);
    let syncPending = false;
    if (project.sync_mode === "P2p") {
      try {
        const result = await syncP2pRepo(project.repo_id);
        syncPending = Boolean(result.warnings?.length);
      } catch {
        syncPending = true;
      }
    }
    store.pushToast(syncPending
      ? { kind: "warning", message: "Rol bu cihazda kaydedildi. Eşitleme bekleniyor." }
      : { kind: "success", message: "Üye rolü kaydedildi." });
    await refreshOverview();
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
  async onSetMcpGrant(agentId, repoId, tier) {
    try {
      await setMcpGrant(agentId, repoId, tier);
      store.pushToast({ kind: "success", message: `İzin kaydedildi: ${agentId} -> ${tier}` });
      await loadMcpHubData();
    } catch (err) {
      store.pushToast({ kind: "error", message: errMessage(err) });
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
  async onSaveMemberProfileDraft(repoId, displayName, requestedUsername) {
    const draft = await saveMemberProfileDraft(repoId, displayName, requestedUsername);
    const current = store.getState();
    if (current.activeRepoId === repoId) {
      store.setState({
        members: current.members.map((member) => member.is_self ? { ...member, profile_draft: draft } : member),
      });
    }
    store.pushToast({ kind: "success", message: "Profil taslağı bu cihaza kaydedildi." });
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
  async onRefreshMemberProfiles(repoId) {
    const channel = store.getState().activeChannel;
    const [members, messages] = await Promise.all([
      listRepoMembers(repoId),
      readChannelMessages(repoId, channel),
    ]);
    const current = store.getState();
    if (current.activeRepoId === repoId) {
      store.setState(channel === current.activeChannel ? { members, messages } : { members });
    }
  },
};

function renderApp(state) {
  const activeRepo =
    state.workspaces.find((ws) => ws.repo_id === state.activeRepoId) ?? null;

  if (appShell) {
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
      renderSettingsView(contentEl, state);
    } else if (state.activeMode === "security") {
      renderSecurityView(contentEl, activeRepo, state, actions);
    } else if (state.activeMode === "mcp") {
      renderMcpAiView(contentEl, activeRepo, state, actions);
    } else if (state.activeMode === "p2p") {
      renderP2pView(contentEl, activeRepo, state, actions);
    } else if (state.activeMode === "time-machine") {
      renderTimeMachineView(contentEl, activeRepo, state, actions);
    } else if (state.activeMode === "vault") {
      renderVaultView(contentEl, activeRepo, state, actions);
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
  const activeRepo =
    nextState.workspaces.find((ws) => ws.repo_id === nextState.activeRepoId) ?? null;

  if (nextState.toasts !== prevState.toasts) {
    renderToasts(nextState.toasts);
  }
  if (nextState.pendingApprovals !== prevState.pendingApprovals) {
    approvalModal.update(nextState.pendingApprovals);
  }
  if (appShell) {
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
      "profileName",
      "workspaces",
      "expandedRepoIds",
      "activeRepoId",
      "activeMode",
      "uiMode",
      "activeCodeTab",
      "activeChannel",
      "channels",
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
      "inspectorOpen",
      "cryptoProof",
      "repoStatus",
      "selectedFileView",
    ])
  ) {
    renderInspector(inspectorEl, activeRepo, nextState, actions);
  }

  const contentKeys = [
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
        "messages",
        "channelLoadStatus",
        "splitDiffCommit",
      ]);
    } else if (nextState.activeMode === "vault") {
      shouldRenderContent = anyChanged(nextState, prevState, ["snapshots"]);
    } else if (nextState.activeMode === "security") {
      shouldRenderContent = anyChanged(nextState, prevState, ["members"]);
    } else if (nextState.activeMode === "mcp") {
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
    } else if (nextState.activeMode === "p2p") {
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
      renderSettingsView(contentEl, nextState);
    } else if (nextState.activeMode === "security") {
      renderSecurityView(contentEl, activeRepo, nextState, actions);
    } else if (nextState.activeMode === "mcp") {
      renderMcpAiView(contentEl, activeRepo, nextState, actions);
    } else if (nextState.activeMode === "p2p") {
      renderP2pView(contentEl, activeRepo, nextState, actions);
    } else if (nextState.activeMode === "time-machine") {
      renderTimeMachineView(contentEl, activeRepo, nextState, actions);
    } else if (nextState.activeMode === "vault") {
      renderVaultView(contentEl, activeRepo, nextState, actions);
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
  if (isApprovalBlocking()) {
    return;
  }
  if (event.defaultPrevented || activeActionModalClose || store.getState().paletteOpen) return;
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
      message: `Canlı MCP onay isteği alındı: ${req.agent_id || "ajan"}`,
    });
  });

  await listenEvent(EVENTS.REPO_SIGNAL, (event) => {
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
    const repoName = matchedRepo?.repo_name || signalRepoId.slice(0, 8);
    const toastKey = `${signalRepoId}:${signalKind}`;

    if (signalKind !== "ProfilesUpdated" && shouldEmitSignalToast(toastKey, signalSeq)) {
      store.pushToast({
        kind: "info",
        message: formatRepoSignalToast(repoName, signalKind),
      });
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
      message: `Bekleyen MCP onayları alınamadı: ${errMessage(err)}`,
    });
  }

  await refreshOverview();
}

bootstrap();
