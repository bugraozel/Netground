import { normalizeLanguage, setLanguage } from "./i18n.js";
/**
 * Lightweight reactive UI state store for Netground desktop.
 */

const UI_MODE_STORAGE_KEY = "netground.ui-mode";

const ACTIVE_PROJECT_KEY = "netground.active-project";
const PROFILE_NAME_KEY = "netground.profile-name";
const INSPECTOR_KEY = "netground.inspector-open";

function readPreference(key) {
  try {
    return globalThis.localStorage?.getItem(key) ?? null;
  } catch {
    return null;
  }
}

function savePreference(key, value) {
  try {
    globalThis.localStorage?.setItem(key, value);
  } catch {
    // Keep the preference in memory for the current session.
  }
}

export function readSelectedProject() {
  return readPreference(ACTIVE_PROJECT_KEY);
}

export const DEFAULT_STATE = Object.freeze({
  runtimeReady: false,
  loading: false,
  syncing: false,
  syncLabel: "Hazır",
  lastError: null,

  // Global identity & server state
  serverUrl: null,
  identity: null,
  profileName: "",
  workspaces: [],
  expandedRepoIds: [],

  // Shell navigation
  activeRepoId: null,
  activeMode: "chat", // "code" | "chat" | "vault" | "security" | "mcp" | "p2p" | "time-machine" | "settings"
  uiMode: "simple",
  activeCodeTab: "files", // "files" | "commits" | "diff"
  activeChannel: "genel",
  inspectorOpen: false,

  // Code Explorer state (scoped to activeRepoId)
  repoFiles: [],
  selectedFilePath: null,
  selectedFileView: null,
  selectedLineRange: null, // { startLine: number, endLine: number } | null
  repoStatus: null,
  repoDiff: "",
  splitDiffCommit: null, // { summary, diff, proof } | null
  commitHistory: [],
  selectedCommitOid: null,
  cryptoProof: null,

  // Chat & Feed state
  channels: [],
  messages: [],
  channelLoadStatus: "idle",
  members: [],
  memberAvatars: [],
  memberActivity: [],
  favoriteChannels: [],
  taskLabels: [],
  inviteGrants: [],
  inviteAudit: [],
  inviteIsAdmin: false,

  // Backup Vault, MCP & AI state
  snapshots: [],
  aiChangeSummary: null,
  p2pStatus: null,
  p2pEquivocations: [],
  p2pLoading: false,
  p2pError: null,
  mcpClient: "claude",
  mcpConfig: null,
  mcpInstallBusy: false,
  mcpConnectionResults: {},
  mcpGrants: [],
  mcpAudit: [],
  aiSelectedPaths: [],
  aiIncludeDiff: false,
  aiMode: "CodeReview",
  aiPreview: null,
  aiResponse: null,

  // Overlays & notifications
  paletteOpen: false,
  pendingApprovals: [],
  toasts: [],
});

let nextToastId = 1;

/**
 * Create an isolated reactive store instance.
 * @param {Partial<typeof DEFAULT_STATE>} [initialState]
 */
export function createStore(initialState = {}) {
  let state = {
    ...DEFAULT_STATE,
    ...initialState,
    workspaces: Array.isArray(initialState.workspaces) ? [...initialState.workspaces] : [],
    expandedRepoIds: Array.isArray(initialState.expandedRepoIds)
      ? [...initialState.expandedRepoIds]
      : [],
    repoFiles: Array.isArray(initialState.repoFiles) ? [...initialState.repoFiles] : [],
    commitHistory: Array.isArray(initialState.commitHistory) ? [...initialState.commitHistory] : [],
    channels: Array.isArray(initialState.channels) ? [...initialState.channels] : [],
    messages: Array.isArray(initialState.messages) ? [...initialState.messages] : [],
    members: Array.isArray(initialState.members) ? [...initialState.members] : [],
    memberAvatars: Array.isArray(initialState.memberAvatars) ? [...initialState.memberAvatars] : [],
    memberActivity: Array.isArray(initialState.memberActivity) ? [...initialState.memberActivity] : [],
    favoriteChannels: Array.isArray(initialState.favoriteChannels) ? [...initialState.favoriteChannels] : [],
    taskLabels: Array.isArray(initialState.taskLabels) ? [...initialState.taskLabels] : [],
    inviteGrants: Array.isArray(initialState.inviteGrants) ? [...initialState.inviteGrants] : [],
    inviteAudit: Array.isArray(initialState.inviteAudit) ? [...initialState.inviteAudit] : [],
    inviteIsAdmin: Boolean(initialState.inviteIsAdmin),
    snapshots: Array.isArray(initialState.snapshots) ? [...initialState.snapshots] : [],
    p2pEquivocations: Array.isArray(initialState.p2pEquivocations)
      ? [...initialState.p2pEquivocations]
      : [],
    mcpGrants: Array.isArray(initialState.mcpGrants) ? [...initialState.mcpGrants] : [],
    mcpAudit: Array.isArray(initialState.mcpAudit) ? [...initialState.mcpAudit] : [],
    aiSelectedPaths: Array.isArray(initialState.aiSelectedPaths)
      ? [...initialState.aiSelectedPaths]
      : [],
    pendingApprovals: Array.isArray(initialState.pendingApprovals)
      ? [...initialState.pendingApprovals]
      : [],
    toasts: Array.isArray(initialState.toasts) ? [...initialState.toasts] : [],
  };

  const listeners = new Set();

  function notify(prevState) {
    for (const listener of listeners) {
      listener(state, prevState);
    }
  }

  function getState() {
    return state;
  }

  function setState(patchOrUpdater) {
    const prevState = state;
    const patch =
      typeof patchOrUpdater === "function" ? patchOrUpdater(prevState) : patchOrUpdater;
    if (!patch || typeof patch !== "object") {
      return state;
    }
    state = { ...prevState, ...patch };
    notify(prevState);
    return state;
  }

  function subscribe(listener) {
    if (typeof listener !== "function") {
      return () => {};
    }
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  }

  function selectActiveRepo() {
    if (!state.activeRepoId) {
      return null;
    }
    return state.workspaces.find((ws) => ws.repo_id === state.activeRepoId) ?? null;
  }

  function toggleRepoExpanded(repoId) {
    if (!repoId) {
      return;
    }
    setState((prev) => {
      const exists = prev.expandedRepoIds.includes(repoId);
      const expandedRepoIds = exists
        ? prev.expandedRepoIds.filter((id) => id !== repoId)
        : [...prev.expandedRepoIds, repoId];
      return { expandedRepoIds };
    });
  }

  function ensureRepoExpanded(repoId) {
    if (!repoId || state.expandedRepoIds.includes(repoId)) {
      return;
    }
    setState((prev) => ({
      expandedRepoIds: [...prev.expandedRepoIds, repoId],
    }));
  }

  function toggleInspector() {
    setState((prev) => ({ inspectorOpen: !prev.inspectorOpen }));
  }

  function resetRepoScopedState() {
    setState({
      repoFiles: [],
      selectedFilePath: null,
      selectedFileView: null,
      selectedLineRange: null,
      repoStatus: null,
      repoDiff: "",
      splitDiffCommit: null,
      commitHistory: [],
      selectedCommitOid: null,
      cryptoProof: null,
      channels: [],
      messages: [],
      channelLoadStatus: "idle",
      members: [],
      taskLabels: [],
      snapshots: [],
      aiChangeSummary: null,
      p2pStatus: null,
      p2pEquivocations: [],
      p2pLoading: false,
      p2pError: null,
      aiSelectedPaths: [],
      aiPreview: null,
      aiResponse: null,
    });
  }

  function dismissToast(id) {
    setState((prev) => ({
      toasts: prev.toasts.filter((t) => t.id !== id),
    }));
  }

  function pushToast({ kind = "info", message, timeoutMs = 4200 }) {
    const text = String(message ?? "").trim();
    if (!text) {
      return null;
    }
    const id = nextToastId++;
    const toast = { id, kind, message: text };
    setState((prev) => ({
      toasts: [...prev.toasts.slice(-4), toast],
    }));
    if (timeoutMs > 0 && typeof globalThis.setTimeout === "function") {
      globalThis.setTimeout(() => dismissToast(id), timeoutMs);
    }
    return id;
  }

  return {
    getState,
    setState,
    subscribe,
    selectActiveRepo,
    toggleRepoExpanded,
    ensureRepoExpanded,
    toggleInspector,
    resetRepoScopedState,
    pushToast,
    dismissToast,
  };
}

/** Shared singleton store used across desktop views. */
export const store = createStore({
  language: normalizeLanguage(readPreference("netground.language")),
  theme: ["light", "dark"].includes(readPreference("netground.theme"))
    ? readPreference("netground.theme") : "system",
  uiMode: readPreference(UI_MODE_STORAGE_KEY) === "expert" ? "expert" : "simple",
  profileUsername: readPreference("netground.username") ?? "",
  profileName: readPreference(PROFILE_NAME_KEY) ?? "",
  inspectorOpen: readPreference(INSPECTOR_KEY) === "true",
});

setLanguage(store.getState().language);
store.subscribe((next, previous) => {
  if (next.language !== previous.language) {
    setLanguage(next.language);
    savePreference("netground.language", next.language);
  }
  if (next.activeRepoId && next.activeRepoId !== previous.activeRepoId) {
    savePreference(ACTIVE_PROJECT_KEY, next.activeRepoId);
  }
  if (next.uiMode !== previous.uiMode) {
    savePreference(UI_MODE_STORAGE_KEY, next.uiMode);
  }
  if (next.profileUsername !== previous.profileUsername) {
    savePreference("netground.username", next.profileUsername);
  }
  if (next.profileName !== previous.profileName) {
    savePreference(PROFILE_NAME_KEY, next.profileName);
  }
  if (next.inspectorOpen !== previous.inspectorOpen) {
    savePreference(INSPECTOR_KEY, String(next.inspectorOpen));
  }
});

const systemDark = window.matchMedia("(prefers-color-scheme: dark)");
function applyTheme(theme) {
  document.documentElement.dataset.theme = theme === "system"
    ? (systemDark.matches ? "dark" : "light") : theme;
}
applyTheme(store.getState().theme);
systemDark.addEventListener("change", () => applyTheme(store.getState().theme));
store.subscribe((next, previous) => {
  if (next.theme !== previous.theme) {
    savePreference("netground.theme", next.theme);
    applyTheme(next.theme);
  }
});
