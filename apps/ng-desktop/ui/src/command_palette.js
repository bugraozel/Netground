import { t } from "./i18n.js";
import { LABELS } from "./labels.js";
/**
 * Keyboard-navigable `Ctrl+K` / `Cmd+K` Command Palette.
 * Searches local quick actions, loaded repos/channels, and live backend
 * `search_palette` results using strictly `textContent` DOM rendering.
 */

import { createIcon } from "./icons.js";

const GROUP_ORDER = ["action", "repo", "channel", "file", "commit"];

const GROUP_LABELS = () => ({
  action: t("Hızlı İşlemler"),
  repo: LABELS.projects,
  channel: t("Ekip Kanalları"),
  file: LABELS.files,
  commit: LABELS.history,
});

const KIND_ICONS = Object.freeze({
  action: "arrow-right",
  repo: "folder",
  channel: "hash",
  file: "file-code",
  commit: "git-commit",
});

/**
 * Simple case-insensitive substring + ordered-subsequence fuzzy scorer.
 * Returns -1 when no match exists.
 *
 * @param {string} haystack
 * @param {string} needle
 * @returns {number}
 */
export function fuzzyScore(haystack, needle) {
  const q = String(needle ?? "").trim().toLowerCase();
  if (!q) {
    return 1;
  }
  const text = String(haystack ?? "").toLowerCase();
  if (!text) {
    return -1;
  }

  const exactIdx = text.indexOf(q);
  if (exactIdx !== -1) {
    const startBonus = exactIdx === 0 ? 40 : 0;
    const wordBonus = exactIdx > 0 && /[\s/_#.-]/.test(text[exactIdx - 1]) ? 20 : 0;
    return 100 + startBonus + wordBonus - Math.min(exactIdx, 40);
  }

  let qi = 0;
  let score = 0;
  let streak = 0;
  for (let ti = 0; ti < text.length && qi < q.length; ti += 1) {
    if (text[ti] === q[qi]) {
      qi += 1;
      streak += 1;
      score += 4 + streak * 2;
    } else {
      streak = 0;
    }
  }
  return qi === q.length ? score : -1;
}

function itemKey(item) {
  return `${item.kind}:${item.repo_id ?? ""}:${item.target ?? item.title ?? ""}`;
}

/**
 * Default local navigation actions shown immediately inside `Ctrl+K`.
 * @param {object | null} activeRepo
 */
export function buildDefaultQuickActions(activeRepo) {
  const repoId = activeRepo?.repo_id ?? null;
  const repoName = activeRepo?.repo_name ?? "Netground";
  return [
    ...(activeRepo ? [{
      kind: "action",
      repo_id: repoId,
      repo_name: repoName,
      title: LABELS.invite,
      subtitle: t("Proje davetini ve bağlantıları yönet"),
      target: "mode:p2p",
    }] : []),
    {
      kind: "action",
      repo_id: repoId,
      repo_name: repoName,
      title: LABELS.files,
      subtitle: t("Dosya gezgini ve sözdizimi vurgulu okuyucu"),
      target: "mode:code:files",
    },
    {
      kind: "action",
      repo_id: repoId,
      repo_name: repoName,
      title: LABELS.history,
      subtitle: t("Kaydedilen değişiklikleri incele"),
      target: "mode:code:commits",
    },
    {
      kind: "action",
      repo_id: repoId,
      repo_name: repoName,
      title: LABELS.changes,
      subtitle: t("Çalışma ağacı farklarını incele"),
      target: "mode:code:diff",
    },
    {
      kind: "action",
      repo_id: repoId,
      repo_name: repoName,
      title: LABELS.chat,
      subtitle: t("Uçtan uca şifreli ekip kanalları (#genel)"),
      target: "mode:chat",
    },
    {
      kind: "action",
      repo_id: repoId,
      repo_name: repoName,
      title: LABELS.backup,
      subtitle: t("Proje yedeklerini yönet"),
      target: "mode:vault",
    },
    {
      kind: "action",
      repo_id: repoId,
      repo_name: repoName,
      title: LABELS.security,
      subtitle: t("Kurtarma kiti, davet paketi ve güvenlik numaraları"),
      target: "mode:security",
    },
    {
      kind: "action",
      repo_id: repoId,
      repo_name: repoName,
      title: LABELS.connectAi,
      subtitle: t("Bağlantıları ve izinleri yönet"),
      target: "mode:mcp",
    },
    {
      kind: "action",
      repo_id: repoId,
      repo_name: repoName,
      title: LABELS.settings,
      subtitle: t("Sunucu adresi ve kimlik yapılandırması"),
      target: "mode:settings",
    },
  ];
}

/**
 * Mount and wire the `Ctrl+K` / `Cmd+K` Command Palette into `#command-palette-modal`.
 *
 * @param {{
 *   container: HTMLElement | null,
 *   searchRemote?: (query: string) => Promise<Array<object>>,
 *   getLocalItems?: () => Array<object>,
 *   onSelect?: (item: object) => void,
 *   onOpenChange?: (open: boolean) => void,
 *   isBlocked?: () => boolean,
 *   debounceMs?: number,
 * }} options
 */
export function initCommandPalette({
  container,
  searchRemote = null,
  getLocalItems = () => [],
  onSelect = () => {},
  onOpenChange = () => {},
  isBlocked = () => false,
  debounceMs = 140,
}) {
  if (!container) {
    return {
      open: () => {},
      close: () => {},
      toggle: () => {},
      isOpen: () => false,
      destroy: () => {},
    };
  }

  let openState = false;
  let items = [];
  let selectedIndex = 0;
  let lastTriggerEl = null;
  let debounceTimer = null;
  let requestSeq = 0;
  let remoteError = null;

  // Build static modal chrome once using DOM nodes only.
  const dialog = document.createElement("div");
  dialog.className = "modal-dialog palette-dialog";

  const inputRow = document.createElement("div");
  inputRow.className = "palette-input-row";
  inputRow.appendChild(createIcon("search", { size: 16 }));

  const input = document.createElement("input");
  input.type = "text";
  input.className = "palette-input";
  input.placeholder = t("Proje, dosya, kanal veya işlem ara…");
  input.setAttribute("aria-label", LABELS.search);
  input.setAttribute("role", "combobox");
  input.setAttribute("aria-autocomplete", "list");
  input.setAttribute("aria-controls", "quick-search-results");
  input.setAttribute("aria-expanded", "false");
  input.autocomplete = "off";
  input.spellcheck = false;
  inputRow.appendChild(input);

  const escHint = document.createElement("kbd");
  escHint.className = "palette-kbd";
  escHint.textContent = "ESC";
  inputRow.appendChild(escHint);

  const resultsEl = document.createElement("div");
  resultsEl.id = "quick-search-results";
  resultsEl.className = "palette-results";
  resultsEl.setAttribute("role", "listbox");
  resultsEl.setAttribute("aria-label", t("Arama sonuçları"));

  const footer = document.createElement("div");
  footer.className = "palette-footer";

  const leftHints = document.createElement("div");
  leftHints.className = "palette-hint-group";
  const kbdNav = document.createElement("kbd");
  kbdNav.className = "palette-kbd";
  kbdNav.textContent = t("Yukarı/Aşağı");
  const navText = document.createElement("span");
  navText.textContent = t("Seç");
  const kbdEnter = document.createElement("kbd");
  kbdEnter.className = "palette-kbd";
  kbdEnter.textContent = "Enter";
  const enterText = document.createElement("span");
  enterText.textContent = t("Aç");
  leftHints.append(kbdNav, navText, kbdEnter, enterText);

  const rightHint = document.createElement("span");
  rightHint.textContent = `${LABELS.search} (Ctrl+K)`;
  footer.append(leftHints, rightHint);

  dialog.append(inputRow, resultsEl, footer);
  container.replaceChildren(dialog);

  function renderResults(isSearching = false) {
    input.placeholder = t("Proje, dosya, kanal veya işlem ara…");
    resultsEl.setAttribute("aria-label", t("Arama sonuçları"));
    kbdNav.textContent = t("Yukarı/Aşağı");
    navText.textContent = t("Seç");
    enterText.textContent = t("Aç");
    rightHint.textContent = `${LABELS.search} (Ctrl+K)`;
    resultsEl.replaceChildren();
    input.removeAttribute("aria-activedescendant");

    if (isSearching && items.length === 0) {
      const loading = document.createElement("div");
      loading.className = "empty-state";
      loading.textContent = t("Aranıyor...");
      resultsEl.appendChild(loading);
      return;
    }

    if (items.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      const title = document.createElement("div");
      title.className = "empty-state-title";
      title.textContent = remoteError
        ? t("Uzak arama kullanılamadı.")
        : t("Eşleşen sonuç bulunamadı.");
      empty.appendChild(title);
      if (remoteError) {
        const desc = document.createElement("div");
        desc.className = "empty-state-desc";
        desc.textContent = remoteError;
        empty.appendChild(desc);
      }
      resultsEl.appendChild(empty);
      return;
    }

    if (remoteError) {
      const banner = document.createElement("div");
      banner.className = "palette-error-banner";
      banner.setAttribute("role", "alert");
      banner.appendChild(createIcon("alert-triangle", { size: 14 }));
      const msg = document.createElement("span");
      msg.textContent = t("Uzak arama kullanılamadı: {detail}", {detail: remoteError});
      banner.appendChild(msg);
      resultsEl.appendChild(banner);
    }

    const grouped = new Map();
    for (const item of items) {
      const kind = GROUP_ORDER.includes(item.kind) ? item.kind : "action";
      if (!grouped.has(kind)) {
        grouped.set(kind, []);
      }
      grouped.get(kind).push(item);
    }

    let flatIdx = 0;
    for (const [kind, groupItems] of grouped) {

      const groupLabel = document.createElement("div");
      groupLabel.className = "palette-group-label";
      groupLabel.textContent = GROUP_LABELS()[kind] ?? kind;
      resultsEl.appendChild(groupLabel);

      for (const item of groupItems) {
        const currentIdx = flatIdx++;
        const btn = document.createElement("button");
        btn.type = "button";
        btn.id = `quick-search-result-${currentIdx}`;
        btn.tabIndex = -1;
        btn.className =
          currentIdx === selectedIndex ? "palette-item is-selected" : "palette-item";
        btn.setAttribute("role", "option");
        btn.setAttribute("aria-selected", currentIdx === selectedIndex ? "true" : "false");

        btn.appendChild(createIcon(KIND_ICONS[kind] ?? "arrow-right", { size: 15 }));

        const main = document.createElement("span");
        main.className = "palette-item-main";

        const title = document.createElement("span");
        title.className = "palette-item-title";
        title.textContent = String(item.title ?? "");

        const sub = document.createElement("span");
        sub.className = "palette-item-sub";
        sub.textContent = String(item.subtitle ?? "");

        main.append(title, sub);
        btn.appendChild(main);

        if (item.repo_name && kind !== "repo" && kind !== "action") {
          const pill = document.createElement("span");
          pill.className = "epoch-pill";
          pill.textContent = String(item.repo_name);
          btn.appendChild(pill);
        }

        btn.addEventListener("mouseenter", () => {
          selectedIndex = currentIdx;
          updateSelectionClasses();
        });
        btn.addEventListener("click", () => {
          chooseItem(currentIdx);
        });

        resultsEl.appendChild(btn);
      }
    }
    updateSelectionClasses();
  }

  function updateSelectionClasses() {
    const buttons = resultsEl.querySelectorAll(".palette-item");
    buttons.forEach((btn, idx) => {
      const selected = idx === selectedIndex;
      btn.classList.toggle("is-selected", selected);
      btn.setAttribute("aria-selected", selected ? "true" : "false");
      if (selected) {
        input.setAttribute("aria-activedescendant", btn.id);
        btn.scrollIntoView({ block: "nearest" });
      }
    });
  }

  function mergeAndSort(query, remoteItems) {
    const localItems = getLocalItems() ?? [];
    const seen = new Set();
    const scored = [];

    for (const item of [...localItems, ...remoteItems]) {
      const key = itemKey(item);
      if (seen.has(key)) {
        continue;
      }
      const text =
        item.kind === "action"
          ? `${item.title ?? ""} ${item.subtitle ?? ""}`
          : `${item.title ?? ""} ${item.subtitle ?? ""} ${item.repo_name ?? ""} ${item.target ?? ""}`;
      const score = fuzzyScore(text, query);
      if (score < 0) {
        continue;
      }
      seen.add(key);
      scored.push({ item, score });
    }

    scored.sort((a, b) => {
      if (b.score !== a.score) {
        return b.score - a.score;
      }
      return GROUP_ORDER.indexOf(a.item.kind) - GROUP_ORDER.indexOf(b.item.kind);
    });

    // Present the group containing the strongest match first.
    const groups = new Map();
    for (const { item } of scored) {
      const kind = GROUP_ORDER.includes(item.kind) ? item.kind : "action";
      if (!groups.has(kind)) groups.set(kind, []);
      groups.get(kind).push(item);
    }
    return [...groups.values()].flat().slice(0, 60);
  }

  function runSearch(query) {
    const seq = ++requestSeq;
    remoteError = null;
    items = mergeAndSort(query, []);
    selectedIndex = 0;
    renderResults(Boolean(searchRemote));

    if (debounceTimer !== null) {
      globalThis.clearTimeout(debounceTimer);
      debounceTimer = null;
    }

    if (!searchRemote) {
      return;
    }

    debounceTimer = globalThis.setTimeout(async () => {
      try {
        const remote = await searchRemote(query);
        if (seq !== requestSeq || !openState) {
          return;
        }
        items = mergeAndSort(query, Array.isArray(remote) ? remote : []);
        selectedIndex = 0;
        renderResults(false);
      } catch (err) {
        if (seq !== requestSeq || !openState) {
          return;
        }
        remoteError = err instanceof Error ? err.message : String(err);
        renderResults(false);
      }
    }, debounceMs);
  }

  function chooseItem(idx) {
    const item = items[idx];
    if (!item) {
      return;
    }
    close();
    onSelect(item);
  }

  function open() {
    if (isBlocked()) {
      return;
    }
    if (openState) {
      input.focus();
      input.select();
      return;
    }
    lastTriggerEl = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    openState = true;
    input.setAttribute("aria-expanded", "true");
    container.hidden = false;
    input.value = "";
    onOpenChange(true);
    runSearch("");
    input.focus();
  }

  function close() {
    if (!openState) {
      return;
    }
    openState = false;
    input.setAttribute("aria-expanded", "false");
    requestSeq += 1;
    if (debounceTimer !== null) {
      globalThis.clearTimeout(debounceTimer);
      debounceTimer = null;
    }
    container.hidden = true;
    onOpenChange(false);
    if (lastTriggerEl && typeof lastTriggerEl.focus === "function") {
      lastTriggerEl.focus();
    }
    lastTriggerEl = null;
  }

  function toggle() {
    if (openState) {
      close();
    } else if (!isBlocked()) {
      open();
    }
  }

  function onInput() {
    runSearch(input.value);
  }

  function onDialogKeydown(event) {
    if (event.key === "Tab") {
      event.preventDefault();
      input.focus();
    } else if (event.key === "ArrowDown") {
      event.preventDefault();
      if (items.length > 0) {
        selectedIndex = (selectedIndex + 1) % items.length;
        updateSelectionClasses();
      }
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      if (items.length > 0) {
        selectedIndex = (selectedIndex - 1 + items.length) % items.length;
        updateSelectionClasses();
      }
    } else if (event.key === "Enter") {
      event.preventDefault();
      chooseItem(selectedIndex);
    } else if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      close();
    }
  }

  function onBackdropClick(event) {
    if (event.target === container) {
      close();
    }
  }

  function onGlobalKeydown(event) {
    if (isBlocked()) {
      return;
    }
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
      event.preventDefault();
      toggle();
    } else if (openState && event.key === "Escape") {
      event.preventDefault();
      close();
    }
  }

  input.addEventListener("input", onInput);
  dialog.addEventListener("keydown", onDialogKeydown);
  container.addEventListener("click", onBackdropClick);
  document.addEventListener("keydown", onGlobalKeydown);

  return {
    open,
    close,
    toggle,
    isOpen: () => openState,
    destroy() {
      if (debounceTimer !== null) {
        globalThis.clearTimeout(debounceTimer);
      }
      input.removeEventListener("input", onInput);
      dialog.removeEventListener("keydown", onDialogKeydown);
      container.removeEventListener("click", onBackdropClick);
      document.removeEventListener("keydown", onGlobalKeydown);
    },
  };
}
