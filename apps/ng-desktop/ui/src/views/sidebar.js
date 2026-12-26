/**
 * Zone 1 (Workspace / Utility Rail) and Zone 2 (Left Navigation Sidebar).
 * Renders accordion repositories, encrypted `#` team channels, profile strip,
 * sync indicator, and live PQC / Epoch status pill strictly via DOM nodes.
 */

import { createIcon } from "../icons.js";
import { LABELS } from "../labels.js";

const DEFAULT_CHANNEL_NAMES = ["genel", "duyurular", "sistem-olaylari"];

function repoMonogram(name) {
  const cleaned = String(name ?? "NG")
    .trim()
    .replace(/[^a-zA-Z0-9]+/g, " ");
  const parts = cleaned.split(" ").filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  }
  const single = parts[0] ?? "NG";
  return single.slice(0, 2).toUpperCase();
}

function makeRailButton({
  icon = null,
  label = "",
  title = "",
  active = false,
  className = "",
  badgeCount = 0,
  onClick = null,
}) {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = ["rail-btn", className, active ? "active" : ""].filter(Boolean).join(" ");
  btn.dataset.navKey = title;
  if (title) {
    btn.title = title;
    btn.setAttribute("aria-label", title);
  }
  if (active) {
    btn.setAttribute("aria-current", "true");
  }
  if (icon) {
    btn.appendChild(createIcon(icon, { size: 18 }));
  } else {
    btn.textContent = label;
  }
  if (badgeCount > 0) {
    const badge = document.createElement("span");
    badge.className = "rail-badge";
    badge.textContent = badgeCount > 9 ? "9+" : String(badgeCount);
    btn.appendChild(badge);
  }
  if (typeof onClick === "function") {
    btn.addEventListener("click", onClick);
  }
  return btn;
}

/**
 * Render Zone 1 (`#workspace-rail`).
 *
 * @param {HTMLElement | null} container
 * @param {object} state
 * @param {object} actions
 */
export function renderWorkspaceRail(container, state, actions) {
  if (!container) {
    return;
  }

  const fragment = document.createDocumentFragment();
  const workspacesGroup = document.createElement("div");
  workspacesGroup.className = "rail-workspaces";

  workspacesGroup.appendChild(
    makeRailButton({
      icon: "shield",
      title: "Netground · Ekip sohbeti",
      className: "rail-btn--brand",
      onClick: () => actions.onNavigateMode("chat"),
    }),
  );

  for (const ws of state.workspaces) {
    const active = ws.repo_id === state.activeRepoId;
    const btn = makeRailButton({
      label: repoMonogram(ws.repo_name),
      title: ws.has_uncommitted_changes
        ? `${ws.repo_name} (yerel değişiklikler var)`
        : ws.repo_name,
      active,
      onClick: () => actions.onSelectRepo(ws.repo_id, { expand: true }),
    });
    btn.dataset.navKey = `project:${ws.repo_id}`;
    if (ws.has_uncommitted_changes) {
      const dot = document.createElement("span");
      dot.className = "rail-badge";
      dot.textContent = "!";
      dot.setAttribute("aria-hidden", "true");
      btn.appendChild(dot);
    }
    workspacesGroup.appendChild(btn);
  }

  workspacesGroup.appendChild(
    makeRailButton({
      icon: "plus",
      title: LABELS.openProject,
      className: "rail-btn--utility",
      onClick: () => actions.onOpenRepoModal(),
    }),
  );

  const spacer = document.createElement("div");
  spacer.className = "rail-spacer";

  const utilities = document.createElement("div");
  utilities.className = "rail-utilities";

  utilities.appendChild(
    makeRailButton({
      icon: "search",
      title: `${LABELS.search} (Ctrl+K)`,
      className: "rail-btn--utility",
      onClick: () => actions.onOpenPalette(),
    }),
  );

  utilities.appendChild(
    makeRailButton({
      icon: "shield-check",
      title: LABELS.security,
      className: "rail-btn--utility",
      active: state.activeMode === "security",
      onClick: () => actions.onNavigateMode("security"),
    }),
  );

  utilities.appendChild(
    makeRailButton({
      icon: "sparkles",
      title: LABELS.connectAi,
      className: "rail-btn--utility",
      active: state.activeMode === "mcp",
      badgeCount: Array.isArray(state.pendingApprovals) ? state.pendingApprovals.length : 0,
      onClick: () => actions.onNavigateMode("mcp"),
    }),
  );

  utilities.appendChild(
    makeRailButton({
      icon: "settings",
      title: LABELS.settings,
      className: "rail-btn--utility",
      active: state.activeMode === "settings",
      onClick: () => actions.onNavigateMode("settings"),
    }),
  );

  fragment.append(workspacesGroup, spacer, utilities);
  replaceNavigation(container, fragment);
}

function makeNavItem({ icon, label, active = false, badge = null, onClick }) {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = active ? "nav-item active" : "nav-item";
  if (active) {
    btn.setAttribute("aria-current", "page");
  }
  btn.appendChild(createIcon(icon, { size: 15 }));

  btn.dataset.navKey = label;
  const text = document.createElement("span");
  text.className = "nav-item-label";
  text.textContent = label;
  btn.appendChild(text);

  if (badge !== null && badge !== undefined && badge !== "") {
    const pill = document.createElement("span");
    pill.className = "nav-badge";
    pill.textContent = String(badge);
    btn.appendChild(pill);
  }

  btn.addEventListener("click", onClick);
  return btn;
}

/**
 * Render Zone 2 (`#nav-sidebar`).
 *
 * @param {HTMLElement | null} container
 * @param {object} state
 * @param {object} actions
 */
export function renderSidebar(container, state, actions) {
  if (!container) {
    return;
  }

  const header = document.createElement("div");
  header.className = "sidebar-header";

  const brand = document.createElement("div");
  brand.className = "brand-title";
  brand.appendChild(createIcon("shield", { size: 16, className: "text-green" }));
  const brandText = document.createElement("span");
  brandText.textContent = "Netground";
  brand.appendChild(brandText);

  const addBtn = document.createElement("button");
  addBtn.type = "button";
  addBtn.dataset.navKey = "add-project";
  addBtn.className = "btn btn-ghost btn-icon";
  addBtn.setAttribute("aria-label", LABELS.openProject);
  addBtn.title = LABELS.openProject;
  addBtn.appendChild(createIcon("plus", { size: 15 }));
  addBtn.addEventListener("click", () => actions.onOpenRepoModal());

  header.append(brand, addBtn);

  const scroll = document.createElement("div");
  scroll.className = "sidebar-scroll";

  // Section 1: Repolar (Accordion)
  const reposSection = document.createElement("div");
  reposSection.className = "sidebar-section";

  const reposHeader = document.createElement("div");
  reposHeader.className = "sidebar-section-header";
  const reposTitle = document.createElement("span");
  reposTitle.className = "sidebar-section-title";
  reposTitle.textContent = LABELS.projects;
  const reposCount = document.createElement("span");
  reposCount.className = "nav-badge";
  reposCount.textContent = String(state.workspaces.length);
  reposHeader.append(reposTitle, reposCount);
  reposSection.appendChild(reposHeader);

  if (state.workspaces.length === 0) {
    const empty = document.createElement("div");
    empty.className = "text-xs text-muted";
    empty.textContent = "Henüz proje eklenmedi.";
    reposSection.appendChild(empty);
  }

  for (const ws of state.workspaces) {
    const isActiveRepo = ws.repo_id === state.activeRepoId;
    const isExpanded = isActiveRepo && state.expandedRepoIds.includes(ws.repo_id);

    const acc = document.createElement("div");
    acc.className = "repo-accordion";

    const trigger = document.createElement("button");
    trigger.type = "button";
    trigger.dataset.navKey = `project:${ws.repo_id}`;
    trigger.className = isActiveRepo
      ? "repo-accordion-trigger active"
      : "repo-accordion-trigger";
    trigger.setAttribute("aria-expanded", isExpanded ? "true" : "false");
    trigger.appendChild(
      createIcon(isExpanded ? "chevron-down" : "chevron-right", { size: 14 }),
    );
    trigger.appendChild(createIcon(isExpanded ? "folder-open" : "folder", { size: 14 }));

    const nameEl = document.createElement("span");
    nameEl.className = "repo-accordion-name";
    nameEl.textContent = ws.repo_name;
    trigger.appendChild(nameEl);

    if (ws.has_uncommitted_changes) {
      const dot = document.createElement("span");
      dot.className = "dirty-dot";
      dot.title = "İmzalanmamış yerel değişiklikler";
      trigger.appendChild(dot);
    }

    trigger.addEventListener("click", () => {
      if (isActiveRepo) {
        actions.onToggleRepoExpanded(ws.repo_id);
      } else {
        actions.onSelectRepo(ws.repo_id, { expand: true });
      }
    });

    acc.appendChild(trigger);

    if (isExpanded) {
      const panel = document.createElement("div");
      panel.className = "repo-accordion-panel";

      const items = [
        {
          icon: "code",
          label: LABELS.files,
          active:
            isActiveRepo && state.activeMode === "code" && state.activeCodeTab === "files",
          onClick: () => actions.onSelectRepoSubItem(ws.repo_id, "code", "files"),
        },
        {
          icon: "git-commit",
          label: LABELS.history,
          active:
            isActiveRepo && state.activeMode === "code" && state.activeCodeTab === "commits",
          onClick: () => actions.onSelectRepoSubItem(ws.repo_id, "code", "commits"),
        },
        {
          icon: "git-compare",
          label: LABELS.changes,
          active:
            isActiveRepo && state.activeMode === "code" && state.activeCodeTab === "diff",
          onClick: () => actions.onSelectRepoSubItem(ws.repo_id, "code", "diff"),
        },
        {
          icon: "message-square",
          label: LABELS.chat,
          active: isActiveRepo && state.activeMode === "chat",
          onClick: () => actions.onSelectRepoSubItem(ws.repo_id, "chat"),
        },
        {
          icon: "archive",
          label: LABELS.backup,
          active: isActiveRepo && state.activeMode === "vault",
          onClick: () => actions.onSelectRepoSubItem(ws.repo_id, "vault"),
        },
        {
          icon: "clock",
          label: LABELS.recovery,
          active: isActiveRepo && state.activeMode === "time-machine",
          onClick: () => actions.onSelectRepoSubItem(ws.repo_id, "time-machine"),
        },
        {
          icon: "server",
          label: LABELS.invite,
          active: isActiveRepo && state.activeMode === "p2p",
          onClick: () => actions.onSelectRepoSubItem(ws.repo_id, "p2p"),
        },
      ];

      for (const item of items) {
        const button = makeNavItem(item);
        button.dataset.navKey = `project:${ws.repo_id}:${item.label}`;
        panel.appendChild(button);
      }
      acc.appendChild(panel);
    }

    reposSection.appendChild(acc);
  }

  scroll.appendChild(reposSection);

  // Section 2: Encrypted Team Channels (#)
  const activeRepo = state.workspaces.find((ws) => ws.repo_id === state.activeRepoId) ?? null;
  if (activeRepo) {
    const channelsSection = document.createElement("div");
    channelsSection.className = "sidebar-section";

    const chHeader = document.createElement("div");
    chHeader.className = "sidebar-section-header";
    const chTitle = document.createElement("span");
    chTitle.className = "sidebar-section-title";
    chTitle.textContent = "Ekip Kanalları";
    const chLock = createIcon("lock", { size: 12, className: "text-muted" });
    chHeader.append(chTitle, chLock);
    channelsSection.appendChild(chHeader);

    const channelList =
      state.channels.length > 0
        ? state.channels
        : (activeRepo.channels?.length > 0 ? activeRepo.channels : DEFAULT_CHANNEL_NAMES).map(
            (name) => ({ name, message_count: 0, is_default: true }),
          );

    for (const ch of channelList) {
      channelsSection.appendChild(
        makeNavItem({
          icon: "hash",
          label: ch.name,
          active: state.activeMode === "chat" && state.activeChannel === ch.name,
          onClick: () => actions.onSelectChannel(ch.name),
        }),
      );
    }

    scroll.appendChild(channelsSection);
  }

  // Footer: Profile, Sync status & active PQC / Epoch pill
  const footer = document.createElement("div");
  footer.className = "sidebar-footer";

  const profileRow = document.createElement("div");
  profileRow.className = "profile-row";

  const avatar = document.createElement("div");
  avatar.className = "profile-avatar";
  avatar.appendChild(createIcon("user", { size: 15 }));

  const meta = document.createElement("div");
  meta.className = "profile-meta";

  const name = document.createElement("div");
  name.className = "profile-name";
  name.textContent = state.identity
    ? state.profileName || "Bu cihazdaki profil"
    : "Profil kurulmadı";

  const sub = document.createElement("div");
  sub.className = "profile-sub";
  const dot = document.createElement("span");
  if (state.lastError) {
    dot.className = "sync-dot sync-dot--error";
  } else {
    dot.className = "sync-dot sync-dot--offline";
  }
  const syncText = document.createElement("span");
  syncText.className = "truncate";
  syncText.textContent = state.syncing ? "Eşitleniyor..." : state.syncLabel || "Hazır";
  sub.append(dot, syncText);

  meta.append(name, sub);
  profileRow.append(avatar, meta);

  footer.append(profileRow);
  replaceNavigation(container, header, scroll, footer);
}

function replaceNavigation(container, ...children) {
  const focused = document.activeElement;
  const focusKey = container.contains(focused) ? focused.dataset.navKey : null;
  const scrollTop = (container.querySelector(".sidebar-scroll") ?? container).scrollTop;
  container.replaceChildren(...children);
  (container.querySelector(".sidebar-scroll") ?? container).scrollTop = scrollTop;
  if (focusKey) {
    const replacement = [...container.querySelectorAll("[data-nav-key]")]
      .find((button) => button.dataset.navKey === focusKey);
    replacement?.focus({ preventScroll: true });
  }
}
