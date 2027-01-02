import { t } from "../i18n.js";
import { identity, avatar } from "../identity.js";
/**
 * Zone 1 (Workspace / Utility Rail) and Zone 2 (Left Navigation Sidebar).
 * Renders project navigation, encrypted `#` team channels, profile strip,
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
      title: "Netground · " + t("Projeler"),
      className: "rail-btn--brand",
      onClick: () => actions.onHome(),
    }),
  );

  for (const ws of state.workspaces) {
    const active = ws.repo_id === state.activeRepoId;
    const btn = makeRailButton({
      label: repoMonogram(ws.repo_name),
      title: ws.has_uncommitted_changes
        ? t("{repo} (yerel değişiklikler var)", {repo: ws.repo_name})
        : ws.repo_name,
      active,
      onClick: () => actions.onSelectRepo(ws.repo_id, { expand: true }),
    });
    btn.dataset.navKey = `project:${ws.repo_id}`;
    btn.setAttribute("aria-haspopup", "dialog");
    btn.addEventListener("contextmenu", event => {
      event.preventDefault();
      btn.focus();
      actions.onHome(ws.repo_id);
    });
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
export function canManageChatChannels(state) {
  const role = state.members.find(member => member.is_self)?.role;
  return role === "Admin" || role === "Moderator";
}

const collapsedArchives = new Set();

export function renderSidebar(container, state, actions) {
  if (!container) {
    return;
  }

  const repo = state.workspaces.find(ws => ws.repo_id === state.activeRepoId);
  const header = document.createElement("div");
  header.className = "sidebar-header";
  const project = makeNavItem({
    label: repo?.repo_name || "Netground", icon: repo ? "layers" : "shield",
    onClick: () => repo ? actions.onSettings(state.lastProjectSettings || "general") : actions.onHome(),
  });
  project.title = repo ? t("Proje ayarları") : LABELS.projects;
  project.append(createIcon("chevron-right", { size: 16 }));
  header.append(project);
  const scroll = document.createElement("div");
  scroll.className = "sidebar-scroll";
  function group(title, expandable = false) {
    const section = document.createElement("section");
    section.className = "sidebar-section";
    const h = document.createElement("h2");
    h.className = "sidebar-section-title";
    section.append(h);
    scroll.append(section);
    let list = section;
    if (expandable) {
      const toggle = document.createElement("button");
      toggle.className = "archive-toggle";
      toggle.type = "button";
      toggle.dataset.navKey = "archive-toggle";
      list = document.createElement("div");
      const update = () => {
        list.hidden = collapsedArchives.has(repo.repo_id);
        toggle.setAttribute("aria-expanded", String(!list.hidden));
        toggle.replaceChildren(createIcon(list.hidden ? "chevron-right" : "chevron-down", { size: 15 }), title);
      };
      toggle.addEventListener("click", () => {
        if (list.hidden) collapsedArchives.delete(repo.repo_id);
        else collapsedArchives.add(repo.repo_id);
        update();
      });
      update();
      h.append(toggle);
      section.append(list);
    } else h.textContent = title;
    return (icon, label, onClick, active, badge) => {
      const button = makeNavItem({ icon, label, onClick, active, badge });
      list.append(button);
      return button;
    };
  }
  if (repo) {
    const channels = state.channels.length ? state.channels :
      (repo.channels?.length ? repo.channels : DEFAULT_CHANNEL_NAMES).map(name => ({ name }));
    function channelLink(targetGroup, ch) {
      const id = ch.id ?? ch.name;
      const icon = ch.archived ? "archive" : ch.is_private ? "lock" : "hash";
      const button = targetGroup(icon, ch.name, () => actions.onSelectChannel(id),
        state.activeMode === "chat" && state.activeChannel === id,
        ch.resume?.draft ? t("Taslak") : !ch.resume?.muted && ch.unread ? String(ch.unread) : null);
      const row = document.createElement("div");
      row.className = "channel-link";
      button.dataset.navKey = "channel:" + id;
      button.title = ch.name;
      const more = document.createElement("button");
      more.type = "button";
      more.className = "channel-more";
      more.textContent = "⋯";
      more.dataset.navKey = "channel-menu:" + id;
      more.title = t("Kanal işlemleri") + " · " + ch.name;
      more.setAttribute("aria-label", more.title);
      more.setAttribute("aria-haspopup", "dialog");
      const open = event => {
        event.preventDefault();
        event.currentTarget.focus();
        actions.onChannelMenu(repo.repo_id, id);
      };
      more.addEventListener("click", open);
      button.addEventListener("contextmenu", open);
      button.addEventListener("keydown", event => {
        if (event.key === "ContextMenu" || (event.shiftKey && event.key === "F10")) open(event);
      });
      button.replaceWith(row);
      row.append(button, more);
    }
    const favIds = Array.isArray(state.favoriteChannels) ? state.favoriteChannels : [];
    const favorites = favIds
      .map(fid => channels.find(ch => (ch.id ?? ch.name) === fid && !ch.archived))
      .filter(Boolean);
    if (favorites.length) {
      const favGroup = group(t("Favori kanallar"));
      for (const ch of favorites) channelLink(favGroup, ch);
    }
    const team = group(t("Sohbet ve ekip"));
    const categories = new Map();
    for (const ch of channels.filter(ch => !ch.archived)) {
      const category = ch.details?.category;
      if (!category) channelLink(team, ch);
      else {
        if (!categories.has(category)) categories.set(category, group(category));
        channelLink(categories.get(category), ch);
      }
    }
    if (canManageChatChannels(state)) team("plus", t("Kanal ekle"), () => actions.onOpenChannelEditor());
    if (state.members.some(m => m.is_self && m.role === "Admin")) {
      const privBtn = team("lock", t("Özel kanal"), actions.onOpenPrivateChannelCreator);
      privBtn.dataset.navKey = "new-private-channel";
      team("user-plus", LABELS.invite, actions.onOpenMemberAdmission);
    }
    const archived = channels.filter(ch => ch.archived);
    if (archived.length) {
      const archive = group(t("Arşivlenen kanallar"), true);
      for (const ch of archived) channelLink(archive, ch);
    }
    const work = group(t("Çalışma alanı"));
    for (const [tab, icon, title] of [
      ["files", "folder", LABELS.files], ["diff", "git-compare", LABELS.changes],
      ["commits", "history", LABELS.history],
    ]) {
      work(icon, title, () => actions.onSelectRepoSubItem(repo.repo_id, "code", tab),
        state.activeMode === "code" && state.activeCodeTab === tab,
        tab === "diff" && repo.has_uncommitted_changes ? "•" : null);
    }
    work("message-square", t("İncelemeler"), actions.onOpenReviews, false);
    work("check-circle", t("Ekip işleri"), actions.onOpenWork, false);
    const manage = group(t("Proje yönetimi"));
    manage("server", t("Bağlantılar"), () => actions.onNavigateMode("p2p"), state.activeMode === "p2p");
    manage("archive", LABELS.backup, () => actions.onNavigateMode("vault"), state.activeMode === "vault");
    manage("settings", t("Proje ayarları"), () => actions.onSettings(state.lastProjectSettings || "general"));
  } else if (state.identity) {
    group(t("Projeler"))("plus", LABELS.openProject, actions.onOpenRepoModal);
  }
  const footer = document.createElement("div");
  footer.className = "sidebar-footer";
  if (state.identity) {
    const self = state.members.find(m => m.is_self);
    const person = identity(self || { is_self: true }, state);
    const profile = makeNavItem({
      icon: "user", label: person.name,
      onClick: () => actions.onSettings("profile"),
    });
    const selfAvatar = state.memberAvatars?.find(a => a.user_pubkey_hash === self?.user_pubkey_hash)?.data_url || null;
    profile.firstChild.replaceWith(avatar(person, selfAvatar));
    profile.title = t("Profilimi düzenle");
    profile.setAttribute("aria-label", profile.title);
    footer.append(profile);
  }
  footer.append(makeNavItem({ icon: "settings", label: LABELS.settings,
    onClick: () => actions.onNavigateMode("settings") }));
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
