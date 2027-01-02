/**
 * Device-local Netground preferences (favorites, notification rules, sound, custom shortcuts).
 * Stored strictly inside `localStorage` with zero network or protocol side effects.
 */

const PREFIX = "netground.prefs.v1";

export const RESERVED_SHORTCUTS = Object.freeze([
  "Ctrl+K",
  "Ctrl+F",
  "Escape",
  "Shift+F10",
]);

export const DEFAULT_SHORTCUTS = Object.freeze({
  toggle_inspector: "Ctrl+B",
  open_settings: "Ctrl+,",
  focus_composer: "Ctrl+J",
});

function readJson(key, fallback) {
  try {
    const raw = globalThis.localStorage?.getItem(key);
    return raw ? JSON.parse(raw) : fallback;
  } catch {
    return fallback;
  }
}

function writeJson(key, value) {
  try {
    globalThis.localStorage?.setItem(key, JSON.stringify(value));
  } catch {
    // Ignore storage quota/unavailable errors in private previews.
  }
}

function favKey(userHash, repoId) {
  return `${PREFIX}.fav.${userHash || "local"}.${repoId || "none"}`;
}

function notifyKey(userHash, repoId, channelId) {
  return `${PREFIX}.notify.${userHash || "local"}.${repoId || "none"}.${channelId || "genel"}`;
}

function soundKey(userHash) {
  return `${PREFIX}.sound.${userHash || "local"}`;
}

function shortcutsKey(userHash) {
  return `${PREFIX}.shortcuts.${userHash || "local"}`;
}

export function getFavoriteChannels(userHash, repoId) {
  const list = readJson(favKey(userHash, repoId), []);
  return Array.isArray(list) ? list.filter(v => typeof v === "string" && v.length > 0) : [];
}

export function toggleFavoriteChannel(userHash, repoId, channelId) {
  const current = getFavoriteChannels(userHash, repoId);
  const next = current.includes(channelId)
    ? current.filter(id => id !== channelId)
    : [...current, channelId];
  writeJson(favKey(userHash, repoId), next);
  return next;
}

export function getChannelNotificationRule(userHash, repoId, channelId) {
  const rule = readJson(notifyKey(userHash, repoId, channelId), "all");
  return ["all", "mentions", "muted"].includes(rule) ? rule : "all";
}

export function setChannelNotificationRule(userHash, repoId, channelId, rule) {
  const normalized = ["all", "mentions", "muted"].includes(rule) ? rule : "all";
  writeJson(notifyKey(userHash, repoId, channelId), normalized);
  return normalized;
}

export function getSoundEnabled(userHash) {
  return Boolean(readJson(soundKey(userHash), false));
}

export function setSoundEnabled(userHash, enabled) {
  const value = Boolean(enabled);
  writeJson(soundKey(userHash), value);
  return value;
}

export function normalizeShortcutCombo(raw) {
  const parts = String(raw || "")
    .split("+")
    .map(p => p.trim())
    .filter(Boolean);
  if (!parts.length) return "";
  const mods = [];
  let key = "";
  for (const part of parts) {
    const low = part.toLowerCase();
    if (low === "ctrl" || low === "control" || low === "cmd" || low === "meta") {
      if (!mods.includes("Ctrl")) mods.push("Ctrl");
    } else if (low === "alt" || low === "option") {
      if (!mods.includes("Alt")) mods.push("Alt");
    } else if (low === "shift") {
      if (!mods.includes("Shift")) mods.push("Shift");
    } else {
      key = part.length === 1 ? part.toUpperCase() : part[0].toUpperCase() + part.slice(1).toLowerCase();
    }
  }
  if (!key) return "";
  if (key === "Esc") key = "Escape";
  return [...mods, key].join("+");
}

export function getShortcuts(userHash) {
  const stored = readJson(shortcutsKey(userHash), {});
  const merged = { ...DEFAULT_SHORTCUTS };
  if (stored && typeof stored === "object") {
    for (const action of Object.keys(DEFAULT_SHORTCUTS)) {
      const normalized = normalizeShortcutCombo(stored[action]);
      if (normalized) merged[action] = normalized;
    }
  }
  return merged;
}

export function validateShortcut(action, rawCombo, currentShortcuts) {
  const normalized = normalizeShortcutCombo(rawCombo);
  if (!normalized) {
    return { ok: false, reason: "invalid" };
  }
  if (RESERVED_SHORTCUTS.some(r => r.toLowerCase() === normalized.toLowerCase())) {
    return { ok: false, reason: "reserved" };
  }
  const parts = normalized.split("+");
  const key = parts.at(-1);
  const isFunctionKey = /^F(?:[1-9]|1[0-2])$/i.test(key);
  if (!isFunctionKey && parts.length < 2) {
    return { ok: false, reason: "invalid" };
  }
  for (const [otherAction, otherCombo] of Object.entries(currentShortcuts || {})) {
    if (otherAction !== action && otherCombo.toLowerCase() === normalized.toLowerCase()) {
      return { ok: false, reason: "duplicate" };
    }
  }
  return { ok: true, combo: normalized };
}

export function setShortcut(userHash, action, rawCombo) {
  if (!Object.prototype.hasOwnProperty.call(DEFAULT_SHORTCUTS, action)) {
    return { ok: false, reason: "invalid" };
  }
  const current = getShortcuts(userHash);
  const check = validateShortcut(action, rawCombo, current);
  if (!check.ok) return check;
  const next = { ...current, [action]: check.combo };
  writeJson(shortcutsKey(userHash), next);
  return { ok: true, combo: check.combo, shortcuts: next };
}

export function matchesShortcutEvent(event, combo) {
  const normalized = normalizeShortcutCombo(combo);
  if (!normalized) return false;
  const parts = normalized.split("+");
  const key = parts.at(-1);
  const wantCtrl = parts.includes("Ctrl");
  const wantAlt = parts.includes("Alt");
  const wantShift = parts.includes("Shift");
  if (Boolean(event.ctrlKey || event.metaKey) !== wantCtrl) return false;
  if (Boolean(event.altKey) !== wantAlt) return false;
  if (Boolean(event.shiftKey) !== wantShift) return false;
  const evKey = event.key.length === 1 ? event.key.toUpperCase() : event.key;
  return evKey.toLowerCase() === key.toLowerCase();
}
