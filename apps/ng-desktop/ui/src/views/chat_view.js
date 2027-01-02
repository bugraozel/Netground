import { t } from "../i18n.js";
import { isDisplayHint, identity } from "../identity.js";
import { LABELS } from "../labels.js";
/**
 * Zone 3 Chat & Feed Mode (Discord-style E2EE Hybrid):
 * Renders encrypted `#` channels, `"knk güncelledim"` CommitPing cards,
 * ReviewComment cards bridging back to Code Mode, inline `#a1b2c3` commit cards
 * that open a Split-View Diff pane beside the chat without losing scroll position,
 * and a 1-click "Fetchle & İncele" button.
 */

import { createIcon } from "../icons.js";
import { createVerificationBadge, formatUnixTime } from "../security_popover.js";
import { renderCodeText } from "../syntax.js";
import { renderDiffElement } from "./code_view.js";

import { canManageChatChannels } from "./sidebar.js";

const channelScrollMemory = new Map();
const resumeMemory = new Map();
function currentUser(state) {
  return state.identity?.pubkey_hash || state.members.find(m => m.is_self)?.user_pubkey_hash;
}
export function chatDndKey(state) {
  return "netground.chat.dnd." + currentUser(state);
}
const channelDraftMemory = new Map();
const replyMemory = new Map();
const attachmentPreviewCache = new Map();

function formatBytes(bytes) {
  const n = Number(bytes || 0);
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

function buildAttachmentList(attachments, repoId, actions) {
  const wrap = document.createElement("div");
  wrap.className = "chat-attachments";
  for (const att of attachments) {
    const card = document.createElement("div");
    card.className = att.previewable
      ? "chat-attachment-card chat-attachment-card--image"
      : "chat-attachment-card";
    card.dataset.attachmentId = att.attachment_id;
    card.dataset.previewable = String(Boolean(att.previewable));

    const meta = document.createElement("div");
    meta.className = "chat-attachment-meta";
    const icon = createIcon(att.previewable ? "shield-check" : "file-text", { size: 15 });
    const nameEl = document.createElement("span");
    nameEl.className = "chat-attachment-name";
    nameEl.textContent = att.display_name;
    const infoEl = document.createElement("span");
    infoEl.className = "text-xs text-muted mono";
    infoEl.textContent = `${formatBytes(att.byte_len)} · ${att.mime}`;
    meta.append(icon, nameEl, infoEl);

    const saveBtn = document.createElement("button");
    saveBtn.type = "button";
    saveBtn.className = "btn btn-sm";
    saveBtn.dataset.action = "save-attachment";
    saveBtn.append(createIcon("download", { size: 13 }), t("Kaydet"));
    saveBtn.addEventListener("click", async () => {
      saveBtn.disabled = true;
      try {
        await actions.onSaveAttachment?.(repoId, att.attachment_id);
      } finally {
        saveBtn.disabled = false;
      }
    });

    const head = document.createElement("div");
    head.className = "chat-attachment-head";
    head.append(meta, saveBtn);
    card.append(head);

    if (att.previewable) {
      const previewSlot = document.createElement("div");
      previewSlot.className = "chat-attachment-preview";
      const cacheKey = `${repoId}:${att.attachment_id}`;
      const renderPreview = view => {
        previewSlot.replaceChildren();
        if (
          view?.previewable &&
          typeof view.data_url === "string" &&
          view.data_url.startsWith("data:image/")
        ) {
          const img = document.createElement("img");
          img.className = "chat-attachment-img";
          img.alt = att.display_name;
          img.src = view.data_url;
          previewSlot.append(img);
        } else {
          const hint = document.createElement("span");
          hint.className = "text-xs text-muted";
          hint.textContent = t("Önizleme güvenlik nedeniyle kapalı");
          previewSlot.append(hint);
        }
      };
      if (attachmentPreviewCache.has(cacheKey)) {
        renderPreview(attachmentPreviewCache.get(cacheKey));
      } else if (actions.onLoadAttachmentPreview) {
        const loading = document.createElement("span");
        loading.className = "text-xs text-muted";
        loading.textContent = t("Önizleme yükleniyor…");
        previewSlot.append(loading);
        actions
          .onLoadAttachmentPreview(repoId, att.attachment_id)
          .then(view => {
            if (view) attachmentPreviewCache.set(cacheKey, view);
            if (previewSlot.isConnected) renderPreview(view);
          })
          .catch(() => {
            if (previewSlot.isConnected) {
              previewSlot.replaceChildren();
              const err = document.createElement("span");
              err.className = "text-xs text-muted";
              err.textContent = t("Önizleme yüklenemedi.");
              previewSlot.append(err);
            }
          });
      }
      card.append(previewSlot);
    } else {
      const note = document.createElement("span");
      note.className = "text-xs text-muted";
      note.textContent = t("Önizleme güvenlik nedeniyle kapalı");
      card.append(note);
    }

    wrap.append(card);
  }
  return wrap;
}

function chatButton(label, click) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "btn btn-ghost btn-sm";
  button.textContent = label;
  button.addEventListener("click", click);
  return button;
}

function messageMarks(msg, chat) {
  const bar = document.createElement("div");
  bar.className = "chat-marks";
  const marks = msg.marks;
  function action(label, kind, active) {
    const button = chatButton(label, async () => {
      button.disabled = true;
      try { await chat.mark(msg.message_id, kind, !active); }
      finally { button.disabled = !chat.writable; }
    });
    button.disabled = !chat.writable;
    button.setAttribute("aria-pressed", String(active));
    return button;
  }
  // Signed event tokens stay independent of the localized control names.
  const options = [
    ["\u{1f44d}", "like", t("Beğen")],
    ["\u2764\ufe0f", "heart", t("Sevdim")],
    ["\u{1f389}", "celebrate", t("Kutla")],
    ["\u{1f440}", "eye", t("İnceliyorum")],
  ];
  function reaction([kind, icon, label], count) {
    const button = action("", kind, !!marks?.mine?.includes(kind));
    button.title = label;
    button.setAttribute("aria-label", count ? label + " " + count : label);
    button.append(createIcon(icon, { size: 16 }));
    if (count) button.append(String(count));
    return button;
  }
  for (const option of options) {
    const count = marks?.reactions?.[option[0]];
    if (count) bar.append(reaction(option, count));
  }
  if (chat.writable) {
    const picker = document.createElement("details");
    picker.className = "chat-picker";
    const toggle = document.createElement("summary");
    toggle.textContent = t("Tepki ekle");
    picker.append(toggle);
    for (const option of options) picker.append(reaction(option));
    bar.append(picker);
    if (msg.can_moderate) {
      bar.append(action(marks?.pinned ? t("Sabitlemeyi kaldır") : t("Mesajı sabitle"), "pin", !!marks?.pinned));
    }
  }
  return bar;
}

function excerpt(source) {
  return source ? [source.author_hint, source.message.slice(0, 120)].filter(Boolean).join(" · ")
    : t("Kaynak mesaj kullanılamıyor.");
}
const channelOidMemory = new Map();
let splitPaneUseColumns = false;

function appendInlineHashText(targetEl, text, inlineCommitRefs, onOpenSplitDiff) {
  const raw = String(text ?? "");
  const lookup = new Map();
  for (const ref of inlineCommitRefs ?? []) {
    if (ref?.short_oid) {
      lookup.set(String(ref.short_oid).toLowerCase(), ref);
    }
    if (ref?.oid) {
      const full = String(ref.oid).toLowerCase();
      lookup.set(full, ref);
      lookup.set(full.slice(0, 6), ref);
      lookup.set(full.slice(0, 7), ref);
      lookup.set(full.slice(0, 8), ref);
    }
  }

  const hashRegex = /#([0-9a-fA-F]{6,40})\b/g;
  let lastIndex = 0;
  let match = hashRegex.exec(raw);

  while (match !== null) {
    if (match.index > lastIndex) {
      targetEl.appendChild(document.createTextNode(raw.slice(lastIndex, match.index)));
    }
    const token = match[0];
    const hex = match[1].toLowerCase();
    let matchedRef = lookup.get(hex) ?? null;
    if (!matchedRef) {
      for (const ref of inlineCommitRefs ?? []) {
        if (String(ref?.oid ?? "").toLowerCase().startsWith(hex)) {
          matchedRef = ref;
          break;
        }
      }
    }

    if (matchedRef) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "inline-hash-link";
      btn.title = t("{summary} — Diff panelini yanında aç", {summary: matchedRef.message_summary});
      btn.textContent = token;
      btn.addEventListener("click", () => onOpenSplitDiff(matchedRef.oid));
      targetEl.appendChild(btn);
    } else {
      targetEl.appendChild(document.createTextNode(token));
    }

    lastIndex = hashRegex.lastIndex;
    match = hashRegex.exec(raw);
  }

  if (lastIndex < raw.length) {
    targetEl.appendChild(document.createTextNode(raw.slice(lastIndex)));
  }
}

function isLangChar(code) {
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 95 ||
    code === 45
  );
}

function appendRichMessageContent(targetEl, messageText, inlineCommitRefs, onOpenSplitDiff) {
  const source = String(messageText ?? "");
  const fence = "```";
  let plainStart = 0;
  let scan = 0;

  while (scan < source.length) {
    const openIdx = source.indexOf(fence, scan);
    if (openIdx === -1) {
      break;
    }

    let headerEnd = openIdx + fence.length;
    while (headerEnd < source.length && isLangChar(source.charCodeAt(headerEnd))) {
      headerEnd += 1;
    }

    let contentStart = -1;
    if (headerEnd < source.length && source.charCodeAt(headerEnd) === 10) {
      contentStart = headerEnd + 1;
    } else if (
      headerEnd + 1 < source.length &&
      source.charCodeAt(headerEnd) === 13 &&
      source.charCodeAt(headerEnd + 1) === 10
    ) {
      contentStart = headerEnd + 2;
    }

    if (contentStart === -1) {
      scan = openIdx + fence.length;
      continue;
    }

    const closeIdx = source.indexOf(fence, contentStart);
    if (closeIdx === -1) {
      break;
    }

    if (openIdx > plainStart) {
      const span = document.createElement("span");
      appendInlineHashText(
        span,
        source.slice(plainStart, openIdx),
        inlineCommitRefs,
        onOpenSplitDiff,
      );
      targetEl.appendChild(span);
    }

    const lang = source.slice(openIdx + fence.length, headerEnd);
    const codeBody = source.slice(contentStart, closeIdx);
    const langHint = lang ? `code.${lang}` : null;
    const pre = document.createElement("pre");
    pre.className = "chat-code-block";
    pre.appendChild(renderCodeText(codeBody, langHint));
    targetEl.appendChild(pre);

    plainStart = closeIdx + fence.length;
    scan = plainStart;
  }

  if (plainStart < source.length) {
    const tail = document.createElement("span");
    appendInlineHashText(tail, source.slice(plainStart), inlineCommitRefs, onOpenSplitDiff);
    targetEl.appendChild(tail);
  }
}

function buildCommitPreviewCard(commit, actions) {
  const card = document.createElement("div");
  card.className = "chat-commit-card";

  const top = document.createElement("div");
  top.className = "chat-commit-card-top";

  const left = document.createElement("div");
  left.className = "row-wrap";
  const hash = document.createElement("span");
  hash.className = "hash-pill";
  hash.textContent = `#${commit.short_oid || String(commit.oid ?? "").slice(0, 8)}`;
  const summary = document.createElement("span");
  summary.className = "text-sm font-semibold";
  summary.textContent = commit.message_summary || t("İmzalı Commit");
  left.append(hash, summary);

  const btns = document.createElement("div");
  btns.className = "row";

  const diffBtn = document.createElement("button");
  diffBtn.type = "button";
  diffBtn.className = "btn btn-sm";
  diffBtn.appendChild(createIcon("columns", { size: 12 }));
  const diffLbl = document.createElement("span");
  diffLbl.textContent = t("Yanında Aç");
  diffBtn.appendChild(diffLbl);
  diffBtn.addEventListener("click", () => actions.onOpenSplitDiff(commit.oid));

  const codeBtn = document.createElement("button");
  codeBtn.type = "button";
  codeBtn.className = "btn btn-sm btn-ghost";
  codeBtn.textContent = t("Koda Git");
  codeBtn.addEventListener("click", () => actions.onJumpToCommit(commit.oid));

  btns.append(diffBtn, codeBtn);
  top.append(left, btns);

  const meta = document.createElement("div");
  meta.className = "text-xs text-muted";
  const parts = [];
  if (commit.author_name) {
    parts.push(commit.author_name);
  }
  if (commit.timestamp_unix) {
    parts.push(formatUnixTime(commit.timestamp_unix));
  }
  meta.textContent = parts.join(" · ") || t("Commit önizlemesi");

  card.append(top, meta);
  return card;
}

export function buildReviewCard(msg, actions) {
  const card = document.createElement("div");
  card.className = "chat-review-card";

  const top = document.createElement("div");
  top.className = "chat-commit-card-top";

  const left = document.createElement("div");
  left.className = "row-wrap";

  const badge = document.createElement("span");
  const status = String(msg.review_status ?? "");
  if (status === "lgtm" || status === "Lgtm") {
    badge.className = "badge badge-verified";
    badge.textContent = "LGTM";
  } else if (status === "changes_requested" || status === "ChangesRequested") {
    badge.className = "badge badge-danger";
    badge.textContent = t("Değişiklik İstendi");
  } else {
    badge.className = "badge badge-info";
    badge.textContent = t("Satır Yorumu");
  }

  const fileEl = document.createElement("span");
  fileEl.className = "mono text-xs text-primary";
  const lineRange = Array.isArray(msg.line_range)
    ? `:${msg.line_range[0]}${msg.line_range[1] !== msg.line_range[0] ? `-${msg.line_range[1]}` : ""}`
    : "";
  fileEl.textContent = `${msg.file_path ?? t("dosya")}${lineRange}`;

  left.append(badge, fileEl);

  const openBtn = document.createElement("button");
  openBtn.type = "button";
  openBtn.className = "btn btn-sm";
  openBtn.appendChild(createIcon("code", { size: 12 }));
  const openLbl = document.createElement("span");
  openLbl.textContent = t("Dosyaya Git");
  openBtn.appendChild(openLbl);
  openBtn.addEventListener("click", () => {
    actions.onJumpToFileLine(msg.file_path, msg.line_range, msg.commit_oid);
  });

  top.append(left, openBtn);
  card.appendChild(top);

  if (msg.commit_oid) {
    const sub = document.createElement("div");
    sub.className = "row text-xs text-muted";
    const hashBtn = document.createElement("button");
    hashBtn.type = "button";
    hashBtn.className = "inline-hash-link";
    hashBtn.textContent = `#${String(msg.commit_oid).slice(0, 8)}`;
    hashBtn.addEventListener("click", () => actions.onOpenSplitDiff(msg.commit_oid));
    const lbl = document.createElement("span");
    lbl.textContent = t("üzerinde inceleme");
    sub.append(hashBtn, lbl);
    card.appendChild(sub);
  }

  return card;
}

function buildMessageVerificationBadge(verified) {
  const sigBadge = document.createElement("span");
  if (verified === true) {
    sigBadge.className = "badge badge-verified";
    sigBadge.title = t("İmza ve AEAD doğrulandı");
    sigBadge.appendChild(createIcon("shield-check", { size: 11 }));
    const s = document.createElement("span");
    s.textContent = t("Doğrulandı");
    sigBadge.appendChild(s);
  } else {
    sigBadge.className = "badge badge-warning";
    sigBadge.title = t("Mesaj imzası doğrulanmadı");
    sigBadge.appendChild(createIcon("shield-alert", { size: 11 }));
    const s = document.createElement("span");
    s.textContent = t("Doğrulanmadı");
    sigBadge.appendChild(s);
  }
  return sigBadge;
}

function buildMessageItem(msg, actions, state, chat) {
  const member = state.members.find(m => m.user_pubkey_hash === msg.author_pubkey_hash);
  const person = identity(member, state, msg.author_hint);
  if (msg.channel === "sistem-olaylari" && msg.kind !== "chat_note") {
    const sysCard = document.createElement("div");
    sysCard.className = "chat-system-card";
    sysCard.appendChild(createIcon("layers", { size: 14, className: "text-blue" }));

    const body = document.createElement("div");
    body.className = "stack-xs spacer";
    const head = document.createElement("div");
    head.className = "row-wrap text-xs text-muted";
    const author = document.createElement("span");
    author.className = "font-semibold text-secondary";
    author.textContent = member ? person.name : t("Sistem");
    const epoch = document.createElement("span");
    epoch.className = "epoch-pill";
    epoch.textContent = `Epoch ${msg.epoch}`;
    const time = document.createElement("span");
    time.className = "mono";
    time.textContent = formatUnixTime(msg.created_at_unix);
    head.append(author, epoch, time, buildMessageVerificationBadge(msg.verified));

    const text = document.createElement("div");
    text.className = "chat-msg-text";
    appendRichMessageContent(text, msg.message, msg.inline_commit_refs, actions.onOpenSplitDiff);
    body.append(head, text);
    sysCard.appendChild(body);
    return sysCard;
  }

  const row = document.createElement("article");
  row.className = "chat-msg";
  if (msg.mentions?.includes(currentUser(state))) row.classList.add("is-mentioned");
  row.dataset.messageId = msg.message_id;
  row.tabIndex = -1;
  chat.rows.set(msg.message_id, row);

  const avatar = document.createElement("div");
  avatar.className = "chat-msg-avatar";
  const avatarUrl = state.memberAvatars?.find(a => a.user_pubkey_hash === msg.author_pubkey_hash)?.data_url || null;
  if (avatarUrl && avatarUrl.startsWith("data:image/")) {
    const img = document.createElement("img");
    img.className = "person-avatar-img";
    img.alt = "";
    img.src = avatarUrl;
    avatar.append(img);
  } else {
    avatar.textContent = person.initials;
  }

  const body = document.createElement("div");
  body.className = "chat-msg-body";

  const meta = document.createElement("div");
  meta.className = "chat-msg-meta";

  const author = document.createElement("span");
  author.className = "chat-msg-author";
  author.textContent = person.name;

  const handle = document.createElement("span");
  handle.className = "text-secondary";
  handle.textContent = person.handle;
  const time = document.createElement("span");
  time.className = "chat-msg-time";
  time.textContent = formatUnixTime(msg.created_at_unix);

  const sigBadge = buildMessageVerificationBadge(msg.verified);

  meta.append(author);
  if (!member?.confirmed_profile && isDisplayHint(msg.author_hint)) {
    const pending = document.createElement("span");
    pending.className = "text-xs text-muted";
    pending.textContent = t("Ad onaylanmadı");
    meta.append(pending);
  }
  if (person.handle) meta.append(handle);
  meta.append(time, sigBadge);

  if (msg.kind === "commit_ping") {
    const pingTag = document.createElement("span");
    pingTag.className = "badge badge-info";
    pingTag.textContent = "Commit Ping";
    meta.appendChild(pingTag);
  }

  const text = document.createElement("div");
  text.className = "chat-msg-text";
  if (msg.hidden) {
    text.textContent = t("Bu mesaj gizlendi.");
  } else if (msg.retracted) {
    text.textContent = t("Bu mesaj geri çekildi.");
  } else {
    appendRichMessageContent(text, msg.message, msg.inline_commit_refs, actions.onOpenSplitDiff);
  }
  if (msg.is_reply && !msg.hidden) {
    const source = chat.sources.get(msg.reply_to);
    if (source) {
      const jump = chatButton(excerpt(source), () => {
        const target = chat.rows.get(source.message_id);
        target?.scrollIntoView({ block: "center" });
        target?.focus({ preventScroll: true });
      });
      jump.className = "chat-reply-link";
      body.append(jump);
    } else {
      const unavailable = document.createElement("span");
      unavailable.className = "text-xs text-muted";
      unavailable.textContent = excerpt(null);
      body.append(unavailable);
    }
  }
  if (msg.generation && !msg.hidden && !msg.retracted) {
    const edited = document.createElement("span");
    edited.className = "text-xs text-muted";
    edited.textContent = t("Düzenlendi");
    meta.append(edited);
  }
  if (chat.writable && chat.sources.has(msg.message_id)) {
    meta.append(chatButton(t("Yanıtla"), () => chat.reply(msg.message_id)));
    if (msg.can_edit) meta.append(chatButton(t("Mesajı düzenle"), () => actions.onReviseMessage(msg, false)));
    if (msg.can_retract) meta.append(chatButton(t("Mesajı geri çek"), () => actions.onReviseMessage(msg, true)));
  }
  if (msg.can_moderate && !msg.retracted && actions.onSetChatMessageHidden) {
    const visibility = document.createElement("button");
    visibility.type = "button";
    visibility.className = "btn btn-ghost btn-sm";
    visibility.textContent = msg.hidden ? t("Mesajı geri aç") : t("Mesajı gizle");
    visibility.addEventListener("click", async () => {
      visibility.disabled = true;
      try {
        await actions.onSetChatMessageHidden(msg);
      } finally {
        visibility.disabled = false;
      }
    });
    meta.append(visibility);
  }

  body.append(meta, text);
  if (Array.isArray(msg.attachments) && msg.attachments.length > 0 && state.activeRepoId) {
    body.append(buildAttachmentList(msg.attachments, state.activeRepoId, actions));
  }
  if (chat.sources.has(msg.message_id)) body.append(messageMarks(msg, chat));

  if (msg.kind === "review_comment") {
    body.appendChild(buildReviewCard(msg, actions));
  }

  const renderedCommitOids = new Set();
  for (const ref of msg.inline_commit_refs ?? []) {
    if (ref?.oid) {
      renderedCommitOids.add(ref.oid);
    }
    body.appendChild(buildCommitPreviewCard(ref, actions));
  }

  if (msg.kind === "commit_ping" && msg.commit_oid && !renderedCommitOids.has(msg.commit_oid)) {
    body.appendChild(
      buildCommitPreviewCard(
        {
          oid: msg.commit_oid,
          short_oid: String(msg.commit_oid).slice(0, 8),
          message_summary: msg.message,
          author_name: person.name,
          timestamp_unix: msg.created_at_unix,
        },
        actions,
      ),
    );
  }

  row.append(avatar, body);
  return row;
}

function buildSplitDiffPane(splitDiffCommit, actions) {
  const pane = document.createElement("section");
  pane.className = "split-diff-pane";
  pane.setAttribute("aria-label", t("Yan Yana Commit Fark Paneli"));

  const header = document.createElement("div");
  header.className = "split-diff-header";

  const left = document.createElement("div");
  left.className = "row";
  const hash = document.createElement("span");
  hash.className = "hash-pill";
  hash.textContent = `#${splitDiffCommit.summary?.short_oid || String(splitDiffCommit.oid ?? "").slice(0, 8)}`;
  const title = document.createElement("span");
  title.className = "text-sm font-semibold truncate";
  title.textContent = splitDiffCommit.summary?.message_summary || t("Commit Farkı");
  left.append(hash, title);

  const right = document.createElement("div");
  right.className = "row";

  right.appendChild(
    createVerificationBadge(splitDiffCommit.proof, { compact: true, placement: "top-right" }),
  );

  const modeBtn = document.createElement("button");
  modeBtn.type = "button";
  modeBtn.className = "btn btn-sm btn-ghost";
  modeBtn.title = splitPaneUseColumns ? t("Birleşik görünüme geç") : t("Yan yana görünüme geç");
  modeBtn.setAttribute("aria-label", modeBtn.title);
  modeBtn.appendChild(createIcon("columns", { size: 13 }));
  modeBtn.addEventListener("click", () => {
    splitPaneUseColumns = !splitPaneUseColumns;
    actions.onRerender();
  });

  const codeBtn = document.createElement("button");
  codeBtn.type = "button";
  codeBtn.className = "btn btn-sm btn-ghost";
  codeBtn.textContent = t("Koda Git");
  codeBtn.addEventListener("click", () => actions.onJumpToCommit(splitDiffCommit.oid));

  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.className = "btn btn-ghost btn-icon";
  closeBtn.setAttribute("aria-label", t("Diff panelini kapat"));
  closeBtn.appendChild(createIcon("x", { size: 15 }));
  closeBtn.addEventListener("click", () => actions.onCloseSplitDiff());

  right.append(modeBtn, codeBtn, closeBtn);
  header.append(left, right);

  const body = renderDiffElement(splitDiffCommit.diff ?? "", {
    splitMode: splitPaneUseColumns,
  });

  const footer = document.createElement("div");
  footer.className = "split-diff-footer mono";
  const proof = splitDiffCommit.proof;
  const epochTxt = document.createElement("span");
  epochTxt.textContent = proof ? `Epoch ${proof.epoch}` : "Epoch —";
  const rootTxt = document.createElement("span");
  rootTxt.className = "truncate";
  rootTxt.textContent = proof?.state_root_fingerprint
    ? `root: ${proof.state_root_fingerprint}`
    : "root: —";
  const deltaTxt = document.createElement("span");
  deltaTxt.textContent = `+${Number(proof?.changed_lines_added ?? 0)} / -${Number(proof?.changed_lines_removed ?? 0)}`;
  footer.append(epochTxt, rootTxt, deltaTxt);

  pane.append(header, body, footer);
  return pane;
}

/**
 * Render Zone 3 Chat & Feed Mode (`#workspace-content`).
 *
 * @param {HTMLElement | null} container
 * @param {object} activeRepo
 * @param {object} state
 * @param {object} actions
 */
export function renderChatView(container, activeRepo, state, actions) {
  if (!container || !activeRepo) {
    return;
  }

  const channel = state.channels.find(ch => (ch.id ?? ch.name) === state.activeChannel);
  const displayName = channel?.name ?? state.activeChannel;
  const selfId = currentUser(state);
  const scrollKey = `${selfId}:${activeRepo.repo_id}:${state.activeChannel}`;
  if (channel && selfId && !resumeMemory.has(scrollKey)) {
    const initial = { ...channel.resume };
    resumeMemory.set(scrollKey, initial);
    if (initial.draft) channelDraftMemory.set(scrollKey, initial.draft);
    if (initial.oid) channelOidMemory.set(scrollKey, initial.oid);
    if (initial.reply_to) replyMemory.set(scrollKey, initial.reply_to);
  }
  const resume = channel && resumeMemory.get(scrollKey);
  function persist() {
    if (!resume) return;
    Object.assign(resume, {
      draft: channelDraftMemory.get(scrollKey) ?? "",
      oid: channelOidMemory.get(scrollKey) ?? "",
      reply_to: replyMemory.get(scrollKey) ?? null,
    });
    void actions.onSaveConversation(scrollKey, activeRepo.repo_id, state.activeChannel, { ...resume });
  }
  const prevScrollEl = container.querySelector(".chat-messages");
  if (prevScrollEl && prevScrollEl.dataset.scrollKey) {
    const atBottom =
      prevScrollEl.scrollHeight - prevScrollEl.scrollTop - prevScrollEl.clientHeight < 28;
    channelScrollMemory.set(prevScrollEl.dataset.scrollKey, {
      top: prevScrollEl.scrollTop,
      atBottom,
      count: Number(prevScrollEl.dataset.msgCount ?? "0"),
    });
  }

  const chatPane = document.createElement("div");
  chatPane.className = "chat-container";

  const subheader = document.createElement("div");
  subheader.className = "chat-subheader";

  const leftHead = document.createElement("div");
  leftHead.className = "row";
  leftHead.appendChild(createIcon("lock", { size: 15 }));
  const countBadge = document.createElement("span");
  countBadge.className = "nav-badge";
  countBadge.textContent = t("{count} mesaj", {count: state.messages.length});
  const e2eeNote = document.createElement("span");
  e2eeNote.className = "text-xs text-muted";
  e2eeNote.textContent = channel?.is_private
    ? t("Özel kanal · Epoch {epoch}", {epoch: channel.channel_epoch ?? 0})
    : t("Şifreli sohbet");
  leftHead.append(e2eeNote, countBadge);

  const fetchBtn = document.createElement("button");
  fetchBtn.type = "button";
  fetchBtn.className = "btn btn-sm btn-success";
  fetchBtn.disabled = state.syncing;
  fetchBtn.appendChild(createIcon("download", { size: 13 }));
  const fetchLbl = document.createElement("span");
  fetchLbl.textContent = LABELS.getUpdates;
  fetchBtn.appendChild(fetchLbl);
  fetchBtn.addEventListener("click", () => actions.onFetchAndRefresh());

  const controls = document.createElement("div");
  controls.className = "row-wrap";
  if (channel?.is_private && state.members.some(m => m.is_self && m.role === "Admin")) {
    const membersBtn = document.createElement("button");
    membersBtn.type = "button";
    membersBtn.className = "btn btn-sm";
    membersBtn.dataset.action = "private-channel-members";
    membersBtn.append(createIcon("users", { size: 14 }), t("Özel kanal üyeleri"));
    membersBtn.addEventListener("click", () => actions.onOpenPrivateChannelMembers(channel));
    controls.append(membersBtn);
  } else if (channel && !channel.is_private && canManageChatChannels(state) &&
      !["genel", "sistem-olaylari"].includes(state.activeChannel)) {
    const edit = document.createElement("button");
    edit.type = "button";
    edit.className = "btn btn-sm";
    edit.append(createIcon(channel.archived ? "history" : "settings", { size: 14 }),
      channel.archived ? t("Kanalı geri aç") : t("Kanalı düzenle"));
    edit.addEventListener("click", () => actions.onOpenChannelEditor(channel));
    controls.append(edit);
  }
  function tool(icon, label, run) {
    const button = chatButton(label, run);
    button.title = label;
    button.setAttribute("aria-label", label);
    button.replaceChildren(createIcon(icon, { size: 16 }));
    controls.append(button);
    return button;
  }
  tool("search", t("Mesajlarda ara") + " (Ctrl+F)", actions.onSearchChat);
  if (resume) {
    const mute = tool("bell-off", t("Kanalı sessize al"), () => {
      resume.muted = !resume.muted;
      mute.setAttribute("aria-pressed", String(resume.muted));
      persist();
    });
    mute.dataset.chatMute = "";
    mute.setAttribute("aria-pressed", String(Boolean(resume.muted)));
  }
  if (selfId) {
    const key = chatDndKey(state);
    const dnd = tool("moon", t("Rahatsız etme"), () => {
      const quiet = localStorage.getItem(key) !== "1";
      localStorage.setItem(key, quiet ? "1" : "0");
      dnd.setAttribute("aria-pressed", String(quiet));
    });
    dnd.dataset.chatDnd = "";
    dnd.setAttribute("aria-pressed", String(localStorage.getItem(key) === "1"));
  }
  controls.append(fetchBtn);
  subheader.append(leftHead, controls);
  if (channel?.details?.topic) {
    const topic = document.createElement("div");
    topic.className = "channel-topic";
    topic.textContent = channel.details.topic;
    subheader.append(topic);
  }

  const msgList = document.createElement("div");
  msgList.className = "chat-messages";
  msgList.dataset.scrollKey = scrollKey;
  const readOnly = state.members.some(member => member.is_self && member.role === "ReadOnly");
  const privateLocked = Boolean(channel?.is_private && !channel.private_can_send);
  const chat = {
    writable: !channel?.archived && !readOnly && !privateLocked,
    sources: new Map(state.messages.filter(m => m.kind === "chat_note" && !m.hidden && !m.retracted && m.message_id)
      .map(m => [m.message_id, m])),
    rows: new Map(),
    mark(target, kind, enabled) {
      return actions.onSendChannelMessage(state.activeChannel, "", null, null,
        { repoId: activeRepo.repo_id, target, kind, enabled });
    },
    reply(id) {
      if (sending) return;
      if (id) replyMemory.set(scrollKey, id);
      else replyMemory.delete(scrollKey);
      persist();
      updateReply();
      textarea.focus();
    },
  };
  const pins = [...chat.sources.values()].filter(m => m.marks?.pinned);
  if (pins.length) {
    const panel = document.createElement("details");
    panel.className = "chat-pins";
    const summary = document.createElement("summary");
    summary.textContent = t("Sabitlenen mesajlar") + " (" + pins.length + ")";
    panel.append(summary);
    for (const pin of pins) {
      panel.append(chatButton(excerpt(pin), () => {
        panel.open = false;
        const target = chat.rows.get(pin.message_id);
        target?.scrollIntoView({ block: "center" });
        target?.focus({ preventScroll: true });
      }));
    }
    subheader.append(panel);
  }
  msgList.dataset.msgCount = String(state.messages.length);
  msgList.setAttribute("role", "log");
  msgList.setAttribute("aria-label", t("#{channel} şifreli mesaj akışı", {channel: displayName}));

  if (state.channelLoadStatus === "error") {
    const warning = document.createElement("div");
    warning.className = "status-banner status-banner--warning";
    warning.setAttribute("role", "status");
    const retry = document.createElement("button");
    retry.type = "button";
    retry.className = "btn";
    retry.textContent = t("Yeniden dene");
    retry.addEventListener("click", () => actions.onSelectChannel(state.activeChannel));
    warning.append(t("Bu kanalın mesajları yüklenemedi."), retry);
    msgList.append(warning);
    chatPane.append(subheader, msgList);
    container.replaceChildren(chatPane);
    return;
  }

  if (state.messages.length === 0 && state.channelLoadStatus !== "error") {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.appendChild(createIcon("message-square", { size: 26 }));
    const title = document.createElement("div");
    title.className = "empty-state-title";
    title.textContent = state.channelLoadStatus === "ready"
      ? t("#{channel} kanalında henüz mesaj yok", {channel: displayName})
      : t("Mesajlar yükleniyor…");
    const desc = document.createElement("div");
    desc.className = "empty-state-desc";
    desc.textContent = state.channelLoadStatus === "ready" && !channel?.archived ? t("Ekibinize bir mesaj yazın.") : "";
    empty.append(title, desc);
    msgList.appendChild(empty);
  } else {
    for (const msg of state.messages) {
      msgList.appendChild(buildMessageItem(msg, actions, state, chat));
    }
  }

  // Composer
  const composer = document.createElement("form");
  composer.className = "chat-composer";

  const textarea = document.createElement("textarea");
  textarea.className = "textarea";
  textarea.placeholder = channel?.is_private
    ? t("{channel} kanalına mesaj yaz…", {channel: displayName})
    : t("#{channel} kanalına mesaj yaz…", {channel: displayName});
  textarea.setAttribute("aria-label", t("Mesaj metni"));
  textarea.value = channelDraftMemory.get(scrollKey) ?? "";
  const suggestions = document.createElement("div");
  suggestions.className = "chat-suggestions";
  function suggest() {
    suggestions.replaceChildren();
    const end = textarea.selectionStart;
    const match = textarea.value.slice(0, end).match(/(?:^|\s)@([a-zA-Z0-9_]{0,32})$/);
    if (!match || end !== textarea.selectionEnd) return;
    for (const member of state.members) {
      const person = identity(member, state);
      if (!person.handle.startsWith("@" + match[1].toLowerCase())) continue;
      const button = chatButton(person.name + " " + person.handle, () => {
        textarea.setRangeText(person.handle + " ", end - match[1].length - 1, end, "end");
        textarea.focus();
        textarea.dispatchEvent(new Event("input", { bubbles: true }));
      });
      button.addEventListener("keydown", event => {
        if (event.key === "Escape") {
          suggestions.replaceChildren();
          textarea.focus();
          event.stopPropagation();
        }
      });
      suggestions.append(button);
      if (suggestions.childElementCount === 6) break;
    }
  }
  textarea.addEventListener("input", () => {
    suggest();
    channelDraftMemory.set(scrollKey, textarea.value);
    persist();
  });

  const bar = document.createElement("div");
  bar.className = "chat-composer-bar";

  const oidInput = document.createElement("input");
  oidInput.type = "text";
  oidInput.className = "input mono";
  oidInput.placeholder = t("Değişiklik bağlantısı veya kimliği");
  oidInput.setAttribute("aria-label", "Commit OID");
  oidInput.value = channelOidMemory.get(scrollKey) ?? "";
  oidInput.addEventListener("input", () => {
    channelOidMemory.set(scrollKey, oidInput.value);
    persist();
  });

  const pingBtn = document.createElement("button");
  pingBtn.type = "button";
  pingBtn.className = "btn btn-sm";
  pingBtn.appendChild(createIcon("git-commit", { size: 13 }));
  const pingLbl = document.createElement("span");
  pingLbl.textContent = t("Mesajla paylaş");
  pingBtn.appendChild(pingLbl);

  const sendBtn = document.createElement("button");
  sendBtn.type = "submit";
  sendBtn.className = "btn btn-sm btn-primary";
  sendBtn.appendChild(createIcon("send", { size: 13 }));
  const sendLbl = document.createElement("span");
  sendLbl.textContent = t("Gönder");
  sendBtn.appendChild(sendLbl);


  let sending = false;

  function setComposerBusy(busy) {
    sending = busy;
    sendBtn.disabled = busy;
    pingBtn.disabled = busy || replyMemory.has(scrollKey);
    textarea.disabled = busy;
    oidInput.disabled = busy;
  }

  async function doSendMessage() {
    if (sending || readOnly) {
      return;
    }
    const text = textarea.value.trim();
    if (!text) {
      return;
    }
    setComposerBusy(true);
    try {
      const target = replyMemory.get(scrollKey);
      replyMemory.delete(scrollKey);
      const ok = await actions.onSendChannelMessage(state.activeChannel, text, target);
      if (ok === false && target) replyMemory.set(scrollKey, target);
      updateReply();
      if (ok !== false) {
        if (channelDraftMemory.get(scrollKey)?.trim() === text) {
          channelDraftMemory.delete(scrollKey);
          persist();
          const visibleComposer = container.querySelector(".chat-composer textarea");
          const visibleLog = container.querySelector(".chat-messages");
          if (visibleLog?.dataset.scrollKey === scrollKey && visibleComposer?.value.trim() === text) {
            visibleComposer.value = "";
          }
        }
      }
    } finally {
      setComposerBusy(false);
    }
  }

  pingBtn.addEventListener("click", async () => {
    if (sending || readOnly) {
      return;
    }
    const text = textarea.value.trim();
    if (!text) {
      return;
    }
    setComposerBusy(true);
    try {
      const ok = await actions.onSendCommitPing(text, oidInput.value.trim() || null);
      if (ok !== false) {
        channelDraftMemory.delete(scrollKey);
        channelOidMemory.delete(scrollKey);
        persist();
        textarea.value = "";
        oidInput.value = "";
      }
    } finally {
      setComposerBusy(false);
    }
  });

  composer.addEventListener("submit", async (event) => {
    event.preventDefault();
    await doSendMessage();
  });

  textarea.addEventListener("keydown", (event) => {
    if (!event.isComposing && suggestions.childElementCount && ["ArrowDown", "Escape"].includes(event.key)) {
      event.preventDefault();
      event.stopPropagation();
      if (event.key === "ArrowDown") suggestions.firstChild.focus();
      else suggestions.replaceChildren();
      return;
    }
    if (event.key === "Escape" && !event.isComposing && replyMemory.has(scrollKey)) {
      event.preventDefault();
      event.stopPropagation();
      chat.reply(null);
    } else if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
      event.preventDefault();
      if (!sending) {
        doSendMessage();
      }
    }
  });

  const share = document.createElement("details");
  const summary = document.createElement("summary");
  summary.textContent = t("Değişiklik paylaş");
  share.open = Boolean(oidInput.value);
  share.hidden = Boolean(channel?.is_private);
  const fields = document.createElement("div");
  fields.className = "row-wrap";
  fields.append(oidInput, pingBtn);
  oidInput.addEventListener("keydown", event => {
    if (event.key === "Enter") {
      event.preventDefault();
      pingBtn.click();
    }
  });
  const attachBtn = document.createElement("button");
  attachBtn.type = "button";
  attachBtn.className = "btn btn-sm";
  attachBtn.dataset.action = "attach-file";
  attachBtn.hidden = readOnly || privateLocked || Boolean(channel?.archived);
  attachBtn.append(createIcon("upload", { size: 13 }), t("Dosya ekle"));
  attachBtn.addEventListener("click", () => actions.onOpenAttachmentModal?.());

  share.append(summary, fields);
  bar.append(share, attachBtn, sendBtn);
  if (readOnly) {
    setComposerBusy(true);
    textarea.placeholder = t("Salt okunur erişimle mesaj gönderemezsin.");
  }
  const context = document.createElement("div");
  context.className = "chat-context";
  function updateReply() {
    const target = replyMemory.get(scrollKey);
    context.hidden = !target;
    context.replaceChildren();
    pingBtn.disabled = readOnly || sending || !!target;
    if (!target) return;
    const preview = document.createElement("span");
    preview.textContent = t("Yanıtla") + " · " + excerpt(chat.sources.get(target));
    context.append(preview, chatButton(t("Vazgeç"), () => chat.reply(null)));
  }
  updateReply();
  composer.append(context, suggestions, textarea, bar);

  chatPane.append(subheader, msgList);
  if (channel?.archived) {
    const archived = document.createElement("div");
    archived.className = "chat-composer text-muted";
    archived.append(createIcon("archive", { size: 16 }), t(" Kanal arşivlendi. Mesaj geçmişini okuyabilirsiniz."));
    chatPane.append(archived);
  } else if (privateLocked) {
    const locked = document.createElement("div");
    locked.className = "chat-composer text-muted";
    locked.append(
      createIcon("lock", { size: 16 }),
      " ",
      t("Bu özel kanala artık erişiminiz yok. Yalnızca daha önce yetkiniz olan geçmiş mesajları görebilirsiniz."),
    );
    chatPane.append(locked);
  } else {
    chatPane.append(composer);
  }

  if (state.splitDiffCommit) {
    const layout = document.createElement("div");
    layout.className = "split-diff-layout";
    layout.append(chatPane, buildSplitDiffPane(state.splitDiffCommit, actions));
    container.replaceChildren(layout);
  } else {
    container.replaceChildren(chatPane);
  }

  const saved = channelScrollMemory.get(scrollKey);
  const anchor = chat.rows.get(resume?.last_read);
  const latest = state.messages.at(-1)?.message_id;
  if (anchor && latest !== resume.last_read) {
    const jump = chatButton(t("Son okunan mesaja git"), () => {
      anchor.scrollIntoView({block: "center"});
      anchor.focus({preventScroll:true});
    });
    controls.prepend(jump);
    if (!saved || saved.atBottom) anchor.scrollIntoView({block: "start"});
    else msgList.scrollTop = saved.top;
  } else {
    msgList.scrollTop = saved && !saved.atBottom ? saved.top : msgList.scrollHeight;
  }
  function markRead() {
    if (!resume || !latest || resume.last_read === latest || document.hidden ||
        !msgList.isConnected || !msgList.clientHeight || state.channelLoadStatus !== "ready") return;
    if (msgList.scrollHeight - msgList.scrollTop - msgList.clientHeight < 28) {
      resume.last_read = latest;
      persist();
    }
  }
  msgList.addEventListener("scroll", markRead, {passive:true});
  requestAnimationFrame(markRead);
}
