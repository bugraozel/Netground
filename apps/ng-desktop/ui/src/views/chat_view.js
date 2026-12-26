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

const channelScrollMemory = new Map();
const channelDraftMemory = new Map();
const channelOidMemory = new Map();
let splitPaneUseColumns = false;

function avatarInitials(hint, hash) {
  const source = String(hint || hash || "??").trim();
  const clean = source.replace(/[^a-zA-Z0-9]/g, "");
  return (clean.slice(0, 2) || "NG").toUpperCase();
}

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
      btn.title = `${matchedRef.message_summary} — Diff panelini yanında aç`;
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
  summary.textContent = commit.message_summary || "İmzalı Commit";
  left.append(hash, summary);

  const btns = document.createElement("div");
  btns.className = "row";

  const diffBtn = document.createElement("button");
  diffBtn.type = "button";
  diffBtn.className = "btn btn-sm";
  diffBtn.appendChild(createIcon("columns", { size: 12 }));
  const diffLbl = document.createElement("span");
  diffLbl.textContent = "Yanında Aç";
  diffBtn.appendChild(diffLbl);
  diffBtn.addEventListener("click", () => actions.onOpenSplitDiff(commit.oid));

  const codeBtn = document.createElement("button");
  codeBtn.type = "button";
  codeBtn.className = "btn btn-sm btn-ghost";
  codeBtn.textContent = "Koda Git";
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
  meta.textContent = parts.join(" · ") || "Commit önizlemesi";

  card.append(top, meta);
  return card;
}

function buildReviewCard(msg, actions) {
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
    badge.textContent = "Değişiklik İstendi";
  } else {
    badge.className = "badge badge-info";
    badge.textContent = "Satır Yorumu";
  }

  const fileEl = document.createElement("span");
  fileEl.className = "mono text-xs text-primary";
  const lineRange = Array.isArray(msg.line_range)
    ? `:${msg.line_range[0]}${msg.line_range[1] !== msg.line_range[0] ? `-${msg.line_range[1]}` : ""}`
    : "";
  fileEl.textContent = `${msg.file_path ?? "dosya"}${lineRange}`;

  left.append(badge, fileEl);

  const openBtn = document.createElement("button");
  openBtn.type = "button";
  openBtn.className = "btn btn-sm";
  openBtn.appendChild(createIcon("code", { size: 12 }));
  const openLbl = document.createElement("span");
  openLbl.textContent = "Dosyaya Git";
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
    lbl.textContent = "üzerinde inceleme";
    sub.append(hashBtn, lbl);
    card.appendChild(sub);
  }

  return card;
}

function buildMessageVerificationBadge(verified) {
  const sigBadge = document.createElement("span");
  if (verified === true) {
    sigBadge.className = "badge badge-verified";
    sigBadge.title = "İmza ve AEAD doğrulandı";
    sigBadge.appendChild(createIcon("shield-check", { size: 11 }));
    const s = document.createElement("span");
    s.textContent = "Doğrulandı";
    sigBadge.appendChild(s);
  } else {
    sigBadge.className = "badge badge-warning";
    sigBadge.title = "Mesaj imzası doğrulanmadı";
    sigBadge.appendChild(createIcon("shield-alert", { size: 11 }));
    const s = document.createElement("span");
    s.textContent = "Doğrulanmadı";
    sigBadge.appendChild(s);
  }
  return sigBadge;
}

function buildMessageItem(msg, actions) {
  if (msg.channel === "sistem-olaylari") {
    const sysCard = document.createElement("div");
    sysCard.className = "chat-system-card";
    sysCard.appendChild(createIcon("layers", { size: 14, className: "text-blue" }));

    const body = document.createElement("div");
    body.className = "stack-xs spacer";
    const head = document.createElement("div");
    head.className = "row-wrap text-xs text-muted";
    const author = document.createElement("span");
    author.className = "font-semibold text-secondary";
    author.textContent = msg.author_hint || "Sistem";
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

  const avatar = document.createElement("div");
  avatar.className = "chat-msg-avatar";
  avatar.textContent = avatarInitials(msg.author_hint, msg.author_pubkey_hash);

  const body = document.createElement("div");
  body.className = "chat-msg-body";

  const meta = document.createElement("div");
  meta.className = "chat-msg-meta";

  const author = document.createElement("span");
  author.className = "chat-msg-author";
  author.textContent = msg.author_hint || "Anonim Üye";

  const hashPill = document.createElement("span");
  hashPill.className = "epoch-pill";
  hashPill.textContent = String(msg.author_pubkey_hash ?? "").slice(0, 8);

  const time = document.createElement("span");
  time.className = "chat-msg-time";
  time.textContent = formatUnixTime(msg.created_at_unix);

  const sigBadge = buildMessageVerificationBadge(msg.verified);

  meta.append(author, hashPill, time, sigBadge);

  if (msg.kind === "commit_ping") {
    const pingTag = document.createElement("span");
    pingTag.className = "badge badge-info";
    pingTag.textContent = "Commit Ping";
    meta.appendChild(pingTag);
  }

  const text = document.createElement("div");
  text.className = "chat-msg-text";
  appendRichMessageContent(text, msg.message, msg.inline_commit_refs, actions.onOpenSplitDiff);

  body.append(meta, text);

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
          author_name: msg.author_hint,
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
  pane.setAttribute("aria-label", "Yan Yana Commit Fark Paneli");

  const header = document.createElement("div");
  header.className = "split-diff-header";

  const left = document.createElement("div");
  left.className = "row";
  const hash = document.createElement("span");
  hash.className = "hash-pill";
  hash.textContent = `#${splitDiffCommit.summary?.short_oid || String(splitDiffCommit.oid ?? "").slice(0, 8)}`;
  const title = document.createElement("span");
  title.className = "text-sm font-semibold truncate";
  title.textContent = splitDiffCommit.summary?.message_summary || "Commit Farkı";
  left.append(hash, title);

  const right = document.createElement("div");
  right.className = "row";

  right.appendChild(
    createVerificationBadge(splitDiffCommit.proof, { compact: true, placement: "top-right" }),
  );

  const modeBtn = document.createElement("button");
  modeBtn.type = "button";
  modeBtn.className = "btn btn-sm btn-ghost";
  modeBtn.title = splitPaneUseColumns ? "Birleşik görünüme geç" : "Yan yana görünüme geç";
  modeBtn.setAttribute("aria-label", modeBtn.title);
  modeBtn.appendChild(createIcon("columns", { size: 13 }));
  modeBtn.addEventListener("click", () => {
    splitPaneUseColumns = !splitPaneUseColumns;
    actions.onRerender();
  });

  const codeBtn = document.createElement("button");
  codeBtn.type = "button";
  codeBtn.className = "btn btn-sm btn-ghost";
  codeBtn.textContent = "Koda Git";
  codeBtn.addEventListener("click", () => actions.onJumpToCommit(splitDiffCommit.oid));

  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.className = "btn btn-ghost btn-icon";
  closeBtn.setAttribute("aria-label", "Diff panelini kapat");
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

  const scrollKey = `${activeRepo.repo_id}:${state.activeChannel}`;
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
  leftHead.appendChild(createIcon("hash", { size: 15, className: "text-blue" }));
  const chTitle = document.createElement("span");
  chTitle.className = "font-semibold";
  chTitle.textContent = state.activeChannel;
  const countBadge = document.createElement("span");
  countBadge.className = "nav-badge";
  countBadge.textContent = `${state.messages.length} mesaj`;
  const e2eeNote = document.createElement("span");
  e2eeNote.className = "text-xs text-muted";
  e2eeNote.textContent = "Şifreli sohbet";
  leftHead.append(chTitle, countBadge, e2eeNote);

  const fetchBtn = document.createElement("button");
  fetchBtn.type = "button";
  fetchBtn.className = "btn btn-sm btn-success";
  fetchBtn.disabled = state.syncing;
  fetchBtn.appendChild(createIcon("download", { size: 13 }));
  const fetchLbl = document.createElement("span");
  fetchLbl.textContent = LABELS.getUpdates;
  fetchBtn.appendChild(fetchLbl);
  fetchBtn.addEventListener("click", () => actions.onFetchAndRefresh());

  subheader.append(leftHead, fetchBtn);

  const msgList = document.createElement("div");
  msgList.className = "chat-messages";
  msgList.dataset.scrollKey = scrollKey;
  msgList.dataset.msgCount = String(state.messages.length);
  msgList.setAttribute("role", "log");
  msgList.setAttribute("aria-label", `#${state.activeChannel} şifreli mesaj akışı`);

  if (state.channelLoadStatus === "error") {
    const warning = document.createElement("div");
    warning.className = "status-banner status-banner--warning";
    warning.setAttribute("role", "status");
    const retry = document.createElement("button");
    retry.type = "button";
    retry.className = "btn";
    retry.textContent = "Yeniden dene";
    retry.addEventListener("click", () => actions.onSelectChannel(state.activeChannel));
    warning.append("Bu kanalın mesajları yüklenemedi.", retry);
    msgList.append(warning);
  }

  if (state.messages.length === 0 && state.channelLoadStatus !== "error") {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.appendChild(createIcon("message-square", { size: 26 }));
    const title = document.createElement("div");
    title.className = "empty-state-title";
    title.textContent = state.channelLoadStatus === "ready"
      ? `#${state.activeChannel} kanalında henüz mesaj yok`
      : "Mesajlar yükleniyor…";
    const desc = document.createElement("div");
    desc.className = "empty-state-desc";
    desc.textContent = state.channelLoadStatus === "ready" ? "Ekibinize bir mesaj yazın." : "";
    empty.append(title, desc);
    msgList.appendChild(empty);
  } else {
    for (const msg of state.messages) {
      msgList.appendChild(buildMessageItem(msg, actions));
    }
  }

  // Composer
  const composer = document.createElement("form");
  composer.className = "chat-composer";

  const textarea = document.createElement("textarea");
  textarea.className = "textarea";
  textarea.placeholder = `#${state.activeChannel} kanalına mesaj yaz…`;
  textarea.setAttribute("aria-label", "Mesaj metni");
  textarea.value = channelDraftMemory.get(scrollKey) ?? "";
  textarea.addEventListener("input", () => {
    channelDraftMemory.set(scrollKey, textarea.value);
  });

  const bar = document.createElement("div");
  bar.className = "chat-composer-bar";

  const oidInput = document.createElement("input");
  oidInput.type = "text";
  oidInput.className = "input mono";
  oidInput.placeholder = "Değişiklik bağlantısı veya kimliği";
  oidInput.setAttribute("aria-label", "Commit OID");
  oidInput.value = channelOidMemory.get(scrollKey) ?? "";
  oidInput.addEventListener("input", () => {
    channelOidMemory.set(scrollKey, oidInput.value);
  });

  const pingBtn = document.createElement("button");
  pingBtn.type = "button";
  pingBtn.className = "btn btn-sm";
  pingBtn.appendChild(createIcon("git-commit", { size: 13 }));
  const pingLbl = document.createElement("span");
  pingLbl.textContent = "Değişiklik ekle";
  pingBtn.appendChild(pingLbl);

  const sendBtn = document.createElement("button");
  sendBtn.type = "submit";
  sendBtn.className = "btn btn-sm btn-primary";
  sendBtn.appendChild(createIcon("send", { size: 13 }));
  const sendLbl = document.createElement("span");
  sendLbl.textContent = "Gönder";
  sendBtn.appendChild(sendLbl);

  let sending = false;

  function setComposerBusy(busy) {
    sending = busy;
    sendBtn.disabled = busy;
    pingBtn.disabled = busy;
    textarea.disabled = busy;
    oidInput.disabled = busy;
  }

  async function doSendMessage() {
    if (sending) {
      return;
    }
    const text = textarea.value.trim();
    if (!text) {
      return;
    }
    setComposerBusy(true);
    try {
      const ok = await actions.onSendChannelMessage(state.activeChannel, text);
      if (ok !== false) {
        if (channelDraftMemory.get(scrollKey)?.trim() === text) {
          channelDraftMemory.delete(scrollKey);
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
    if (sending) {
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
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      if (!sending) {
        doSendMessage();
      }
    }
  });

  bar.append(oidInput, pingBtn, sendBtn);
  composer.append(textarea, bar);

  chatPane.append(subheader, msgList, composer);

  if (state.splitDiffCommit) {
    const layout = document.createElement("div");
    layout.className = "split-diff-layout";
    layout.append(chatPane, buildSplitDiffPane(state.splitDiffCommit, actions));
    container.replaceChildren(layout);
  } else {
    container.replaceChildren(chatPane);
  }

  const saved = channelScrollMemory.get(scrollKey);
  if (saved) {
    if (saved.atBottom || state.messages.length > saved.count) {
      msgList.scrollTop = msgList.scrollHeight;
    } else {
      msgList.scrollTop = saved.top;
    }
  } else {
    msgList.scrollTop = msgList.scrollHeight;
  }
}
