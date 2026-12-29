import { t } from "../i18n.js";
import { LABELS } from "../labels.js";
/**
 * Zone 3 Code Mode (GitHub-style Explorer):
 * File tree, syntax-highlighted reader with line-click-to-thread ReviewComment bridge,
 * Commit History list, Unified/Split Diff viewer, and Sync/Fetch/Push toolbar.
 */

import { createIcon } from "../icons.js";
import { createVerificationBadge, formatUnixTime } from "../security_popover.js";
import { detectLanguage, parseUnifiedDiff, renderHighlightedLine } from "../syntax.js";

let currentDiffSplitMode = false;

function formatBytes(bytes) {
  const value = Number(bytes ?? 0);
  if (!Number.isFinite(value) || value < 1024) {
    return `${Math.max(0, value)} B`;
  }
  if (value < 1024 * 1024) {
    return `${(value / 1024).toFixed(1)} KB`;
  }
  return `${(value / (1024 * 1024)).toFixed(2)} MB`;
}

function pairDiffRowsForSplit(rows) {
  const pairs = [];
  let i = 0;

  while (i < rows.length) {
    const row = rows[i];
    if (row.type === "meta" || row.type === "hunk") {
      pairs.push({ kind: row.type, text: row.text });
      i += 1;
      continue;
    }

    if (row.type === "ctx") {
      pairs.push({ kind: "pair", left: row, right: row });
      i += 1;
      continue;
    }

    const dels = [];
    const adds = [];
    while (i < rows.length && rows[i].type === "del") {
      dels.push(rows[i]);
      i += 1;
    }
    while (i < rows.length && rows[i].type === "add") {
      adds.push(rows[i]);
      i += 1;
    }

    const count = Math.max(dels.length, adds.length);
    for (let k = 0; k < count; k += 1) {
      pairs.push({
        kind: "pair",
        left: dels[k] ?? null,
        right: adds[k] ?? null,
      });
    }
  }

  return pairs;
}

/**
 * Render a parsed unified diff as either Unified rows or Split side-by-side table.
 * Pure DOM + `textContent`; reusable by `chat_view.js` Split-View Diff pane.
 *
 * @param {string} diffText
 * @param {{ splitMode?: boolean }} [options]
 * @returns {HTMLElement}
 */
export function renderDiffElement(diffText, options = {}) {
  const { splitMode = false } = options;
  const rows = parseUnifiedDiff(diffText);
  const wrapper = document.createElement("div");
  wrapper.className = "diff-view-scroll";

  if (rows.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.appendChild(createIcon("check-circle", { size: 22 }));
    const title = document.createElement("div");
    title.className = "empty-state-title";
    title.textContent = t("Değişiklik bulunamadı.");
    const desc = document.createElement("div");
    desc.className = "empty-state-desc";
    desc.textContent = t("Seçilen aralıkta çalışma ağacı veya commit farkı yok.");
    empty.append(title, desc);
    wrapper.appendChild(empty);
    return wrapper;
  }

  if (!splitMode) {
    for (const row of rows) {
      if (row.type === "meta" || row.type === "hunk") {
        const line = document.createElement("div");
        line.className = row.type === "hunk" ? "diff-line diff-line-hunk" : "diff-line diff-line-meta";
        line.textContent = row.text;
        wrapper.appendChild(line);
        continue;
      }

      const lineRow = document.createElement("div");
      const cls =
        row.type === "add"
          ? "diff-unified-row diff-line-add"
          : row.type === "del"
            ? "diff-unified-row diff-line-del"
            : "diff-unified-row diff-line-ctx";
      lineRow.className = cls;

      const oldNum = document.createElement("span");
      oldNum.className = "diff-unified-num";
      oldNum.textContent = row.oldNum !== null ? String(row.oldNum) : "";

      const newNum = document.createElement("span");
      newNum.className = "diff-unified-num";
      newNum.textContent = row.newNum !== null ? String(row.newNum) : "";

      const text = document.createElement("span");
      text.className = "diff-unified-text";
      text.textContent = row.text;

      lineRow.append(oldNum, newNum, text);
      wrapper.appendChild(lineRow);
    }
    return wrapper;
  }

  const table = document.createElement("table");
  table.className = "split-diff-table";
  const tbody = document.createElement("tbody");

  for (const item of pairDiffRowsForSplit(rows)) {
    const tr = document.createElement("tr");
    if (item.kind === "meta" || item.kind === "hunk") {
      const td = document.createElement("td");
      td.colSpan = 4;
      td.className = item.kind === "hunk" ? "diff-cell-hunk" : "diff-cell-meta";
      td.textContent = item.text;
      tr.appendChild(td);
      tbody.appendChild(tr);
      continue;
    }

    const leftGutter = document.createElement("td");
    leftGutter.className = "split-diff-gutter";
    leftGutter.textContent = item.left?.oldNum != null ? String(item.left.oldNum) : "";

    const leftCell = document.createElement("td");
    leftCell.className = item.left
      ? item.left.type === "del"
        ? "split-diff-cell diff-cell-del"
        : "split-diff-cell diff-line-ctx"
      : "split-diff-cell diff-cell-empty";
    leftCell.textContent = item.left ? item.left.text : "";

    const rightGutter = document.createElement("td");
    rightGutter.className = "split-diff-gutter";
    rightGutter.textContent = item.right?.newNum != null ? String(item.right.newNum) : "";

    const rightCell = document.createElement("td");
    rightCell.className = item.right
      ? item.right.type === "add"
        ? "split-diff-cell diff-cell-add"
        : "split-diff-cell diff-line-ctx"
      : "split-diff-cell diff-cell-empty";
    rightCell.textContent = item.right ? item.right.text : "";

    tr.append(leftGutter, leftCell, rightGutter, rightCell);
    tbody.appendChild(tr);
  }

  table.appendChild(tbody);
  wrapper.appendChild(table);
  return wrapper;
}

function buildCodeToolbar(activeRepo, state, actions) {
  const toolbar = document.createElement("div");
  toolbar.className = "code-toolbar";

  const right = document.createElement("div");
  right.className = "row-wrap";
  const technical = document.createElement("details");
  technical.open = state.uiMode === "expert";
  const technicalLabel = document.createElement("summary");
  technicalLabel.textContent = t("Sürüm bilgisi");
  technical.append(technicalLabel);

  const branchPill = document.createElement("span");
  branchPill.className = "epoch-pill row";
  branchPill.appendChild(createIcon("git-branch", { size: 12 }));
  const branchText = document.createElement("span");
  const branchName = state.repoStatus?.head_branch || "HEAD";
  branchText.textContent = `${branchName} · Epoch ${activeRepo.epoch}`;
  branchPill.appendChild(branchText);
  technical.appendChild(branchPill);

  const copyIdBtn = document.createElement("button");
  copyIdBtn.type = "button";
  copyIdBtn.className = "btn btn-sm btn-ghost";
  copyIdBtn.title = t("Repo ID değerini panoya kopyala");
  copyIdBtn.setAttribute("aria-label", t("Repo ID Kopyala"));
  copyIdBtn.appendChild(createIcon("copy", { size: 13 }));
  const copyLbl = document.createElement("span");
  copyLbl.textContent = t("ID Kopyala");
  copyIdBtn.appendChild(copyLbl);
  copyIdBtn.addEventListener("click", () => actions.onCopyText(activeRepo.repo_id, "Repo ID"));
  technical.appendChild(copyIdBtn);

  const branches = document.createElement("button");
  branches.className = "btn btn-sm open-branches";
  branches.type = "button";
  branches.setAttribute("aria-label", t("Dallar"));
  branches.title = t("Dallar") + " · " + branchName;
  branches.disabled = state.syncing;
  const current = document.createElement("span");
  current.textContent = branchName;
  branches.append(createIcon("git-branch", { size: 14 }), current, createIcon("chevron-down", { size: 12 }));
  branches.addEventListener("click", actions.onOpenBranches);
  right.append(branches);

  const fetchBtn = document.createElement("button");
  fetchBtn.type = "button";
  fetchBtn.className = "btn btn-sm";
  fetchBtn.disabled = state.syncing;
  fetchBtn.appendChild(createIcon("download", { size: 13 }));
  const fetchLbl = document.createElement("span");
  fetchLbl.textContent = LABELS.getUpdates;
  fetchBtn.appendChild(fetchLbl);
  fetchBtn.addEventListener("click", () => actions.onFetchRepo());
  right.appendChild(fetchBtn);

  const pullBtn = document.createElement("button");
  pullBtn.type = "button";
  pullBtn.className = "btn btn-sm";
  pullBtn.disabled = state.syncing;
  pullBtn.appendChild(createIcon("refresh", { size: 13 }));
  const pullLbl = document.createElement("span");
  pullLbl.textContent = t("Güncellemeleri uygula");
  pullBtn.appendChild(pullLbl);
  pullBtn.addEventListener("click", () => actions.onPullRepo());
  right.appendChild(pullBtn);

  const dirty = ["added", "modified", "deleted", "untracked"].some(key => state.repoStatus?.[key]?.length);
  const saveBtn = document.createElement("button");
  saveBtn.type = "button";
  saveBtn.className = "btn btn-sm btn-primary";
  saveBtn.append(createIcon("git-commit", { size: 14 }), LABELS.saveChanges);
  saveBtn.disabled = state.syncing || !dirty;
  saveBtn.addEventListener("click", actions.onOpenSaveChanges);
  right.append(saveBtn);

  const pushBtn = document.createElement("button");
  pushBtn.type = "button";
  pushBtn.className = dirty ? "btn btn-sm" : "btn btn-sm btn-primary";
  const readOnly = state.members.some(member => member.is_self && member.role === "ReadOnly");
  pushBtn.disabled = state.syncing || readOnly || !state.repoStatus?.head_oid;
  pushBtn.appendChild(createIcon("upload", { size: 13 }));
  const pushLbl = document.createElement("span");
  pushLbl.textContent = LABELS.shareChanges;
  pushBtn.appendChild(pushLbl);
  pushBtn.addEventListener("click", () => actions.onOpenCommitPushModal());
  right.appendChild(pushBtn);

  technical.appendChild(
    createVerificationBadge(state.cryptoProof, { compact: true, placement: "top-right" }),
  );
  right.append(technical);

  const hint = document.createElement("div");
  hint.className = "text-secondary code-hint";
  hint.textContent = state.syncing ? t("Proje eşitleniyor…")
    : readOnly ? t("Salt okunur erişimin var. Değişiklik paylaşamazsın.")
    : dirty ? t("Kaydet, bu cihazda yeni bir sürüm oluşturur. Paylaş, kaydedilmiş sürümü ekibe gönderir.")
    : state.repoStatus?.head_oid ? t("Kaydedilecek değişiklik yok. Son kaydı ekibinle paylaşabilirsin.")
    : t("İlk sürümü kaydetmek için proje klasörüne dosya ekle.");
  const sync = state.repoStatus?.sync_state;
  const summaries = {
    pending: t("Son kayıt bu cihazda. Paylaşım bekliyor."),
    shared: t("Son kayıt imzalı proje geçmişinde."),
    incoming: t("Yeni sürüm var. Güncellemeleri uygulayabilirsin."),
    blocked: t("Önce yerel değişikliklerini kaydet. Güncelleme bekliyor."),
    diverged: t("Sürümler ayrıldı. Uygulamadan önce geçmişi karşılaştır."),
    unknown: t("Eşitleme durumu doğrulanamadı."),
  };
  if (Object.hasOwn(summaries, sync) && !state.syncing) {
    hint.dataset.syncState = sync;
    hint.setAttribute("role", "status");
    hint.textContent = summaries[sync] + (readOnly ? " " + hint.textContent : "");
    if (["blocked", "diverged", "unknown"].includes(sync)) {
      const retry = document.createElement("button");
      retry.type = "button";
      retry.className = "btn btn-sm";
      retry.textContent = t("Yeniden dene");
      retry.addEventListener("click", () => actions.onFetchRepo());
      hint.append(" ", retry);
    }
  }
  toolbar.append(right, hint);
  return toolbar;
}

function buildBreadcrumb(activeRepo, state, actions) {
  const bc = document.createElement("div");
  bc.className = "breadcrumb";

  const rootBtn = document.createElement("button");
  rootBtn.type = "button";
  rootBtn.className = "breadcrumb-btn mono";
  rootBtn.textContent = activeRepo.repo_name;
  rootBtn.addEventListener("click", () => actions.onSelectFile(null));
  bc.appendChild(rootBtn);

  if (state.selectedFilePath) {
    const parts = state.selectedFilePath.split("/");
    for (let i = 0; i < parts.length; i += 1) {
      const sep = document.createElement("span");
      sep.className = "breadcrumb-sep";
      sep.textContent = "/";
      bc.appendChild(sep);

      const seg = document.createElement("span");
      seg.className = i === parts.length - 1 ? "breadcrumb-current mono" : "mono text-secondary";
      seg.textContent = parts[i];
      bc.appendChild(seg);
    }
  }

  return bc;
}

function buildReviewComposer(state, actions) {
  const range = state.selectedLineRange;
  if (!range || !state.selectedFilePath) {
    return null;
  }

  const commitOid = state.selectedCommitOid || state.repoStatus?.head_oid || "";
  const box = document.createElement("form");
  box.className = "inline-composer";

  const head = document.createElement("div");
  head.className = "row-between";

  const titleWrap = document.createElement("div");
  titleWrap.className = "row";
  titleWrap.appendChild(createIcon("message-square", { size: 14, className: "text-blue" }));
  const title = document.createElement("span");
  title.className = "text-sm font-semibold";
  const lineText =
    range.startLine === range.endLine
      ? t("Satır {line}", {line: range.startLine})
      : t("Satır {start}-{end}", {start: range.startLine, end: range.endLine});
  title.textContent = t("Sohbette Tartışma Başlat — {path} ({lines})", {path: state.selectedFilePath, lines: lineText});
  titleWrap.appendChild(title);

  const cancelBtn = document.createElement("button");
  cancelBtn.type = "button";
  cancelBtn.className = "btn btn-ghost btn-icon";
  cancelBtn.setAttribute("aria-label", t("Tartışma kutusunu kapat"));
  cancelBtn.appendChild(createIcon("x", { size: 14 }));
  cancelBtn.addEventListener("click", () => actions.onClearLineSelection());

  head.append(titleWrap, cancelBtn);
  box.appendChild(head);

  if (!commitOid) {
    const warn = document.createElement("div");
    warn.className = "status-banner status-banner--warning";
    warn.appendChild(createIcon("alert-triangle", { size: 14 }));
    const msg = document.createElement("span");
    msg.textContent = t("Satır bazlı inceleme yorumu göndermek için en az bir commit gerekir.");
    warn.appendChild(msg);
    box.appendChild(warn);
    return box;
  }

  const meta = document.createElement("div");
  meta.className = "text-xs text-muted mono";
  meta.textContent = t("Hedef commit: #{commit} · ReviewComment (E2EE)", {commit: commitOid.slice(0,8)});
  box.appendChild(meta);

  const textarea = document.createElement("textarea");
  textarea.className = "textarea";
  textarea.placeholder = t("Bu satır hakkındaki yorumunuzu veya inceleme notunuzu yazın...");
  textarea.setAttribute("aria-label", t("İnceleme yorumu metni"));
  textarea.required = true;
  box.appendChild(textarea);

  const actionsRow = document.createElement("div");
  actionsRow.className = "row-between";

  const statusSelect = document.createElement("select");
  statusSelect.className = "select select-compact";
  statusSelect.setAttribute("aria-label", t("İnceleme durumu"));
  for (const [value, label] of [
    ["CommentOnly", t("Yorum")],
    ["Lgtm", "LGTM"],
    ["ChangesRequested", t("Değişiklik İste")],
  ]) {
    const opt = document.createElement("option");
    opt.value = value;
    opt.textContent = label;
    statusSelect.appendChild(opt);
  }

  const btns = document.createElement("div");
  btns.className = "row";

  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.className = "btn btn-sm";
  closeBtn.textContent = t("Vazgeç");
  closeBtn.addEventListener("click", () => actions.onClearLineSelection());

  const submitBtn = document.createElement("button");
  submitBtn.type = "submit";
  submitBtn.className = "btn btn-sm btn-primary";
  submitBtn.appendChild(createIcon("send", { size: 13 }));
  const submitLbl = document.createElement("span");
  submitLbl.textContent = t("Sohbete Gönder");
  submitBtn.appendChild(submitLbl);

  btns.append(closeBtn, submitBtn);
  actionsRow.append(statusSelect, btns);
  box.appendChild(actionsRow);

  box.addEventListener("submit", async (event) => {
    event.preventDefault();
    const body = textarea.value.trim();
    if (!body) {
      return;
    }
    submitBtn.disabled = true;
    try {
      await actions.onSendReviewComment({
        commitOid,
        filePath: state.selectedFilePath,
        startLine: range.startLine,
        endLine: range.endLine,
        body,
        status: statusSelect.value,
      });
    } finally {
      submitBtn.disabled = false;
    }
  });

  return box;
}

function buildFilesTab(activeRepo, state, actions) {
  const layout = document.createElement("div");
  layout.className = "code-explorer-layout";

  // Left File Tree
  const tree = document.createElement("div");
  tree.className = "file-tree";

  const treeHeader = document.createElement("div");
  treeHeader.className = "file-tree-header row-between";
  const treeTitle = document.createElement("span");
  treeTitle.textContent = t("Dosyalar");
  const treeCount = document.createElement("span");
  treeCount.className = "mono";
  treeCount.textContent = String(state.repoFiles.length);
  treeHeader.append(treeTitle, treeCount);
  tree.appendChild(treeHeader);

  const treeList = document.createElement("div");
  treeList.className = "file-tree-list";

  if (state.repoFiles.length === 0) {
    const empty = document.createElement("div");
    empty.className = "text-xs text-muted";
    empty.textContent = t("Bu depoda görüntülenecek dosya yok.");
    treeList.appendChild(empty);
  } else {
    for (const entry of state.repoFiles) {
      const btn = document.createElement("button");
      const active = entry.path === state.selectedFilePath;
      const depth = Math.min(6, entry.path.split("/").length - 1);
      btn.type = "button";
      btn.className = [
        "file-tree-item",
        `tree-indent-${depth}`,
        active ? "active" : "",
      ]
        .filter(Boolean)
        .join(" ");
      btn.title = entry.path;
      if (active) {
        btn.setAttribute("aria-current", "true");
      }

      const iconName = entry.path.endsWith(".md") || entry.path.endsWith(".txt")
        ? "file-text"
        : "file-code";
      btn.appendChild(createIcon(iconName, { size: 13 }));

      const pathEl = document.createElement("span");
      pathEl.className = "file-tree-path";
      pathEl.textContent = entry.path;

      const sizeEl = document.createElement("span");
      sizeEl.className = "text-xs text-muted";
      sizeEl.textContent = formatBytes(entry.size_bytes);

      btn.append(pathEl, sizeEl);
      btn.addEventListener("click", () => actions.onSelectFile(entry.path));
      treeList.appendChild(btn);
    }
  }

  tree.appendChild(treeList);

  // Right Code Viewer Pane
  const mainPane = document.createElement("div");
  mainPane.className = "code-main-pane";

  const codeHeader = document.createElement("div");
  codeHeader.className = "code-header";
  codeHeader.appendChild(buildBreadcrumb(activeRepo, state, actions));

  const headerRight = document.createElement("div");
  headerRight.className = "row";
  if (state.selectedCommitOid) {
    const revPill = document.createElement("span");
    revPill.className = "hash-pill";
    revPill.textContent = `#${state.selectedCommitOid.slice(0, 8)}`;
    const wtBtn = document.createElement("button");
    wtBtn.type = "button";
    wtBtn.className = "btn btn-sm btn-ghost";
    wtBtn.textContent = t("Çalışma Ağacı");
    wtBtn.addEventListener("click", () => actions.onClearCommitView());
    headerRight.append(revPill, wtBtn);
  }
  if (state.selectedFileView) {
    const metaPill = document.createElement("span");
    metaPill.className = "text-xs text-muted mono";
    metaPill.textContent = t("{count} satır · {size}", {count: state.selectedFileView.line_count, size: formatBytes(state.selectedFileView.size_bytes)});
    headerRight.appendChild(metaPill);
  }
  codeHeader.appendChild(headerRight);
  mainPane.appendChild(codeHeader);

  const composer = buildReviewComposer(state, actions);
  if (composer) {
    mainPane.appendChild(composer);
  }

  const scroll = document.createElement("div");
  scroll.className = "code-scroll";

  if (!state.selectedFilePath || !state.selectedFileView) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.appendChild(createIcon("file-code", { size: 26 }));
    const title = document.createElement("div");
    title.className = "empty-state-title";
    title.textContent = t("Bir dosya seçin");
    const desc = document.createElement("div");
    desc.className = "empty-state-desc";
    desc.textContent =
      t("Sol ağaçtan bir dosya açın. Satır numarasına tıklayarak doğrudan şifreli sohbette tartışma başlatabilirsiniz.");
    empty.append(title, desc);
    scroll.appendChild(empty);
  } else if (state.selectedFileView.is_binary) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.appendChild(createIcon("lock", { size: 26 }));
    const title = document.createElement("div");
    title.className = "empty-state-title";
    title.textContent = t("İkili dosya önizlemesi devre dışı");
    const desc = document.createElement("div");
    desc.className = "empty-state-desc";
    desc.textContent = t("{path} ({size}) güvenli metin önizlemesine uygun değil.", {path: state.selectedFileView.path, size: formatBytes(state.selectedFileView.size_bytes)});
    empty.append(title, desc);
    scroll.appendChild(empty);
  } else {
    if (state.selectedFileView.truncated) {
      const banner = document.createElement("div");
      banner.className = "status-banner status-banner--warning";
      banner.appendChild(createIcon("alert-triangle", { size: 14 }));
      const txt = document.createElement("span");
      txt.textContent = t("Dosya 2 MiB güvenlik sınırında kesildi; yalnızca ilk bölüm gösteriliyor.");
      banner.appendChild(txt);
      scroll.appendChild(banner);
    }

    const content = state.selectedFileView.content ?? "";
    const lang = detectLanguage(state.selectedFileView.path);
    const lines = content.split(/\r?\n/);
    const sel = state.selectedLineRange;

    const table = document.createElement("table");
    table.className = "code-table";
    const tbody = document.createElement("tbody");

    for (let i = 0; i < lines.length; i += 1) {
      const lineNum = i + 1;
      const inRange =
        sel !== null && lineNum >= sel.startLine && lineNum <= sel.endLine;

      const tr = document.createElement("tr");
      tr.className = inRange ? "code-line code-line-selected" : "code-line";

      const numTd = document.createElement("td");
      numTd.className = inRange
        ? "code-line-num code-line-num-cell-selected"
        : "code-line-num";

      const numBtn = document.createElement("button");
      numBtn.type = "button";
      numBtn.className = "code-line-num-btn";
      numBtn.textContent = String(lineNum);
      numBtn.title = t("Sohbette tartışma başlat (Shift+Tık ile aralık seç)");
      numBtn.setAttribute("aria-label", t("Satır {line} hakkında tartışma başlat", {line: lineNum}));
      numBtn.addEventListener("click", (event) => {
        actions.onSelectLine(lineNum, event.shiftKey);
      });
      numTd.appendChild(numBtn);

      const codeTd = document.createElement("td");
      codeTd.className = "code-line-text";
      codeTd.appendChild(renderHighlightedLine(lines[i], lang));

      tr.append(numTd, codeTd);
      tbody.appendChild(tr);
    }

    table.appendChild(tbody);
    scroll.appendChild(table);
  }

  mainPane.appendChild(scroll);
  layout.append(tree, mainPane);
  return layout;
}

function buildCommitsTab(state, actions) {
  const wrap = document.createElement("div");
  wrap.className = "panel-scroll";

  if (state.commitHistory.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.appendChild(createIcon("git-commit", { size: 26 }));
    const title = document.createElement("div");
    title.className = "empty-state-title";
    title.textContent = t("Henüz kayıt yok");
    const desc = document.createElement("div");
    desc.className = "empty-state-desc";
    desc.textContent = t("Proje dosyalarınızı değiştirdikten sonra ilk kaydınızı oluşturun.");
    const review = document.createElement("button");
    review.type = "button";
    review.className = "btn";
    review.textContent = t("Değişiklikleri incele");
    review.addEventListener("click", () => actions.onNavigateMode("code", "diff"));
    empty.append(title, desc, review);
    wrap.appendChild(empty);
    return wrap;
  }

  const card = document.createElement("div");
  card.className = "card";

  const head = document.createElement("div");
  head.className = "card-header";
  const title = document.createElement("h2");
  title.className = "card-title";
  title.appendChild(createIcon("git-commit", { size: 15 }));
  const titleText = document.createElement("span");
  titleText.textContent = t("Kaydedilen sürümler");
  title.appendChild(titleText);
  const recover = document.createElement("button");
  recover.type = "button";
  recover.className = "btn btn-sm";
  recover.textContent = t("Değişiklikleri geri al");
  recover.addEventListener("click", () => actions.onNavigateMode("time-machine"));
  head.append(title, recover);
  card.appendChild(head);

  const list = document.createElement("div");
  list.className = "commit-list";

  for (const commit of state.commitHistory) {
    const isSelected = commit.oid === state.selectedCommitOid;
    const row = document.createElement("div");
    row.className = isSelected ? "commit-row active" : "commit-row";

    const left = document.createElement("div");
    left.className = "stack-xs";

    const top = document.createElement("div");
    top.className = "row-wrap";
    const hash = document.createElement("span");
    hash.className = "hash-pill";
    hash.textContent = `#${commit.short_oid}`;
    const summary = document.createElement("span");
    summary.className = "commit-summary";
    summary.textContent = commit.message_summary;
    top.append(summary);

    const meta = document.createElement("div");
    meta.className = "commit-meta";
    // Git authors are free text. Never infer verified membership from a short fingerprint.
    const technicalAuthor = /^[a-f0-9]{8,}$/i.test(commit.author_name);
    meta.textContent = [!technicalAuthor && commit.author_name, formatUnixTime(commit.timestamp_unix)]
      .filter(Boolean).join(" · ");

    left.append(top, meta);
    if (isSelected && commit.message_body) {
      const body = document.createElement("div");
      body.className = "commit-card-body";
      body.textContent = commit.message_body;
      left.appendChild(body);
    }

    const right = document.createElement("div");
    right.className = "row";

    const inspectBtn = document.createElement("button");
    inspectBtn.type = "button";
    inspectBtn.className = "btn btn-sm";
    inspectBtn.appendChild(createIcon("shield-check", { size: 13 }));
    const inspectLbl = document.createElement("span");
    inspectLbl.textContent = t("Kanıt");
    inspectBtn.appendChild(inspectLbl);
    inspectBtn.addEventListener("click", () => actions.onSelectCommit(commit.oid));

    const diffBtn = document.createElement("button");
    diffBtn.type = "button";
    diffBtn.className = "btn btn-sm btn-ghost";
    diffBtn.appendChild(createIcon("git-compare", { size: 13 }));
    const diffLbl = document.createElement("span");
    diffLbl.textContent = t("Değişiklikleri gör");
    diffBtn.appendChild(diffLbl);
    diffBtn.addEventListener("click", () => actions.onOpenCommitDiffInCode(commit.oid));

    const details = document.createElement("details");
    const detailsLabel = document.createElement("summary");
    detailsLabel.textContent = LABELS.details;
    details.open = state.uiMode === "expert";
    details.append(detailsLabel, hash, inspectBtn);
    if (technicalAuthor) {
      const author = document.createElement("div");
      author.className = "mono text-secondary";
      author.textContent = t("Kayıttaki yazar: {author}", {author: commit.author_name});
      details.append(author);
    }
    right.append(diffBtn, details);
    row.append(left, right);
    list.appendChild(row);
  }

  card.appendChild(list);
  wrap.appendChild(card);
  return wrap;
}

function buildDiffTab(state, actions) {
  const pane = document.createElement("div");
  pane.className = "code-main-pane";

  const rows = parseUnifiedDiff(state.repoDiff);
  let added = 0;
  let removed = 0;
  for (const r of rows) {
    if (r.type === "add") {
      added += 1;
    } else if (r.type === "del") {
      removed += 1;
    }
  }

  const header = document.createElement("div");
  header.className = "code-header";

  const left = document.createElement("div");
  left.className = "row-wrap";
  const label = document.createElement("span");
  label.className = "text-sm font-semibold";
  label.textContent = state.selectedCommitOid
    ? t("Commit #{commit} farkları", {commit: state.selectedCommitOid.slice(0,8)})
    : t("Kaydedilmemiş değişiklikler");
  const deltaAdd = document.createElement("span");
  deltaAdd.className = "badge badge-verified mono";
  deltaAdd.textContent = `+${added}`;
  const deltaDel = document.createElement("span");
  deltaDel.className = "badge badge-danger mono";
  deltaDel.textContent = `-${removed}`;
  left.append(label, deltaAdd, deltaDel);

  const right = document.createElement("div");
  right.className = "row";

  if (state.selectedCommitOid) {
    const wtBtn = document.createElement("button");
    wtBtn.type = "button";
    wtBtn.className = "btn btn-sm btn-ghost";
    wtBtn.textContent = t("Çalışma Ağacı Diff");
    wtBtn.addEventListener("click", () => actions.onClearCommitView());
    right.appendChild(wtBtn);
  } else {
    const refresh = document.createElement("button");
    refresh.type = "button";
    refresh.className = "btn btn-sm";
    refresh.textContent = t("Yerel değişiklikleri yenile");
    refresh.addEventListener("click", actions.onClearCommitView);
    right.append(refresh);
  }

  const switcher = document.createElement("div");
  switcher.className = "mode-switch";

  const unifiedBtn = document.createElement("button");
  unifiedBtn.type = "button";
  unifiedBtn.className = !currentDiffSplitMode ? "mode-tab active" : "mode-tab";
  unifiedBtn.textContent = t("Birleşik");
  unifiedBtn.addEventListener("click", () => {
    currentDiffSplitMode = false;
    actions.onRerender();
  });

  const splitBtn = document.createElement("button");
  splitBtn.type = "button";
  splitBtn.className = currentDiffSplitMode ? "mode-tab active" : "mode-tab";
  splitBtn.appendChild(createIcon("columns", { size: 12 }));
  const splitLbl = document.createElement("span");
  splitLbl.textContent = t("Yan Yana");
  splitBtn.appendChild(splitLbl);
  splitBtn.addEventListener("click", () => {
    currentDiffSplitMode = true;
    actions.onRerender();
  });

  switcher.append(unifiedBtn, splitBtn);
  right.appendChild(switcher);

  header.append(left, right);
  pane.appendChild(header);
  if (!state.selectedCommitOid) {
    const summary = document.createElement("details");
    const summaryLabel = document.createElement("summary");
    summaryLabel.textContent = t("Değişen dosyalar");
    summary.append(summaryLabel);
    const groups = [
      [t("Yeni"), [...new Set([...(state.repoStatus?.added ?? []), ...(state.repoStatus?.untracked ?? [])])]],
      [t("Düzenlenen"), state.repoStatus?.modified ?? []],
      [t("Silinen"), state.repoStatus?.deleted ?? []],
    ];
    for (const [label, paths] of groups) {
      if (!paths.length) continue;
      const heading = document.createElement("h3");
      heading.textContent = `${label} (${paths.length})`;
      const list = document.createElement("ul");
      list.className = "time-machine-file-list";
      for (const path of paths) {
        const entry = document.createElement("li");
        entry.textContent = path;
        list.append(entry);
      }
      summary.append(heading, list);
    }
    if (!groups.some(([, paths]) => paths.length)) {
      const empty = document.createElement("p");
      empty.textContent = state.repoStatus ? t("Kaydedilecek dosya değişikliği yok.") : t("Dosya durumu yükleniyor…");
      summary.append(empty);
    }
    pane.append(summary);
  }
  pane.appendChild(renderDiffElement(state.repoDiff, { splitMode: currentDiffSplitMode }));
  return pane;
}

/**
 * Render Zone 3 Code Mode (`#workspace-content`).
 *
 * @param {HTMLElement | null} container
 * @param {object} activeRepo
 * @param {object} state
 * @param {object} actions
 */
export function renderCodeView(container, activeRepo, state, actions) {
  if (!container || !activeRepo) {
    return;
  }

  const fragment = document.createDocumentFragment();
  fragment.appendChild(buildCodeToolbar(activeRepo, state, actions));

  if (state.activeCodeTab === "commits") {
    fragment.appendChild(buildCommitsTab(state, actions));
  } else if (state.activeCodeTab === "diff") {
    fragment.appendChild(buildDiffTab(state, actions));
  } else {
    fragment.appendChild(buildFilesTab(activeRepo, state, actions));
  }

  container.replaceChildren(fragment);
}
