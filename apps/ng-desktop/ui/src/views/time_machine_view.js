import { LABELS } from "../labels.js";
/**
 * AI safety net with working-tree summaries and explicit, recoverable undo.
 */

import { createIcon } from "../icons.js";
import { renderDiffElement } from "./code_view.js";

function makeChangeCard(titleText, paths, icon, className = "") {
  const card = document.createElement("section");
  card.className = ["card", className].filter(Boolean).join(" ");
  const head = document.createElement("div");
  head.className = "card-header";
  const title = document.createElement("h3");
  title.className = "card-title";
  title.appendChild(createIcon(icon, { size: 15 }));
  const label = document.createElement("span");
  label.textContent = titleText;
  title.appendChild(label);
  const count = document.createElement("span");
  count.className = "nav-badge";
  count.textContent = String(paths.length);
  head.append(title, count);
  card.appendChild(head);

  const body = document.createElement("div");
  body.className = "card-body";
  if (paths.length === 0) {
    const empty = document.createElement("span");
    empty.className = "text-xs text-muted";
    empty.textContent = "Yok";
    body.appendChild(empty);
  } else {
    const list = document.createElement("ul");
    list.className = "time-machine-file-list";
    for (const path of paths) {
      const item = document.createElement("li");
      item.className = "mono";
      item.textContent = path;
      list.appendChild(item);
    }
    body.appendChild(list);
  }
  card.appendChild(body);
  return card;
}

function buildSummary(activeRepo, state, actions) {
  const card = document.createElement("section");
  card.className = "card";
  const head = document.createElement("div");
  head.className = "card-header";
  const title = document.createElement("h2");
  title.className = "card-title";
  title.appendChild(createIcon("shield-check", { size: 16 }));
  const titleText = document.createElement("span");
  titleText.textContent = "Yerel değişiklikler";
  title.appendChild(titleText);
  const refresh = document.createElement("button");
  refresh.type = "button";
  refresh.className = "btn btn-sm";
  refresh.appendChild(createIcon("refresh", { size: 13 }));
  const refreshLabel = document.createElement("span");
  refreshLabel.textContent = "Özeti Yenile";
  refresh.appendChild(refreshLabel);
  refresh.addEventListener("click", () => actions.getAiChangeSummary(activeRepo.repo_id));
  head.append(title, refresh);
  card.appendChild(head);

  const body = document.createElement("div");
  body.className = "card-body stack";
  const summary = state.aiChangeSummary;
  if (!summary) {
    const message = document.createElement("p");
    message.className = "text-sm text-secondary";
    message.textContent = "Değişiklik özeti yükleniyor…";
    body.appendChild(message);
  } else {
    const total = new Set([
      ...(summary.added ?? []),
      ...(summary.modified ?? []),
      ...(summary.deleted ?? []),
      ...(summary.untracked ?? []),
    ]).size;
    const totals = document.createElement("div");
    totals.className = "time-machine-totals";
    totals.textContent =
      `${total} dosya değişti, +${summary.added_lines} / -${summary.removed_lines} satır`;
    body.appendChild(totals);
    body.append(
      makeChangeCard("Yeni", summary.added ?? [], "plus"),
      makeChangeCard("Değiştirildi", summary.modified ?? [], "file-code"),
      makeChangeCard("Silindi", summary.deleted ?? [], "x"),
      makeChangeCard("Takip edilmiyor", summary.untracked ?? [], "file-text"),
    );
    const note = document.createElement("p");
    note.className = "text-xs text-muted";
    note.textContent =
      "Özet çalışma ağacındaki tüm yerel değişiklikleri gösterir; değişikliğin kaynağını tek başına belirlemez.";
    body.appendChild(note);
  }

  const actionsRow = document.createElement("div");
  actionsRow.className = "row-wrap";
  const approve = document.createElement("button");
  approve.type = "button";
  approve.className = "btn btn-primary";
  approve.appendChild(createIcon("upload", { size: 14 }));
  const approveLabel = document.createElement("span");
  approveLabel.textContent = LABELS.saveChanges;
  approve.appendChild(approveLabel);
  approve.disabled = !state.aiChangeSummary || !["added", "modified", "deleted", "untracked"].some(
    key => state.aiChangeSummary[key]?.length,
  );
  approve.addEventListener("click", actions.onOpenSaveChanges);
  actionsRow.appendChild(approve);
  body.appendChild(actionsRow);
  card.appendChild(body);
  return card;
}

function buildRestoreCard(activeRepo, state, actions) {
  const card = document.createElement("section");
  card.className = "card";
  const head = document.createElement("div");
  head.className = "card-header";
  const title = document.createElement("h2");
  title.className = "card-title";
  title.appendChild(createIcon("clock", { size: 16 }));
  const titleText = document.createElement("span");
  titleText.textContent = LABELS.recovery;
  title.appendChild(titleText);
  head.appendChild(title);

  const body = document.createElement("div");
  body.className = "card-body stack";
  const hint = document.createElement("p");
  hint.className = "text-sm text-secondary";
  hint.textContent =
    "Seçtiğiniz sürüm yalnızca bu cihaza uygulanır. Kaydedilmemiş değişiklikler önce yerel bir kurtarma kaydına alınır.";
  body.appendChild(hint);

  const select = document.createElement("select");
  select.className = "select mono";
  select.setAttribute("aria-label", "Geri dönülecek sürüm");
  const commits = Array.isArray(state.commitHistory) ? state.commitHistory : [];
  const olderCommits = commits.filter(
    (commit) => commit.oid && commit.oid !== state.repoStatus?.head_oid,
  );
  for (const commit of olderCommits) {
    const option = document.createElement("option");
    option.value = commit.oid;
    option.textContent = commit.message_summary || commit.short_oid;
    select.appendChild(option);
  }

  const preview = document.createElement("button");
  preview.type = "button";
  preview.className = "btn";
  preview.textContent = "Sürümü önizle";
  preview.disabled = olderCommits.length === 0;
  const previewRegion = document.createElement("div");
  previewRegion.className = "stack";
  let previewTarget = null;
  let previewRequest = 0;
  const restore = document.createElement("button");
  restore.type = "button";
  restore.className = "btn btn-danger";
  restore.disabled = true;
  restore.appendChild(createIcon("history", { size: 14 }));
  const restoreLabel = document.createElement("span");
  restoreLabel.textContent = "Seçilen sürüme geri dön";
  restore.appendChild(restoreLabel);
  select.addEventListener("change", () => {
    previewRequest += 1;
    previewTarget = null;
    restore.disabled = true;
    previewRegion.replaceChildren();
  });
  preview.addEventListener("click", async () => {
    const request = ++previewRequest;
    const target = select.value;
    previewTarget = null;
    restore.disabled = true;
    previewRegion.textContent = "Önizleme yükleniyor…";
    try {
      const diff = await actions.previewRestore(activeRepo.repo_id, target);
      if (request !== previewRequest) return;
      const caption = document.createElement("p");
      caption.textContent = diff ? "Son kayda göre uygulanacak farklar" : "Kayıtlı dosyalarda fark yok.";
      previewRegion.replaceChildren(caption);
      if (diff) previewRegion.append(renderDiffElement(diff));
      previewTarget = target;
      restore.disabled = false;
    } catch {
      if (request === previewRequest) previewRegion.textContent = "Önizleme alınamadı. Yeniden deneyin.";
    }
  });
  restore.addEventListener("click", async () => {
    const target = previewTarget;
    if (!target) {
      return;
    }
    if (typeof globalThis.confirm !== "function") {
      actions.onShowError(new Error("Geri alma için onay iletişim kutusu kullanılamıyor."));
      return;
    }
    if (!globalThis.confirm(
      "Seçilen sürüm bu cihaza uygulansın mı? Kaydedilmemiş çalışma önce yerel kurtarma kaydına alınacak.",
    )) {
      return;
    }
    restore.disabled = true;
    try {
      await actions.restoreTimeMachineCommit(activeRepo.repo_id, target);
    } finally {
      restore.disabled = previewTarget !== target;
    }
  });
  body.append(select, preview, previewRegion, restore);
  if (olderCommits.length === 0) {
    const empty = document.createElement("div");
    empty.className = "text-xs text-muted";
    empty.textContent = "Geri dönülebilecek eski bir sürüm yok.";
    body.appendChild(empty);
  }
  card.append(head, body);
  return card;
}

/**
 * Render file-change review and an explicit, recoverable commit restore flow.
 *
 * @param {HTMLElement | null} container
 * @param {object | null} activeRepo
 * @param {object} state
 * @param {object} actions
 */
export function renderTimeMachineView(container, activeRepo, state, actions) {
  if (!container) {
    return;
  }
  const wrap = document.createElement("div");
  wrap.className = "panel-scroll stack";
  if (!activeRepo) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = "Zaman Makinesi için önce bir depo seçin.";
    wrap.appendChild(empty);
  } else {
    wrap.append(
      buildSummary(activeRepo, state, actions),
      buildRestoreCard(activeRepo, state, actions),
    );
  }
  container.replaceChildren(wrap);
}
