import { t } from "../i18n.js";
import { LABELS } from "../labels.js";
/**
 * AI safety net with working-tree summaries and explicit, recoverable undo.
 */

import { createIcon } from "../icons.js";
import { renderDiffElement } from "./code_view.js";

function changeGroup(title, paths, icon) {
  const group = document.createElement("section");
  group.className = "change-group";
  const heading = document.createElement("h3");
  heading.className = "card-title";
  heading.append(createIcon(icon, { size: 15 }), `${title} · ${paths.length}`);
  const list = document.createElement("ul");
  list.className = "time-machine-file-list";
  for (const path of paths) {
    const item = document.createElement("li");
    item.textContent = path;
    list.append(item);
  }
  group.append(heading, list);
  return group;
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
  titleText.textContent = t("Yerel değişiklikler");
  title.appendChild(titleText);
  const refresh = document.createElement("button");
  refresh.type = "button";
  refresh.className = "btn btn-sm";
  refresh.appendChild(createIcon("refresh", { size: 13 }));
  const refreshLabel = document.createElement("span");
  refreshLabel.textContent = t("Özeti Yenile");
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
    message.textContent = t("Değişiklik özeti yükleniyor…");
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
      t("{count} dosya değişti, +{added} / -{removed} satır", {count: total, added: summary.added_lines, removed: summary.removed_lines});
    body.appendChild(totals);
    if (!total) totals.textContent = t("Kaydedilmemiş değişiklik yok.");
    for (const [title, paths, icon] of [
      [t("Yeni"), summary.added, "plus"],
      [t("Değiştirildi"), summary.modified, "file-code"],
      [t("Silindi"), summary.deleted, "x"],
      [t("Henüz kaydedilmedi"), summary.untracked, "file-text"],
    ]) {
      if (paths?.length) body.append(changeGroup(title, paths, icon));
    }
    const note = document.createElement("p");
    note.className = "text-xs text-muted";
    note.textContent =
      t("Bu cihazdaki tüm değişiklikler listelenir. Bunları kimin yaptığı bu özetten belirlenemez.");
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
    t("Seçtiğiniz sürüm yalnızca bu cihaza uygulanır. Kaydedilmemiş değişiklikler önce yerel bir kurtarma kaydına alınır.");
  body.appendChild(hint);

  const select = document.createElement("select");
  select.className = "select mono";
  select.setAttribute("aria-label", t("Geri dönülecek sürüm"));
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
  preview.textContent = t("Sürümü önizle");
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
  restoreLabel.textContent = t("Seçilen sürüme geri dön");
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
    previewRegion.textContent = t("Önizleme yükleniyor…");
    try {
      const diff = await actions.previewRestore(activeRepo.repo_id, target);
      if (request !== previewRequest) return;
      const caption = document.createElement("p");
      caption.textContent = diff ? t("Son kayda göre uygulanacak farklar") : t("Kayıtlı dosyalarda fark yok.");
      previewRegion.replaceChildren(caption);
      if (diff) previewRegion.append(renderDiffElement(diff));
      previewTarget = target;
      restore.disabled = false;
    } catch {
      if (request === previewRequest) previewRegion.textContent = t("Önizleme alınamadı. Yeniden deneyin.");
    }
  });
  restore.addEventListener("click", async () => {
    const target = previewTarget;
    if (!target) {
      return;
    }
    if (typeof globalThis.confirm !== "function") {
      actions.onShowError(new Error(t("Geri alma için onay iletişim kutusu kullanılamıyor.")));
      return;
    }
    if (!globalThis.confirm(
      t("Seçilen sürüm bu cihaza uygulansın mı? Kaydedilmemiş çalışma önce yerel kurtarma kaydına alınacak."),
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
  if (olderCommits.length) body.append(select, preview, previewRegion, restore);
  if (olderCommits.length === 0) {
    const empty = document.createElement("div");
    empty.className = "text-xs text-muted";
    empty.textContent = t("Önceki bir sürüme dönebilmek için en az iki kayıt gerekir.");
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
    empty.textContent = t("Geri yükleme seçeneklerini görmek için bir proje açın.");
    wrap.appendChild(empty);
  } else {
    wrap.append(
      buildSummary(activeRepo, state, actions),
      buildRestoreCard(activeRepo, state, actions),
    );
  }
  container.replaceChildren(wrap);
}
