/**
 * AI safety net with working-tree summaries and explicit, recoverable undo.
 */

import { createIcon } from "../icons.js";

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
  titleText.textContent = "AI Güvenlik Ağı: Değişiklik Özeti";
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
    message.textContent = "Çalışma ağacı özeti yüklenmedi.";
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
  approveLabel.textContent =
    state.uiMode === "simple" ? "Onayla & Paylaş" : "Commit ve paylaş";
  approve.appendChild(approveLabel);
  approve.addEventListener("click", () => actions.onOpenCommitPushModal());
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
  titleText.textContent = "Zaman Makinesi";
  title.appendChild(titleText);
  head.appendChild(title);

  const body = document.createElement("div");
  body.className = "card-body stack";
  const hint = document.createElement("p");
  hint.className = "text-sm text-secondary";
  hint.textContent =
    "Geri alma, mevcut çalışma ağacını kurtarma referansı oluşturarak seçilen commit'e taşır. Devam etmeden önce hedefi doğrulayın.";
  body.appendChild(hint);

  const select = document.createElement("select");
  select.className = "select mono";
  select.setAttribute("aria-label", "Geri alınacak kayıtlı commit");
  const commits = Array.isArray(state.commitHistory) ? state.commitHistory : [];
  const olderCommits = commits.filter(
    (commit) => commit.oid && commit.oid !== state.repoStatus?.head_oid,
  );
  for (const commit of olderCommits) {
    const option = document.createElement("option");
    option.value = commit.oid;
    option.textContent =
      `#${commit.short_oid} · ${commit.message_summary ?? "Commit"}`;
    select.appendChild(option);
  }

  const restore = document.createElement("button");
  restore.type = "button";
  restore.className = "btn btn-danger";
  restore.disabled = olderCommits.length === 0;
  restore.appendChild(createIcon("history", { size: 14 }));
  const restoreLabel = document.createElement("span");
  restoreLabel.textContent =
    state.uiMode === "simple"
      ? "Beğenmedim — Önceki Çalışan Hâle Geri Al"
      : "Güvenli geri al";
  restore.appendChild(restoreLabel);
  restore.addEventListener("click", async () => {
    const target = select.value;
    if (!target) {
      return;
    }
    if (typeof globalThis.confirm !== "function") {
      actions.onShowError(new Error("Geri alma için onay iletişim kutusu kullanılamıyor."));
      return;
    }
    if (!globalThis.confirm(
      "Seçilen commit'e dönülsün mü? Mevcut çalışma ağacı kurtarma referansıyla korunacak.",
    )) {
      return;
    }
    restore.disabled = true;
    try {
      await actions.restoreTimeMachineCommit(activeRepo.repo_id, target);
    } finally {
      restore.disabled = false;
    }
  });
  body.append(select, restore);
  if (olderCommits.length === 0) {
    const empty = document.createElement("div");
    empty.className = "text-xs text-muted";
    empty.textContent = "Geri dönülebilecek eski bir commit bulunamadı.";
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
