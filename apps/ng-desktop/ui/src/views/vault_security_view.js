import { t } from "../i18n.js";
import { identity } from "../identity.js";
import { memberRoles } from "./inspector.js";
/**
 * Backup Vault (`.ngbak` & Server Snapshots) and Security / Key Center
 * (Identity summary, Invite Bundle export, Recovery Kit creation,
 * Strict Signing Mode & epoch policy rotation, member invite/revoke, Safety Numbers).
 */

import { createIcon } from "../icons.js";
import { formatUnixTime } from "../security_popover.js";

let latestInviteBundleJson = "";
let pendingRevokeHash = null;

function inviteStatusMeta(status) {
  switch (status) {
    case "active":
      return { cls: "badge badge-verified", label: t("Etkin") };
    case "expired":
      return { cls: "badge badge-warning", label: t("Süresi doldu") };
    case "revoked":
      return { cls: "badge badge-danger", label: t("İptal edildi") };
    case "exhausted":
      return { cls: "badge badge-info", label: t("Kullanıldı") };
    default:
      return { cls: "badge", label: String(status || "") };
  }
}

function inviteAuditLabel(action) {
  switch (action) {
    case "issued":
      return t("Oluşturuldu");
    case "accepted":
      return t("Kabul edildi");
    case "revoked":
      return t("İptal edildi");
    default:
      return String(action || "");
  }
}

function buildInviteGrantsCard(activeRepo, state, actions) {
  const card = document.createElement("div");
  card.className = "card invite-grants-card";

  const head = document.createElement("div");
  head.className = "card-header";
  const title = document.createElement("h2");
  title.className = "card-title";
  title.appendChild(createIcon("clock", { size: 16 }));
  const tSpan = document.createElement("span");
  tSpan.textContent = t("Süreli davetler ve iptal");
  title.appendChild(tSpan);

  const refreshBtn = document.createElement("button");
  refreshBtn.type = "button";
  refreshBtn.className = "btn btn-sm";
  refreshBtn.textContent = t("Yenile");
  refreshBtn.addEventListener("click", () => actions.onRefreshInviteGrants?.());
  head.append(title, refreshBtn);

  const body = document.createElement("div");
  body.className = "card-body stack-sm";

  const notice = document.createElement("p");
  notice.className = "text-xs text-muted";
  notice.textContent = t(
    "Kullanılmamış bir daveti iptal etmek daha önce katılmış üyeleri çıkarmaz; mevcut üyeyi çıkarmak için erişimini iptal edin.",
  );
  body.appendChild(notice);

  const form = document.createElement("form");
  form.className = "stack-sm invite-grant-form";

  const grid = document.createElement("div");
  grid.className = "form-grid";

  const roleWrap = document.createElement("div");
  roleWrap.className = "field";
  const roleLabel = document.createElement("label");
  roleLabel.className = "field-label";
  roleLabel.htmlFor = "grant-role-select";
  roleLabel.textContent = t("Rol");
  const roleSel = document.createElement("select");
  roleSel.id = "grant-role-select";
  roleSel.className = "select";
  for (const [val, lbl] of [
    ["Member", t("Üye")],
    ["ReadOnly", t("Salt okunur")],
    ["Moderator", t("Moderatör")],
    ["Admin", t("Yönetici")],
  ]) {
    const opt = document.createElement("option");
    opt.value = val;
    opt.textContent = lbl;
    roleSel.appendChild(opt);
  }
  roleWrap.append(roleLabel, roleSel);

  const ttlWrap = document.createElement("div");
  ttlWrap.className = "field";
  const ttlLabel = document.createElement("label");
  ttlLabel.className = "field-label";
  ttlLabel.htmlFor = "grant-ttl-select";
  ttlLabel.textContent = t("Geçerlilik süresi");
  const ttlSel = document.createElement("select");
  ttlSel.id = "grant-ttl-select";
  ttlSel.className = "select";
  for (const [hours, lbl] of [
    ["1", t("1 saat")],
    ["24", t("24 saat")],
    ["168", t("7 gün")],
    ["720", t("30 gün")],
  ]) {
    const opt = document.createElement("option");
    opt.value = hours;
    opt.textContent = lbl;
    if (hours === "24") opt.selected = true;
    ttlSel.appendChild(opt);
  }
  ttlWrap.append(ttlLabel, ttlSel);

  const usesWrap = document.createElement("div");
  usesWrap.className = "field";
  const usesLabel = document.createElement("label");
  usesLabel.className = "field-label";
  usesLabel.htmlFor = "grant-uses-input";
  usesLabel.textContent = t("Kullanım hakkı");
  const usesInput = document.createElement("input");
  usesInput.id = "grant-uses-input";
  usesInput.type = "number";
  usesInput.className = "input";
  usesInput.min = "1";
  usesInput.max = "100";
  usesInput.value = "1";
  usesInput.required = true;
  usesWrap.append(usesLabel, usesInput);

  const noteWrap = document.createElement("div");
  noteWrap.className = "field";
  const noteLabel = document.createElement("label");
  noteLabel.className = "field-label";
  noteLabel.htmlFor = "grant-note-input";
  noteLabel.textContent = t("Davet notu (isteğe bağlı)");
  const noteInput = document.createElement("input");
  noteInput.id = "grant-note-input";
  noteInput.type = "text";
  noteInput.className = "input";
  noteInput.maxLength = 160;
  noteWrap.append(noteLabel, noteInput);

  grid.append(roleWrap, ttlWrap, usesWrap, noteWrap);

  const audWrap = document.createElement("div");
  audWrap.className = "field";
  const audLabel = document.createElement("label");
  audLabel.className = "field-label";
  audLabel.htmlFor = "grant-audience-input";
  audLabel.textContent = t("Hedef kimlik paketi (isteğe bağlı)");
  const audInput = document.createElement("textarea");
  audInput.id = "grant-audience-input";
  audInput.className = "textarea mono";
  audInput.rows = 2;
  audWrap.append(audLabel, audInput);

  const createBtn = document.createElement("button");
  createBtn.type = "submit";
  createBtn.className = "btn btn-primary";
  createBtn.textContent = t("Süreli davet oluştur");

  form.append(grid, audWrap, createBtn);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    createBtn.disabled = true;
    try {
      const created = await actions.onCreateInviteGrant?.(
        roleSel.value,
        Number(ttlSel.value),
        Number(usesInput.value),
        audInput.value.trim() || null,
        noteInput.value.trim() || null,
      );
      if (created) {
        noteInput.value = "";
        audInput.value = "";
        usesInput.value = "1";
      }
    } finally {
      createBtn.disabled = false;
    }
  });
  body.appendChild(form);

  const grants = Array.isArray(state.inviteGrants) ? state.inviteGrants : [];
  if (grants.length === 0) {
    const empty = document.createElement("div");
    empty.className = "text-sm text-muted";
    empty.textContent = t("Henüz süreli davet oluşturulmadı.");
    body.appendChild(empty);
  } else {
    const tWrap = document.createElement("div");
    tWrap.className = "audit-table-wrap";
    const table = document.createElement("table");
    table.className = "data-table";
    const thead = document.createElement("thead");
    const hr = document.createElement("tr");
    for (const col of [
      t("Davet"),
      t("Rol"),
      t("Kapsam"),
      t("Kullanım"),
      t("Bitiş"),
      t("Durum"),
      t("İşlem"),
    ]) {
      const th = document.createElement("th");
      th.textContent = col;
      hr.appendChild(th);
    }
    thead.appendChild(hr);
    const tbody = document.createElement("tbody");
    for (const grant of grants) {
      const tr = document.createElement("tr");

      const idTd = document.createElement("td");
      const idWrap = document.createElement("div");
      idWrap.className = "stack-xs";
      const labelEl = document.createElement("span");
      labelEl.textContent = grant.note || grant.invite_id.slice(0, 8);
      const codeEl = document.createElement("span");
      codeEl.className = "mono text-xs text-muted";
      codeEl.textContent = grant.invite_id.slice(0, 8);
      idWrap.append(labelEl, codeEl);
      idTd.appendChild(idWrap);

      const roleTd = document.createElement("td");
      roleTd.textContent = memberRoles[grant.role]?.label || String(grant.role);

      const scopeTd = document.createElement("td");
      scopeTd.className = "text-xs";
      scopeTd.textContent = grant.audience_pubkey_hash ? t("Hedefe bağlı") : t("Açık");

      const useTd = document.createElement("td");
      useTd.className = "mono text-xs";
      useTd.textContent = `${grant.used_count}/${grant.max_uses}`;

      const expTd = document.createElement("td");
      expTd.className = "mono text-xs text-muted";
      expTd.textContent = formatUnixTime(grant.expires_at_unix);

      const statusTd = document.createElement("td");
      const meta = inviteStatusMeta(grant.status);
      const sBadge = document.createElement("span");
      sBadge.className = meta.cls;
      sBadge.textContent = meta.label;
      statusTd.appendChild(sBadge);

      const actTd = document.createElement("td");
      const actWrap = document.createElement("div");
      actWrap.className = "row-wrap";
      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "btn btn-sm";
      copyBtn.textContent = t("Kodu kopyala");
      copyBtn.addEventListener("click", () =>
        actions.onCopyText(grant.grant_code, t("Davet kodu")),
      );
      actWrap.appendChild(copyBtn);
      if (grant.status !== "revoked") {
        const revBtn = document.createElement("button");
        revBtn.type = "button";
        revBtn.className = "btn btn-sm btn-danger";
        revBtn.textContent = t("İptal et");
        revBtn.addEventListener("click", () =>
          actions.onRevokeInviteGrant?.(grant.invite_id, "manual"),
        );
        actWrap.appendChild(revBtn);
      }
      actTd.appendChild(actWrap);

      tr.append(idTd, roleTd, scopeTd, useTd, expTd, statusTd, actTd);
      tbody.appendChild(tr);
    }
    table.append(thead, tbody);
    tWrap.appendChild(table);
    body.appendChild(tWrap);
  }

  const auditEntries = Array.isArray(state.inviteAudit) ? state.inviteAudit : [];
  const auditDetails = document.createElement("details");
  auditDetails.className = "invite-audit-details";
  const auditSummary = document.createElement("summary");
  auditSummary.textContent = t("Davet denetim kaydı ({count})", { count: auditEntries.length });
  auditDetails.appendChild(auditSummary);
  if (auditEntries.length === 0) {
    const emptyA = document.createElement("p");
    emptyA.className = "text-xs text-muted";
    emptyA.textContent = t("Henüz davet denetim kaydı yok.");
    auditDetails.appendChild(emptyA);
  } else {
    const list = document.createElement("div");
    list.className = "stack-xs";
    for (const entry of auditEntries) {
      const row = document.createElement("div");
      row.className = "kv-row text-xs";
      const left = document.createElement("span");
      left.textContent = `${inviteAuditLabel(entry.action)} · ${entry.invite_id.slice(0, 8)}`;
      const right = document.createElement("span");
      right.className = "mono text-muted";
      right.textContent = `${formatUnixTime(entry.timestamp_unix)}${entry.detail ? ` · ${entry.detail}` : ""}`;
      row.append(left, right);
      list.appendChild(row);
    }
    auditDetails.appendChild(list);
  }
  body.appendChild(auditDetails);

  card.append(head, body);
  return card;
}

function makeKvRow(key, value, mono = false) {
  const row = document.createElement("div");
  row.className = "kv-row";
  const k = document.createElement("span");
  k.className = "kv-key";
  k.textContent = key;
  const v = document.createElement("span");
  v.className = mono ? "kv-val mono" : "kv-val";
  v.textContent = String(value);
  row.append(k, v);
  return row;
}

/**
 * Render Backup Vault view (`activeMode === "vault"`).
 *
 * @param {HTMLElement | null} container
 * @param {object | null} activeRepo
 * @param {object} state
 * @param {object} actions
 */
export function renderVaultView(container, activeRepo, state, actions) {
  if (!container) {
    return;
  }

  const wrap = document.createElement("div");
  wrap.className = "panel-scroll";

  // Card 1: Server Snapshots Timeline
  const snapCard = document.createElement("div");
  snapCard.className = "card";

  const snapHead = document.createElement("div");
  snapHead.className = "card-header";
  const snapTitle = document.createElement("h2");
  snapTitle.className = "card-title";
  snapTitle.appendChild(createIcon("clock", { size: 16 }));
  const stText = document.createElement("span");
  stText.textContent = t("Sunucudaki yedekler ({count})", {count: state.snapshots.length});
  snapTitle.appendChild(stText);

  const refreshBtn = document.createElement("button");
  refreshBtn.type = "button";
  refreshBtn.className = "btn btn-sm";
  refreshBtn.appendChild(createIcon("refresh", { size: 13 }));
  const rLbl = document.createElement("span");
  rLbl.textContent = t("Yenile");
  refreshBtn.appendChild(rLbl);
  refreshBtn.addEventListener("click", () => actions.onRefreshSnapshots());

  snapHead.append(snapTitle, refreshBtn);

  const snapBody = document.createElement("div");
  snapBody.className = "card-body";

  const createForm = document.createElement("form");
  createForm.className = "row";
  const labelInput = document.createElement("input");
  labelInput.type = "text";
  labelInput.className = "input";
  labelInput.placeholder = t("Yeni snapshot etiketi (ör. v1.0-release-hazir)");
  labelInput.setAttribute("aria-label", t("Snapshot etiketi"));
  labelInput.required = true;

  const createBtn = document.createElement("button");
  createBtn.type = "submit";
  createBtn.className = "btn btn-primary";
  createBtn.appendChild(createIcon("plus", { size: 14 }));
  const cLbl = document.createElement("span");
  cLbl.textContent = t("Sunucuda yedek oluştur");
  createBtn.appendChild(cLbl);

  createForm.append(labelInput, createBtn);
  createForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const label = labelInput.value.trim();
    if (!label) {
      return;
    }
    createBtn.disabled = true;
    try {
      await actions.onCreateSnapshot(label);
      labelInput.value = "";
    } finally {
      createBtn.disabled = false;
    }
  });
  snapBody.appendChild(createForm);

  if (state.snapshots.length === 0) {
    const emptySnap = document.createElement("div");
    emptySnap.className = "text-sm text-muted";
    emptySnap.textContent = t("Henüz kayıtlı sunucu snapshot noktası yok.");
    snapBody.appendChild(emptySnap);
  } else {
    const tableWrap = document.createElement("div");
    tableWrap.className = "audit-table-wrap";
    const table = document.createElement("table");
    table.className = "data-table";

    const thead = document.createElement("thead");
    const hr = document.createElement("tr");
    for (const col of [t("Etiket"), t("Manifest"), t("Zaman"), t("Snapshot ID")]) {
      const th = document.createElement("th");
      th.textContent = col;
      hr.appendChild(th);
    }
    thead.appendChild(hr);

    const tbody = document.createElement("tbody");
    for (const snap of state.snapshots) {
      const tr = document.createElement("tr");

      const lblTd = document.createElement("td");
      lblTd.textContent = snap.label || t("Şifreli etiket (yerel anahtar mevcut değil)");

      const seqTd = document.createElement("td");
      seqTd.className = "mono";
      seqTd.textContent = `#${snap.manifest_seq}`;

      const timeTd = document.createElement("td");
      timeTd.className = "mono text-xs text-muted";
      timeTd.textContent = formatUnixTime(snap.created_at_unix);

      const idTd = document.createElement("td");
      idTd.className = "mono text-xs text-secondary break-all";
      idTd.textContent = snap.snapshot_id;

      tr.append(lblTd, seqTd, timeTd, idTd);
      tbody.appendChild(tr);
    }

    table.append(thead, tbody);
    tableWrap.appendChild(table);
    snapBody.appendChild(tableWrap);
  }

  snapCard.append(snapHead, snapBody);
  if (activeRepo?.sync_mode === "Server") wrap.appendChild(snapCard);

  // Two-column grid: Export .ngbak + Offline Restore
  const grid = document.createElement("div");
  grid.className = "two-col-grid";

  // Card 2: Export Cold Backup
  const exportCard = document.createElement("div");
  exportCard.className = "card";
  const exportHead = document.createElement("div");
  exportHead.className = "card-header";
  const exportTitle = document.createElement("h2");
  exportTitle.className = "card-title";
  exportTitle.appendChild(createIcon("archive", { size: 16 }));
  const et = document.createElement("span");
  et.textContent = t("Yedeği bu cihaza kaydet");
  exportTitle.appendChild(et);
  exportHead.appendChild(exportTitle);

  const exportBody = document.createElement("form");
  exportBody.className = "card-body";
  const exportHint = document.createElement("div");
  exportHint.className = "text-xs text-muted";
  exportHint.textContent =
    t("Bu cihazın erişebildiği ve doğrulayabildiği proje verileri şifreli bir .ngbak dosyasına yazılır. Kurtarma kitinizi ayrı saklayın.");

  const outField = document.createElement("div");
  outField.className = "field";
  const outLabel = document.createElement("label");
  outLabel.className = "field-label";
  outLabel.htmlFor = "vault-export-path";
  outLabel.textContent = t("Çıktı Dosya Yolu");
  const outInput = document.createElement("input");
  outInput.id = "vault-export-path";
  outInput.type = "text";
  outInput.className = "input mono";
  outInput.placeholder = `${activeRepo?.repo_name ?? "proje"}.ngbak`;
  outInput.required = true;
  outField.append(outLabel, outInput);

  const exportBtn = document.createElement("button");
  exportBtn.type = "submit";
  exportBtn.className = "btn btn-primary";
  exportBtn.appendChild(createIcon("download", { size: 14 }));
  const expLbl = document.createElement("span");
  expLbl.textContent = t("Yedek dosyası oluştur");
  exportBtn.appendChild(expLbl);

  exportBody.appendChild(exportHint);
  if (activeRepo?.has_uncommitted_changes) {
    const localChanges = document.createElement("p");
    localChanges.className = "status-banner status-banner--warning";
    localChanges.textContent = t("Bu cihazda kaydedilmemiş değişiklikler var. Bu değişiklikler proje yedeğine dahil edilmez.");
    exportBody.appendChild(localChanges);
  }
  exportBody.append(outField, exportBtn);
  exportBody.addEventListener("submit", async (event) => {
    event.preventDefault();
    const outFile = outInput.value.trim();
    if (!outFile) {
      return;
    }
    if (!window.confirm(t("Şifreli proje yedeği belirttiğiniz konuma yazılsın mı?"))) return;
    exportBtn.disabled = true;
    try {
      await actions.onExportColdBackup(outFile);
    } finally {
      exportBtn.disabled = false;
    }
  });
  exportCard.append(exportHead, exportBody);

  // Card 3: Offline Restore
  const restoreCard = document.createElement("div");
  restoreCard.className = "card";
  const restoreHead = document.createElement("div");
  restoreHead.className = "card-header";
  const restoreTitle = document.createElement("h2");
  restoreTitle.className = "card-title";
  restoreTitle.appendChild(createIcon("upload", { size: 16 }));
  const rt = document.createElement("span");
  rt.textContent = t("Yedekten geri yükle");
  restoreTitle.appendChild(rt);
  restoreHead.appendChild(restoreTitle);

  const restoreBody = document.createElement("form");
  restoreBody.className = "card-body";
  const restoreHint = document.createElement("div");
  restoreHint.className = "text-xs text-muted";
  restoreHint.textContent =
    t("Bir yedek dosyası ve kurtarma kiti seçin. Dosyalar seçtiğiniz boş klasöre yazılır.");

  function makeField(id, labelText, type, placeholder, folderPicker = false) {
    const f = document.createElement("div");
    f.className = "field";
    const l = document.createElement("label");
    l.className = "field-label";
    l.htmlFor = id;
    l.textContent = labelText;
    const inp = document.createElement("input");
    inp.id = id;
    inp.type = type;
    if (type === "password") inp.autocomplete = "off";
    inp.className = type === "password" ? "input" : "input mono";
    inp.placeholder = placeholder;
    inp.required = true;
    f.appendChild(l);
    if (folderPicker) {
      const row = document.createElement("div");
      row.className = "path-input-row";
      row.appendChild(inp);
      const pickBtn = document.createElement("button");
      pickBtn.type = "button";
      pickBtn.className = "btn btn-sm";
      pickBtn.appendChild(createIcon("folder", { size: 13 }));
      const pickLabel = document.createElement("span");
      pickLabel.textContent = t("Klasör Seç...");
      pickBtn.appendChild(pickLabel);
      pickBtn.addEventListener("click", async () => {
        const path = await actions.onPickFolder();
        if (path) {
          inp.value = path;
        }
      });
      row.appendChild(pickBtn);
      f.appendChild(row);
    } else {
      f.appendChild(inp);
    }
    return { field: f, input: inp };
  }

  const bakField = makeField(
    "vault-restore-backup",
    t(".ngbak Arşiv Yolu"),
    "text",
    "C:\\yedek\\depo.ngbak",
  );
  const kitField = makeField(
    "vault-restore-kit",
    t("Kurtarma kiti dosyası"),
    "text",
    "C:\\yedek\\recovery-kit.json",
  );
  const passField = makeField(
    "vault-restore-pass",
    t("Kurtarma kiti parolası"),
    "password",
    t("Parolanızı girin"),
  );
  const destField = makeField(
    "vault-restore-dest",
    t("Hedef Klasör"),
    "text",
    "C:\\projeler\\kurtarilan-depo",
    true,
  );

  const restoreBtn = document.createElement("button");
  restoreBtn.type = "submit";
  restoreBtn.className = "btn btn-success";
  restoreBtn.appendChild(createIcon("shield-check", { size: 14 }));
  const resLbl = document.createElement("span");
  resLbl.textContent = t("Geri yükle");
  restoreBtn.appendChild(resLbl);

  restoreBody.append(
    restoreHint,
    bakField.field,
    kitField.field,
    passField.field,
    destField.field,
    restoreBtn,
  );
  restoreBody.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!window.confirm(t("Yedekteki proje seçtiğiniz boş klasöre geri yüklensin mi?"))) {
      passField.input.value = "";
      return;
    }
    restoreBtn.disabled = true;
    try {
      await actions.onRestoreColdBackup({
        backupFile: bakField.input.value.trim(),
        recoveryKitPath: kitField.input.value.trim(),
        passphrase: passField.input.value,
        destDir: destField.input.value.trim(),
      });
    } finally {
      passField.input.value = "";
      restoreBtn.disabled = false;
    }
  });
  restoreCard.append(restoreHead, restoreBody);

  if (activeRepo) grid.appendChild(exportCard);
  grid.appendChild(restoreCard);
  wrap.appendChild(grid);
  container.replaceChildren(wrap);
}

/**
 * Render Security & Key Center view (`activeMode === "security"`).
 *
 * @param {HTMLElement | null} container
 * @param {object | null} activeRepo
 * @param {object} state
 * @param {object} actions
 */
export function renderSecurityView(container, activeRepo, state, actions, section) {
  const admin = state.members.some(m => m.is_self && m.role === "Admin");
  if (!container) {
    return;
  }

  const wrap = document.createElement("div");
  wrap.className = "panel-scroll";

  // Card 1: Identity & Key Overview
  const idCard = document.createElement("div");
  idCard.className = "card";
  const idHead = document.createElement("div");
  idHead.className = "card-header";
  const idTitle = document.createElement("h2");
  idTitle.className = "card-title";
  idTitle.appendChild(createIcon("key", { size: 16, className: "text-green" }));
  const idT = document.createElement("span");
  idT.textContent = t("Kimlik doğrulama ayrıntıları");
  idTitle.appendChild(idT);
  idHead.appendChild(idTitle);

  const idBody = document.createElement("div");
  idBody.className = "card-body";

  if (!state.identity) {
    const warn = document.createElement("div");
    warn.className = "status-banner status-banner--warning";
    warn.appendChild(createIcon("alert-triangle", { size: 14 }));
    const txt = document.createElement("span");
    txt.textContent =
      t("Henüz yerel bir kök kimlik oluşturulmadı. Başlangıç ekranından veya Ayarlar bölümünden kimliğinizi oluşturun.");
    warn.appendChild(txt);
    idBody.appendChild(warn);
  } else {
    const list = document.createElement("div");
    list.className = "kv-list";
    list.append(
      makeKvRow(t("Kısa Parmak İzi"), state.identity.short_fingerprint, true),
      makeKvRow(t("Genel Anahtar Özeti"), state.identity.pubkey_hash, true),
      makeKvRow(t("Kök Kimlik Kasada"), state.identity.has_root_identity ? t("Mevcut") : t("Yok")),
      makeKvRow(t("PQC Takımı"), state.identity.pqc_suite, true),
    );
    idBody.appendChild(list);

    const copyRow = document.createElement("div");
    copyRow.className = "row-wrap";
    const copyPubBtn = document.createElement("button");
    copyPubBtn.type = "button";
    copyPubBtn.className = "btn btn-sm";
    copyPubBtn.appendChild(createIcon("copy", { size: 13 }));
    const cpl = document.createElement("span");
    cpl.textContent = t("Genel Anahtar Özetini Kopyala");
    copyPubBtn.appendChild(cpl);
    copyPubBtn.addEventListener("click", () =>
      actions.onCopyText(state.identity.pubkey_hash, t("Genel anahtar özeti")),
    );
    copyRow.appendChild(copyPubBtn);
    idBody.appendChild(copyRow);
  }
  idCard.append(idHead, idBody);
  const identityDetails = document.createElement("details");
  const identityLabel = document.createElement("summary");
  identityLabel.textContent = t("Kimlik ve güvenlik kanıtları");
  identityDetails.append(identityLabel, idCard);

  // Two-col grid: Invite Bundle Export + Recovery Kit Creation
  const topGrid = document.createElement("div");
  topGrid.className = "two-col-grid";

  const inviteExportCard = document.createElement("div");
  inviteExportCard.className = "card";
  const ieHead = document.createElement("div");
  ieHead.className = "card-header";
  const ieTitle = document.createElement("h2");
  ieTitle.className = "card-title";
  ieTitle.appendChild(createIcon("user-plus", { size: 16 }));
  const iet = document.createElement("span");
  iet.textContent = t("Kimlik paketini paylaş");
  ieTitle.appendChild(iet);
  ieHead.appendChild(ieTitle);

  const ieBody = document.createElement("form");
  ieBody.className = "card-body";
  const ieOut = document.createElement("input");
  ieOut.type = "text";
  ieOut.className = "input mono";
  ieOut.placeholder = t("İsteğe bağlı çıktı dosya yolu (davet.json)");
  ieOut.setAttribute("aria-label", t("Davet paketi dosya yolu"));

  const ieBtnRow = document.createElement("div");
  ieBtnRow.className = "row-wrap";
  const ieBtn = document.createElement("button");
  ieBtn.type = "submit";
  ieBtn.className = "btn btn-primary";
  ieBtn.disabled = !state.identity;
  ieBtn.textContent = t("Davet JSON Oluştur");
  ieBtnRow.appendChild(ieBtn);

  ieBody.append(ieOut, ieBtnRow);
  if (latestInviteBundleJson) {
    const pre = document.createElement("pre");
    pre.className = "code-snippet-box";
    pre.textContent = latestInviteBundleJson;
    const copyInv = document.createElement("button");
    copyInv.type = "button";
    copyInv.className = "btn btn-sm";
    copyInv.appendChild(createIcon("copy", { size: 13 }));
    const cil = document.createElement("span");
    cil.textContent = t("JSON Kopyala");
    copyInv.appendChild(cil);
    copyInv.addEventListener("click", () =>
      actions.onCopyText(latestInviteBundleJson, t("Davet paketi")),
    );
    ieBody.append(pre, copyInv);
  }
  ieBody.addEventListener("submit", async (event) => {
    event.preventDefault();
    ieBtn.disabled = true;
    try {
      const json = await actions.onExportInviteBundle(ieOut.value.trim() || null);
      if (json) {
        latestInviteBundleJson = json;
        actions.onRerender();
      }
    } finally {
      ieBtn.disabled = !state.identity;
    }
  });
  inviteExportCard.append(ieHead, ieBody);

  const kitCard = document.createElement("div");
  kitCard.className = "card";
  const kitHead = document.createElement("div");
  kitHead.className = "card-header";
  const kitTitle = document.createElement("h2");
  kitTitle.className = "card-title";
  kitTitle.appendChild(createIcon("lock", { size: 16 }));
  const kt = document.createElement("span");
  kitTitle.id = "recovery-kit-heading";
  kitTitle.tabIndex = -1;
  kt.textContent = t("Kurtarma kitini hazırla");
  kitTitle.appendChild(kt);
  kitHead.appendChild(kitTitle);

  const kitBody = document.createElement("form");
  kitBody.className = "card-body";
  const kitHint = document.createElement("div");
  kitHint.className = "text-xs text-muted";
  kitHint.textContent =
    t("Kök kimliğiniz Argon2id ile şifrelenerek belirtilen yola 0600 izinleriyle kaydedilir.");

  const kitPath = document.createElement("input");
  kitPath.type = "text";
  kitPath.className = "input mono";
  kitPath.placeholder = t("Çıktı yolu (ör. C:\\guvenli\\recovery-kit.json)");
  kitPath.setAttribute("aria-label", t("Kurtarma kiti dosya yolu"));
  kitPath.required = true;

  const kitPass = document.createElement("input");
  kitPass.type = "password";
  kitPass.className = "input";
  kitPass.placeholder = t("Güçlü parola");
  kitPass.setAttribute("aria-label", t("Kurtarma kiti parolası"));
  kitPass.required = true;

  const kitPassConfirm = document.createElement("input");
  kitPassConfirm.type = "password";
  kitPassConfirm.className = "input";
  kitPassConfirm.placeholder = t("Parola tekrarı");
  kitPassConfirm.setAttribute("aria-label", t("Kurtarma kiti parola tekrarı"));
  kitPassConfirm.required = true;

  const kitErr = document.createElement("div");
  kitErr.className = "text-xs text-red";
  kitErr.hidden = true;

  const kitBtn = document.createElement("button");
  kitBtn.type = "submit";
  kitBtn.className = "btn btn-success";
  kitBtn.disabled = !state.identity?.has_root_identity;
  kitBtn.textContent = t("Kurtarma Kiti Kaydet");

  kitBody.append(kitHint, kitPath, kitPass, kitPassConfirm, kitErr, kitBtn);
  kitBody.addEventListener("submit", async (event) => {
    event.preventDefault();
    kitErr.hidden = true;
    if (!kitPass.value) {
      kitErr.textContent = t("Parola boş olamaz.");
      kitErr.hidden = false;
      return;
    }
    if (kitPass.value !== kitPassConfirm.value) {
      kitErr.textContent = t("Parolalar eşleşmiyor.");
      kitErr.hidden = false;
      return;
    }
    kitBtn.disabled = true;
    try {
      await actions.onExportRecoveryKit(kitPass.value, kitPath.value.trim());
      kitPass.value = "";
      kitPassConfirm.value = "";
    } finally {
      kitBtn.disabled = !state.identity?.has_root_identity;
    }
  });
  kitCard.append(kitHead, kitBody);

  topGrid.append(inviteExportCard, kitCard);
  if (section === "device") wrap.appendChild(topGrid);

  // Repo Policy, Strict Signing Mode & Membership
  if (activeRepo) {


    // Strict Mode & Policy Card
    const policyCard = document.createElement("div");
    policyCard.className = "card";
    const polHead = document.createElement("div");
    polHead.className = "card-header";
    const polTitle = document.createElement("h2");
    polTitle.className = "card-title";
    polTitle.appendChild(createIcon("shield", { size: 16 }));
    const pt = document.createElement("span");
    pt.textContent = t("Geçmiş ve imzalama");
    polTitle.appendChild(pt);
    polHead.appendChild(polTitle);

    const polBody = document.createElement("form");
    polBody.className = "card-body";

    const socialField = document.createElement("div");
    socialField.className = "field";
    const sLbl = document.createElement("label");
    sLbl.className = "field-label";
    sLbl.htmlFor = "sec-social-policy";
    sLbl.textContent = t("Sosyal Geçmiş Politikası");
    const socialSelect = document.createElement("select");
    socialSelect.id = "sec-social-policy";
    socialSelect.className = "select";
    for (const [val, txt] of [
      ["FromJoin", t("Katılım Sonrası (from-join)")],
      ["Full", t("Tam Geçmiş (full)")],
    ]) {
      const opt = document.createElement("option");
      opt.value = val;
      opt.textContent = txt;
      socialSelect.appendChild(opt);
    }
    socialSelect.value = activeRepo.social_history_policy === "full" ? "Full" : "FromJoin";
    socialField.append(sLbl, socialSelect);

    const codeField = document.createElement("div");
    codeField.className = "field";
    const cLbl = document.createElement("label");
    cLbl.className = "field-label";
    cLbl.htmlFor = "sec-code-policy";
    cLbl.textContent = t("Kod Geçmişi Politikası");
    const codeSelect = document.createElement("select");
    codeSelect.id = "sec-code-policy";
    codeSelect.className = "select";
    for (const [val, txt] of [
      ["Full", t("Tam Geçmiş (full)")],
      ["FreshBaseline", t("Yeni Başlangıç Çizgisi (fresh-baseline)")],
    ]) {
      const opt = document.createElement("option");
      opt.value = val;
      opt.textContent = txt;
      codeSelect.appendChild(opt);
    }
    codeSelect.value =
      activeRepo.code_history_policy === "fresh-baseline" ? "FreshBaseline" : "Full";
    codeField.append(cLbl, codeSelect);

    const strictRow = document.createElement("label");
    strictRow.className = "checkbox-row";
    const strictCheck = document.createElement("input");
    strictCheck.type = "checkbox";
    strictCheck.checked = activeRepo.strict_human_presence === true;
    const strictText = document.createElement("span");
    strictText.textContent = t("Paylaşımda insan onayını zorunlu tut");
    strictRow.append(strictCheck, strictText);

    const polNote = document.createElement("div");
    polNote.className = "text-xs text-muted";
    polNote.textContent =
      t("Bu değişiklik yeni bir imzalı üyelik dönemi başlatır. Yalnızca yöneticiler değiştirebilir.");

    const polBtn = document.createElement("button");
    polBtn.type = "submit";
    polBtn.className = "btn btn-primary";
    polBtn.textContent = t("Ayarları güncelle");

    const consent = document.createElement("label");
    const approve = document.createElement("input");
    approve.type = "checkbox";
    approve.required = true;
    consent.append(approve, t("Yeni paylaşım kurallarını onaylıyorum."));
    polBody.append(socialField, codeField, strictRow, polNote);
    if (admin) polBody.append(consent, polBtn);
    else socialSelect.disabled = codeSelect.disabled = strictCheck.disabled = true;
    for (const control of [socialSelect, codeSelect, strictCheck]) {
      control.addEventListener("change", () => { approve.checked = false; });
    }
    polBody.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!admin || !approve.checked) return;
      polBtn.disabled = true;
      try {
        await actions.onUpdateRepoPolicy({
          social_history: socialSelect.value,
          code_history: codeSelect.value,
          strict_human_presence: strictCheck.checked,
        });
      } finally {
        polBtn.disabled = false;
      }
    });
    policyCard.append(polHead, polBody);

    // Invite Member Card
    const inviteCard = document.createElement("div");
    inviteCard.className = "card";
    const invHead = document.createElement("div");
    invHead.className = "card-header";
    const invTitle = document.createElement("h2");
    invTitle.className = "card-title";
    invTitle.appendChild(createIcon("user-plus", { size: 16 }));
    const it = document.createElement("span");
    invTitle.id = "member-admission-heading";
    invTitle.tabIndex = -1;
    it.textContent = t("Üye davet et");
    invTitle.appendChild(it);
    invHead.appendChild(invTitle);

    const invBody = document.createElement("form");
    invBody.className = "card-body";
    const invJson = document.createElement("textarea");
    invJson.className = "textarea mono";
    invJson.placeholder = t("Arkadaşınızın dışa aktardığı davet paketi JSON içeriğini yapıştırın");
    invJson.setAttribute("aria-label", t("Davet JSON içeriği"));
    invJson.required = true;

    const roleSelect = document.createElement("select");
    roleSelect.className = "select";
    roleSelect.setAttribute("aria-label", t("Üye rolü"));
    for (const [val, txt] of [
      ["Member", t("Üye")],
      ["ReadOnly", t("Salt okunur")],
      ["Admin", t("Yönetici")],
    ]) {
      const opt = document.createElement("option");
      opt.value = val;
      opt.textContent = txt;
      roleSelect.appendChild(opt);
    }

    const invBtn = document.createElement("button");
    invBtn.type = "submit";
    invBtn.className = "btn btn-success";
    invBtn.textContent = t("Proje erişimi ver");

    const guide = document.createElement("p");
    guide.textContent = t("Davet ettiğiniz kişinin kimlik paketini doğrudan ondan alın. Paket size tanımadığınız bir yoldan ulaştıysa güvenilir başka bir kanaldan kimliği doğrulayın. Seçtiğiniz rol proje erişimini belirler.");
    const confirmLabel = document.createElement("label");
    confirmLabel.className = "checkbox-row";
    const confirmed = document.createElement("input");
    confirmed.id = "invite-identity-confirm";
    confirmed.type = "checkbox";
    confirmed.required = true;
    confirmLabel.append(confirmed, t("Bu paketin doğru kişiye ait olduğunu doğruladım."));
    invJson.addEventListener("input", () => {
      confirmed.checked = false;
    });
    invBody.append(guide, invJson, roleSelect, confirmLabel, invBtn);
    invBody.addEventListener("submit", async (event) => {
      event.preventDefault();
      const raw = invJson.value.trim();
      if (!raw || !confirmed.checked) {
        return;
      }
      invBtn.disabled = true;
      try {
        if (await actions.onInviteMember(raw, roleSelect.value)) {
          invJson.value = "";
          confirmed.checked = false;
        }
      } finally {
        invBtn.disabled = false;
      }
    });
    inviteCard.append(invHead, invBody);

    if (section === "invite" && admin) {
      wrap.append(inviteCard);
      wrap.append(buildInviteGrantsCard(activeRepo, state, actions));
      if (activeRepo.sync_mode === "P2p") {
        const link = document.createElement("button");
        link.className = "btn";
        link.textContent = t("Üyelikten sonra katılım bağlantısını paylaş");
        link.addEventListener("click", () => actions.onSettings("p2p"));
        wrap.append(link);
      }
    }
    if (section === "policy") wrap.append(policyCard);

    // Members & Safety Numbers Verification Cards
    const membersCard = document.createElement("div");
    membersCard.className = "card";
    const memHead = document.createElement("div");
    memHead.className = "card-header";
    const memTitle = document.createElement("h2");
    memTitle.className = "card-title";
    memTitle.appendChild(createIcon("users", { size: 16 }));
    const mt = document.createElement("span");
    mt.textContent = t("Ekip Üyeleri ve Güvenlik Numaraları ({count})", {count: state.members.length});
    memTitle.appendChild(mt);
    memHead.appendChild(memTitle);

    const memBody = document.createElement("div");
    memBody.className = "card-body";

    if (state.members.length === 0) {
      const emptyM = document.createElement("div");
      emptyM.className = "text-sm text-muted";
      emptyM.textContent = t("Kayıtlı üye bulunamadı.");
      memBody.appendChild(emptyM);
    } else {
      const grid = document.createElement("div");
      grid.className = "two-col-grid";

      for (const member of state.members) {
        const card = document.createElement("div");
        card.className = "member-row";

        const top = document.createElement("div");
        top.className = "member-row-top";
        const hashWrap = document.createElement("div");
        hashWrap.className = "row";
        const hash = document.createElement("span");
        hash.className = "mono text-xs font-semibold";
        if (state.settingsTarget === member.user_pubkey_hash) {
          card.classList.add("verify-target");
          card.tabIndex = -1;
        }
        const person = identity(member, state);
        hash.textContent = `${person.name} ${person.handle} · ${member.member_tag || member.user_pubkey_hash.slice(0, 16)}`;
        hashWrap.appendChild(hash);
        if (member.is_self) {
          const self = document.createElement("span");
          self.className = "badge badge-info";
          self.textContent = t("Sen");
          hashWrap.appendChild(self);
        }

        const role = document.createElement("span");
        role.className = member.role === "Admin" ? "badge badge-verified" : "badge";
        role.textContent = memberRoles[member.role]?.label || t("Rol doğrulanamadı");
        top.append(hashWrap, role);

        const dev = document.createElement("div");
        dev.className = "text-xs text-muted";
        dev.textContent = t("{count} cihaz", {count: Number(member.device_count ?? 0)});

        const safetyRow = document.createElement("div");
        safetyRow.className = "member-safety-row";
        const sn = document.createElement("div");
        sn.className = "safety-number";
        sn.textContent = member.safety_number || "—";
        const cp = document.createElement("button");
        cp.type = "button";
        cp.className = "btn btn-ghost btn-icon";
        cp.setAttribute("aria-label", t("Güvenlik numarasını kopyala"));
        cp.appendChild(createIcon("copy", { size: 13 }));
        cp.addEventListener("click", () =>
          actions.onCopyText(member.safety_number, t("Güvenlik numarası")),
        );
        safetyRow.append(sn, cp);

        card.append(top, dev, safetyRow);

        if (admin && !member.is_self) {
          const actionRow = document.createElement("div");
          actionRow.className = "row-wrap";
          if (pendingRevokeHash === member.user_pubkey_hash) {
            const confirmBtn = document.createElement("button");
            confirmBtn.type = "button";
            confirmBtn.className = "btn btn-sm btn-danger";
            confirmBtn.textContent = t("İptali Onayla");
            confirmBtn.addEventListener("click", async () => {
              confirmBtn.disabled = true;
              try {
                await actions.onRevokeMember(member.user_pubkey_hash);
              } finally {
                pendingRevokeHash = null;
                actions.onRerender();
              }
            });
            const cancelBtn = document.createElement("button");
            cancelBtn.type = "button";
            cancelBtn.className = "btn btn-sm btn-ghost";
            cancelBtn.textContent = t("Vazgeç");
            cancelBtn.addEventListener("click", () => {
              pendingRevokeHash = null;
              actions.onRerender();
            });
            actionRow.append(confirmBtn, cancelBtn);
          } else {
            const revBtn = document.createElement("button");
            revBtn.type = "button";
            revBtn.className = "btn btn-sm btn-danger";
            revBtn.appendChild(createIcon("user-minus", { size: 12 }));
            const rl = document.createElement("span");
            rl.textContent = t("Erişimi İptal Et");
            revBtn.appendChild(rl);
            revBtn.addEventListener("click", () => {
              pendingRevokeHash = member.user_pubkey_hash;
              actions.onRerender();
            });
            actionRow.appendChild(revBtn);
          }
          card.appendChild(actionRow);
        }

        grid.appendChild(card);
      }

      memBody.appendChild(grid);
    }

    membersCard.append(memHead, memBody);
    if (section === "security") wrap.appendChild(membersCard);
  }

  if (["device", "security"].includes(section)) wrap.appendChild(identityDetails);
  container.replaceChildren(wrap);
}
