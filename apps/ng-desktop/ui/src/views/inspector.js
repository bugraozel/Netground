import { t } from "../i18n.js";
import { identity, avatar, profileStatus } from "../identity.js";
/**
 * Zone 4 Collapsible Right Context Inspector:
 * Automatically switches between Team Members / Roles / Safety Numbers (Chat Mode)
 * and live Zero-Trust Cryptographic Proof Summary (Code Mode).
 */

import { createIcon } from "../icons.js";
import { createVerificationBadge, formatUnixTime } from "../security_popover.js";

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

export function buildProfileExchange(member, state, actions) {
  const details = document.createElement("details");
  const summary = document.createElement("summary");
  summary.textContent = t("Profil onayı");
  const repoId = state.activeRepoId;
  const label = document.createElement("label");
  label.textContent = member.can_confirm_profiles ? t("Üyeden gelen istek kodu") : t("Yöneticiden gelen onay kodu");
  const input = document.createElement("textarea");
  input.className = "input";
  input.rows = 2;
  input.spellcheck = false;
  label.appendChild(input);
  const handover = document.createElement("details");
  const handoverTitle = document.createElement("summary");
  handoverTitle.textContent = t("Onay görevini devret");
  const handoverLabel = document.createElement("label");
  handoverLabel.textContent = t("Yeni onay cihazının yönetici kimlik kodu");
  const handoverInput = document.createElement("textarea");
  handoverInput.className = "input";
  handoverInput.rows = 2;
  handoverInput.spellcheck = false;
  handoverLabel.appendChild(handoverInput);
  const handoverNote = document.createElement("p");
  handoverNote.className = "text-xs text-muted";
  handoverNote.textContent = t("Devir eşitlenince onayları yeni cihaz yapar.");
  handover.append(handoverTitle, handoverNote, handoverLabel);
  const feedback = document.createElement("p");
  feedback.setAttribute("role", "status");
  const note = document.createElement("p");
  note.className = "text-xs text-muted";
  note.textContent = t("İstekler proje eşitlenirken iletilir. Mevcut kullanıcı adın yeni bir onay gelene kadar aktif kalır.");
  const manual = document.createElement("details");
  const manualTitle = document.createElement("summary");
  manualTitle.textContent = t("Elle kod aktar");
  manual.append(manualTitle, label);
  const buttons = document.createElement("div");
  buttons.className = "row";
  const copy = document.createElement("button");
  copy.type = "button";
  copy.className = "btn";
  copy.hidden = true;
  const result = document.createElement("textarea");
  result.readOnly = true;
  result.rows = 2;
  result.className = "input";
  result.hidden = true;
  result.setAttribute("aria-label", t("Paylaşılacak profil kodu"));
  let refreshOnClose = false;
  copy.addEventListener("click", () => actions.onCopyText(result.value, t("Profil kodu")));
  details.addEventListener("toggle", async () => {
    if (!details.open && refreshOnClose) {
      refreshOnClose = false;
      try {
        await actions.onRefreshMemberProfiles(repoId);
      } catch (error) {
        feedback.textContent = String(error);
      }
    }
  });

  function addAction(title, action, container = buttons, codeInput = null) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "btn";
    button.textContent = title;
    button.addEventListener("click", async () => {
      if (codeInput && !codeInput.value.trim()) {
        feedback.textContent = t("Önce kodu yapıştır.");
        codeInput.focus();
        return;
      }
      for (const control of details.querySelectorAll("button")) control.disabled = true;
      copy.hidden = true;
      result.hidden = true;
      feedback.textContent = t("İşleniyor…");
      try {
        const exchange = codeInput ? { action, code: codeInput.value } : { action };
        const resultCode = await actions.onExchangeMemberProfile(repoId, exchange);
        if (resultCode) {
          refreshOnClose ||= action === "confirm" || action === "handover";
          result.value = resultCode;
          result.hidden = false;
          copy.textContent = action === "request" ? t("İstek kodunu kopyala") : t("Onay kodunu kopyala");
          copy.hidden = false;
          if (action !== "request") manual.open = true;
          feedback.textContent = action === "request"
            ? t("İstek hazır. Yönetici onayı bekleniyor.")
            : t("Onay kodu hazır.");
        } else {
          await actions.onRefreshMemberProfiles(repoId);
          feedback.textContent = t("Profil kaydı güncellendi.");
        }
      } catch (error) {
        feedback.textContent = String(error);
      } finally {
        for (const control of details.querySelectorAll("button")) control.disabled = false;
      }
    });
    container.appendChild(button);
  }

  addAction(member.can_confirm_profiles ? t("Profilimi onayla") : t("Kullanıcı adını iste"), "request");
  addAction(member.can_confirm_profiles ? t("İsteği onayla") : t("Onayı uygula"), member.can_confirm_profiles ? "confirm" : "import", manual, input);
  addAction(t("Onay kodu hazırla"), "export", manual);
  manual.append(result, copy);
  details.append(summary, note, buttons, manual);
  if (member.can_confirm_profiles) {
    addAction(t("Bu cihaza devret"), "handover", handover, handoverInput);
    details.appendChild(handover);
  }
  if (member.profile_registry_problem) {
    feedback.textContent = t("Profil kaydı doğrulanamadı. Üye kimlikleri ve erişim izinleri kullanılabilir.");
  }
  details.append(feedback);
  return details;
}

export const memberRoles = {
  Moderator: { get label() { return t("Moderatör"); }, get access() { return t("İçeriği görüntüleyebilir, değişiklikleri paylaşabilir ve sohbet mesajlarını gizleyip geri açabilir. Ekip üyeleri güncel Netground sürümünü kullanmalı."); } },
  Admin: { get label() { return t("Yönetici"); }, get access() { return t("İçeriği görüntüleyebilir, değişiklikleri paylaşabilir ve erişimi yönetebilir."); } },
  Member: { get label() { return t("Üye"); }, get access() { return t("İçeriği görüntüleyebilir ve değişiklikleri paylaşabilir."); } },
  ReadOnly: { get label() { return t("Salt okunur"); }, get access() { return t("İçeriği görüntüleyebilir."); } },
};

function buildMemberAccess(member, canManage, isLastAdmin, actions) {
  const details = document.createElement("details");
  const title = document.createElement("summary");
  title.textContent = t("Rolü değiştir");
  const permissions = document.createElement("p");
  permissions.textContent = memberRoles[member.role]?.access ?? t("İzinler doğrulanamadı.");
  details.append(title, permissions);
  if (member.last_role_change_epoch != null) {
    const history = document.createElement("p");
    history.className = "text-xs text-muted";
    history.textContent = t("Son rol değişikliği üyelik kaydı {epoch} ile doğrulandı.", {epoch: member.last_role_change_epoch});
    details.appendChild(history);
  }
  if (!canManage || !memberRoles[member.role]) return details;
  if (isLastAdmin) {
    const note = document.createElement("p");
    note.textContent = t("Projede en az bir yönetici kalmalı.");
    details.appendChild(note);
    return details;
  }
  const form = document.createElement("form");
  form.className = "stack";
  const label = document.createElement("label");
  label.textContent = t("Yeni rol");
  const select = document.createElement("select");
  select.className = "input";
  for (const [role, definition] of Object.entries(memberRoles)) {
    const option = document.createElement("option");
    option.value = role;
    option.textContent = definition.label;
    select.appendChild(option);
  }
  select.value = member.role;
  label.appendChild(select);
  const status = document.createElement("p");
  status.setAttribute("role", "status");
  const save = document.createElement("button");
  save.type = "submit";
  save.className = "btn";
  save.textContent = t("Rol değişikliğini onayla");
  const approval = document.createElement("label");
  const checked = document.createElement("input");
  checked.type = "checkbox";
  checked.required = true;
  approval.append(checked, t("Yeni izinleri kontrol ettim."));
  approval.hidden = true;
  save.disabled = true;
  select.addEventListener("change", () => {
    checked.checked = false;
    approval.hidden = select.value === member.role;
    save.disabled = approval.hidden;
    status.textContent = save.disabled ? "" : memberRoles[select.value].access;
  });
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (save.disabled || !checked.checked) return;
    save.disabled = select.disabled = true;
    status.textContent = t("Rol kaydediliyor…");
    try {
      await actions.onSetMemberRole(member.user_pubkey_hash, select.value);
      actions.closeCard();
    } catch (error) {
      status.textContent = error instanceof Error ? error.message : String(error);
      save.disabled = select.disabled = false;
    }
  });
  form.append(label, status, approval, save);
  details.appendChild(form);
  return details;
}

function taskLabelButton(text, type = "button") {
  const button = document.createElement("button");
  button.type = type;
  button.className = "btn btn-ghost btn-sm";
  button.textContent = text;
  return button;
}

function taskLabelStatus() {
  const status = document.createElement("p");
  status.className = "text-xs text-muted";
  status.setAttribute("role", "status");
  return status;
}

async function saveTaskLabel(actions, change, control, status) {
  control.disabled = true;
  status.textContent = t("Kaydediliyor…");
  try {
    await actions.onUpdateTaskLabels(change);
    status.textContent = t("Kaydedildi.");
    return true;
  } catch (error) {
    status.textContent = String(error?.message ?? error);
    return false;
  } finally {
    control.disabled = false;
  }
}

function buildTaskLabelCatalog(labels, canManage, actions) {
  const details = document.createElement("details");
  details.dataset.taskLabelControl = "catalog";
  const title = document.createElement("summary");
  title.textContent = t("Görev etiketleri");
  details.append(title);
  if (canManage) {
    for (const entry of [null, ...labels]) {
      const form = document.createElement("form");
      form.className = "stack-xs";
      const label = document.createElement("label");
      label.textContent = entry ? t("{label} etiketinin adı", {label: entry.name}) : t("Yeni görev etiketi");
      const input = document.createElement("input");
      input.className = "input";
      input.maxLength = 40;
      input.required = true;
      input.value = entry?.name ?? "";
      label.appendChild(input);
      const submit = taskLabelButton(entry ? t("Adı kaydet") : t("Etiket ekle"), "submit");
      const status = taskLabelStatus();
      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const name = input.value.trim();
        if (!name) {
          status.textContent = t("Bir etiket adı yaz.");
          return;
        }
        const change = entry
          ? { Rename: { id: entry.id, name } }
          : { Create: { id: crypto.randomUUID(), name } };
        await saveTaskLabel(actions, change, submit, status);
      });
      form.append(label, submit);
      if (entry) {
        const remove = taskLabelButton(t("Etiketi kaldır"));
        remove.setAttribute("aria-label", t("{label} etiketini kaldır", {label: entry.name}));
        remove.addEventListener("click", () => {
          if (remove.dataset.confirm) {
            saveTaskLabel(actions, { Delete: { id: entry.id } }, remove, status);
          } else {
            remove.dataset.confirm = "true";
            remove.textContent = t("Tüm üyelerden kaldırmayı onayla");
          }
        });
        form.appendChild(remove);
      }
      form.appendChild(status);
      details.appendChild(form);
    }
  }
  details.open = true;
  return details;
}

function buildTaskLabelAssignments(member, labels, canManage, actions) {
  const section = document.createElement("div");
  section.className = "row-wrap";
  const assigned = labels.filter((label) => label.member_hashes.includes(member.user_pubkey_hash));
  const chips = new Map();
  function showChip(label, visible) {
    chips.get(label.id)?.remove();
    if (!visible) return;
    const chip = document.createElement("span");
    chip.className = "badge";
    chip.textContent = label.name;
    chips.set(label.id, chip);
    section.prepend(chip);
  }
  for (const label of assigned) showChip(label, true);
  if (canManage && labels.length) {
    const details = document.createElement("details");
    details.dataset.taskLabelControl = member.user_pubkey_hash;
    const summary = document.createElement("summary");
    summary.textContent = t("Görev etiketi ata");
    const status = taskLabelStatus();
    details.appendChild(summary);
    const hash = member.user_pubkey_hash.match(/.{2}/g).map((byte) => Number.parseInt(byte, 16));
    for (const entry of labels) {
      const label = document.createElement("label");
      label.className = "row";
      const input = document.createElement("input");
      input.type = "checkbox";
      input.checked = assigned.includes(entry);
      input.addEventListener("change", async () => {
        const assigned = input.checked;
        const change = { Assign: { id: entry.id, member: hash, assigned } };
        if (await saveTaskLabel(actions, change, input, status)) showChip(entry, assigned);
        else input.checked = !assigned;
      });
      label.append(input, entry.name);
      details.appendChild(label);
    }
    details.appendChild(status);
    section.appendChild(details);
  }
  return section;
}

function memberAvatarUrl(state, member) {
  if (!member?.user_pubkey_hash || !Array.isArray(state?.memberAvatars)) return null;
  return state.memberAvatars.find(a => a.user_pubkey_hash === member.user_pubkey_hash)?.data_url || null;
}

function memberActivityText(state, member) {
  const entry = Array.isArray(state?.memberActivity)
    ? state.memberActivity.find(a => a.user_pubkey_hash === member?.user_pubkey_hash)
    : null;
  if (entry?.last_verified_event_unix) {
    return t("Son etkinlik: {time}", { time: formatUnixTime(entry.last_verified_event_unix) });
  }
  return t("Henüz doğrulanmış etkinlik yok");
}

function personRow(member, state) {
  const person = identity(member, state);
  const row = document.createElement("button");
  row.type = "button";
  row.className = "person-row";
  const text = document.createElement("span");
  const name = document.createElement("strong");
  name.textContent = person.name;
  const secondary = document.createElement("span");
  const labels = state.taskLabels.filter(entry => entry.member_hashes.includes(member.user_pubkey_hash));
  secondary.textContent = [person.handle, ...labels.map(entry => entry.name)].filter(Boolean).join(" · ");
  text.append(name, secondary);
  row.append(avatar(person, memberAvatarUrl(state, member)), text);
  row.title = [person.name, secondary.textContent].filter(Boolean).join(" · ");
  if (member.is_self) {
    const self = document.createElement("small");
    self.textContent = t("Sen");
    row.append(self);
  }
  return row;
}

export function renderMemberCard(body, member, state, actions) {
  body.classList.add("person-card");
  const manage = state.members.some(m => m.is_self && m.role === "Admin");
  const last = member.role === "Admin" && state.members.filter(m => m.role === "Admin").length === 1;
  const row = personRow(member, state);
  const heading = document.createElement("div");
  heading.className = "person-row";
  heading.append(...row.childNodes);
  const role = document.createElement("strong");
  role.textContent = memberRoles[member.role]?.label || t("Rol doğrulanamadı");
  const activity = document.createElement("p");
  activity.className = "text-xs text-muted member-activity";
  activity.textContent = memberActivityText(state, member);
  const access = buildMemberAccess(member, manage, last, actions);
  body.append(heading, role, activity, access.querySelector("p"));
  function action(label, handler) {
    const button = taskLabelButton(label);
    button.addEventListener("click", handler);
    body.append(button);
    return button;
  }
  if (member.is_self) action(t("Profilimi düzenle"), () => actions.onSettings("profile"));
  if (manage && !last && access.querySelector("form")) body.append(access);
  if (last) body.append(t("Projede en az bir yönetici kalmalı."));
  body.append(buildTaskLabelAssignments(member, state.taskLabels, manage, actions));
  if (manage && !state.taskLabels.length) action(t("Görev etiketi oluştur"), () => actions.onSettings("labels"));
  const details = document.createElement("details");
  const summary = document.createElement("summary");
  summary.textContent = t("Kimlik ayrıntıları");
  const ref = member.member_tag || member.user_pubkey_hash;
  const copy = taskLabelButton(t("Üye referansını kopyala"));
  copy.addEventListener("click", () => actions.onCopyText(ref, t("Üye referansı")));
  details.append(summary, makeKvRow(t("Üye referansı"), ref, true), copy);
  body.append(details);
  action(t("Kimliği doğrula"), () => actions.onSettings("security", member.user_pubkey_hash));
  if (manage && !member.is_self && !last) {
    const project = state.workspaces.find(item => item.repo_id === state.activeRepoId);
    if (project && member.role !== "Admin") {
      const handoff = action(t("Yöneticiliği devret"), () => {
        const warning = document.createElement("p");
        warning.textContent = t("{name} yönetici olacak. Sen üye olarak kalacaksın.", {name: identity(member, state).name});
        const status = document.createElement("div");
        status.setAttribute("role", "alert");
        body.replaceChildren(heading, warning, makeKvRow(t("Üye referansı"), ref, true), status);
        const cancel = action(t("İptal"), actions.closeCard);
        const confirm = action(t("Devri onayla"), async () => {
          confirm.disabled = cancel.disabled = true;
          try {
            await actions.onTransferAdmin(project, member.user_pubkey_hash);
            actions.closeCard();
          } catch {
            status.textContent = t("Devir yapılamadı. Üye listesini yenileyip tekrar dene.");
            cancel.disabled = false;
            cancel.focus();
          }
        });
        confirm.dataset.confirmTransfer = "";
        confirm.classList.add("btn-danger");
        cancel.focus();
      });
      handoff.dataset.transferAdmin = "";
    }
    if (project) {
      const person = identity(member, state);
      const review = action(t("Ayrılma isteğini incele"), () =>
        actions.onLeaveProject(project, member, [person.name, person.handle].filter(Boolean).join(" ")));
      review.dataset.reviewLeave = "";
    }
    const revoke = action(t("Erişimi kaldır"), async () => {
      if (!revoke.dataset.confirm) {
        revoke.dataset.confirm = "true";
        revoke.textContent = t("Proje erişiminin kaldırılmasını onayla");
        return;
      }
      revoke.disabled = true;
      if (await actions.onRevokeMember(member.user_pubkey_hash)) actions.closeCard();
      else revoke.disabled = false;
    });
    revoke.classList.add("btn-danger");
  }
}

export function buildMembersInspector(state, actions, previousSection, catalog = false) {
  const section = document.createElement("section");
  section.className = "people";
  const self = state.members.find(m => m.is_self);
  const manage = self?.role === "Admin";
  if (catalog && manage) section.append(buildTaskLabelCatalog(state.taskLabels, manage, actions));
  if (catalog && !state.taskLabels.length) section.append(t("Henüz görev etiketi yok."));
  if (manage && !catalog && !(state.activeMode === "settings" && state.settingsTarget === "invite")) {
    const invite = taskLabelButton(t("Üye davet et"));
    invite.prepend(createIcon("user-plus", { size: 16 }));
    invite.addEventListener("click", actions.onOpenMemberAdmission);
    section.append(invite);
  }
  const status = profileStatus(self, state.members);
  if (!catalog && self && (!self.confirmed_profile || (status && status !== t("Kaydedildi")))) {
    const edit = taskLabelButton(status || t("Profilini tamamla"));
    edit.classList.add("profile-notice");
    edit.addEventListener("click", () => actions.onSettings("profile"));
    section.append(edit);
  }
  const search = document.createElement("input");
  search.type = "search";
  search.className = "input";
  search.placeholder = t("Ad veya @kullanıcı ara");
  search.setAttribute("aria-label", t("Üye ara"));
  search.value = previousSection?.querySelector(".people input[type=search]")?.value || "";
  const filters = document.createElement("details");
  const summary = document.createElement("summary");
  summary.textContent = t("Rol ve görev etiketi filtresi");
  filters.append(summary);
  filters.className = "member-filters";
  filters.open = previousSection?.querySelector(".member-filters")?.open || false;
  function select(title, options, key) {
    const el = document.createElement("select");
    el.className = "input";
    el.dataset.filter = key;
    el.setAttribute("aria-label", title);
    el.add(new Option(title, ""));
    for (const [id, label] of options) el.add(new Option(label, id));
    el.value = previousSection?.querySelector(`[data-filter="${key}"]`)?.value || "";
    if (el.selectedIndex === -1) el.selectedIndex = 0;
    el.addEventListener("change", update);
    filters.append(el);
    return el;
  }
  const roles = Object.entries(memberRoles);
  const role = select("Tüm roller", roles.map(([id, def]) => [id, def.label]), "role");
  const label = select("Tüm görev etiketleri", state.taskLabels.map(t => [t.id, t.name]), "label");
  const list = document.createElement("div");
  section.append(search, filters, list);
  function update() {
    list.replaceChildren();
    const fold = str => String(str ?? "").normalize("NFKD").toLowerCase().replace(/[\u0300-\u036f]/g, "").replaceAll("ı", "i");
    const query = fold(search.value.trim());
    for (const key of new Set([...Object.keys(memberRoles), ...state.members.map(m => m.role)])) {
      if (role.value && role.value !== key) continue;
      const matches = state.members.filter(m => {
        const person = identity(m, state);
        return m.role === key &&
          (!label.value || state.taskLabels.some(t => t.id === label.value && t.member_hashes.includes(m.user_pubkey_hash))) &&
          [person.name, person.handle, m.member_tag].some(text => fold(text).includes(query));
      });
      if (!matches.length) continue;
      const heading = document.createElement("h3");
      heading.textContent = `${memberRoles[key]?.label || t("Rol doğrulanamadı")} · ${matches.length}`;
      list.append(heading);
      for (const member of matches) {
        const row = personRow(member, state);
        row.setAttribute("aria-haspopup", "dialog");
        row.addEventListener("click", () => actions.onMemberCard(member));
        row.addEventListener("contextmenu", event => { event.preventDefault(); row.click(); });
        list.append(row);
      }
    }
    if (!list.childElementCount) list.textContent = t("Üye bulunamadı.");
  }
  search.addEventListener("input", update);
  update();
  return section;
}

function buildCryptoProofInspector(state) {
  const fragment = document.createDocumentFragment();
  const proof = state.cryptoProof;

  const proofSection = document.createElement("div");
  proofSection.className = "inspector-section";

  const title = document.createElement("div");
  title.className = "inspector-section-title";
  title.textContent = t("Sıfır Güven Doğrulama");
  proofSection.appendChild(title);

  proofSection.appendChild(
    createVerificationBadge(proof, { compact: false, placement: "top-right" }),
  );

  const list = document.createElement("div");
  list.className = "kv-list";
  list.append(
    makeKvRow(t("Durum"), t(proof?.status_label || "Yerel Değişiklik — İmzalanmadı")),
    makeKvRow(t("İmza Şeması"), proof?.signature_scheme || "Ed25519 + ML-DSA-65", true),
    makeKvRow(
      t("CMT-4 Taahhüdü"),
      proof?.key_commitment_verified === true ? t("Doğrulandı") : t("Doğrulanmadı"),
    ),
    makeKvRow("Epoch", proof && typeof proof.epoch === "number" ? `Epoch ${proof.epoch}` : "—", true),
    makeKvRow(
      t("Manifest Sırası"),
      proof && typeof proof.manifest_seq === "number" ? `#${proof.manifest_seq}` : "—",
      true,
    ),
    makeKvRow("state_root", proof?.state_root_fingerprint || "—", true),
    makeKvRow(
      t("Yazar"),
      proof?.author_pubkey_hash ? String(proof.author_pubkey_hash).slice(0, 16) : "—",
      true,
    ),
    makeKvRow("Commit", proof?.commit_oid ? `#${String(proof.commit_oid).slice(0, 8)}` : "—", true),
    makeKvRow(t("Zaman"), formatUnixTime(proof?.timestamp_unix), true),
    makeKvRow(
      t("Satır Değişimi"),
      `+${Number(proof?.changed_lines_added ?? 0)} / -${Number(proof?.changed_lines_removed ?? 0)}`,
      true,
    ),
  );
  proofSection.appendChild(list);
  fragment.appendChild(proofSection);

  if (state.repoStatus) {
    const wtSection = document.createElement("div");
    wtSection.className = "inspector-section";
    const wtTitle = document.createElement("div");
    wtTitle.className = "inspector-section-title";
    wtTitle.textContent = t("Çalışma Ağacı Durumu");
    const wtList = document.createElement("div");
    wtList.className = "kv-list";
    wtList.append(
      makeKvRow(t("Değişen"), state.repoStatus.modified?.length ?? 0, true),
      makeKvRow(t("Eklenen"), state.repoStatus.added?.length ?? 0, true),
      makeKvRow(t("Silinen"), state.repoStatus.deleted?.length ?? 0, true),
      makeKvRow(t("İzlenmeyen"), state.repoStatus.untracked?.length ?? 0, true),
    );
    wtSection.append(wtTitle, wtList);
    fragment.appendChild(wtSection);
  }

  if (state.selectedFileView) {
    const fileSection = document.createElement("div");
    fileSection.className = "inspector-section";
    const fTitle = document.createElement("div");
    fTitle.className = "inspector-section-title";
    fTitle.textContent = t("Seçili Dosya");
    const fList = document.createElement("div");
    fList.className = "kv-list";
    fList.append(
      makeKvRow(t("Yol"), state.selectedFileView.path, true),
      makeKvRow(t("Boyut"), `${state.selectedFileView.size_bytes} B`, true),
      makeKvRow(t("Satır"), state.selectedFileView.line_count, true),
      makeKvRow(t("Tür"), state.selectedFileView.is_binary ? t("İkili") : t("UTF-8 Metin")),
    );
    fileSection.append(fTitle, fList);
    fragment.appendChild(fileSection);
  }

  return fragment;
}

function buildRepoSummaryInspector(activeRepo) {
  const section = document.createElement("div");
  section.className = "inspector-section";

  const title = document.createElement("div");
  title.className = "inspector-section-title";
  title.textContent = t("Proje bilgileri");
  section.appendChild(title);

  if (!activeRepo) {
    const empty = document.createElement("div");
    empty.className = "text-xs text-muted";
    empty.textContent = t("Seçili proje yok.");
    section.appendChild(empty);
    return section;
  }

  const list = document.createElement("div");
  list.className = "kv-list";
  list.append(
    makeKvRow(t("Proje"), activeRepo.repo_name),
    makeKvRow(t("Bu cihazdaki klasör"), activeRepo.local_path, true),
    makeKvRow(t("Paylaşımda insan onayı"), activeRepo.strict_human_presence ? t("Zorunlu") : t("Zorunlu değil")),
  );
  section.appendChild(list);
  return section;
}

/**
 * Render Zone 4 (`#context-inspector`).
 *
 * @param {HTMLElement | null} container
 * @param {object | null} activeRepo
 * @param {object} state
 * @param {object} actions
 */
export function renderInspector(container, activeRepo, state, actions) {
  if (!container) return;
  container.hidden = !state.inspectorOpen || !activeRepo;
  if (container.hidden) return;

  const focused = container.contains(document.activeElement);
  const previousScroll = container.querySelector(".inspector-scroll")?.scrollTop ?? 0;
  const header = document.createElement("div");
  header.className = "inspector-header";

  const title = document.createElement("div");
  title.className = "inspector-title";
  const inChat = state.activeMode === "chat";
  title.append(createIcon(inChat ? "users" : "panel-right", { size: 16 }),
    inChat ? t("Üyeler") : t("Proje ayrıntıları"));

  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.id = "context-close";
  closeBtn.className = "btn btn-ghost btn-icon";
  closeBtn.setAttribute("aria-label", t("Paneli kapat"));
  closeBtn.appendChild(createIcon("panel-right-close", { size: 15 }));
  closeBtn.addEventListener("click", () => actions.onToggleInspector());

  header.append(title, closeBtn);

  const scroll = document.createElement("div");
  scroll.className = "inspector-scroll";

  if (inChat) {
    const previousSection = container.dataset.project === activeRepo.repo_id ? container : null;
    scroll.appendChild(buildMembersInspector(state, actions, previousSection));
  } else {
    scroll.appendChild(buildRepoSummaryInspector(activeRepo));
  }
  container.dataset.project = activeRepo.repo_id;

  const details = document.createElement("details");
  details.className = "inspector-verification-details";
  details.open = container.querySelector(".inspector-verification-details")?.open ?? (state.uiMode === "expert");
  const summary = document.createElement("summary");
  summary.textContent = t("Doğrulama ayrıntıları");
  const technical = document.createElement("div");
  technical.className = "kv-list";
  technical.append(
    makeKvRow(t("Proje kimliği"), activeRepo.repo_id, true),
    makeKvRow("Epoch", activeRepo.epoch, true),
    makeKvRow(t("Manifest Sırası"), activeRepo.manifest_seq, true),
    makeKvRow(t("Sosyal Sıra"), activeRepo.social_seq, true),
    makeKvRow(t("Sosyal Geçmiş"), activeRepo.social_history_policy, true),
    makeKvRow(t("Kod Geçmişi"), activeRepo.code_history_policy, true),
  );
  details.append(summary, buildCryptoProofInspector(state), technical);
  if (!inChat) scroll.appendChild(details);

  container.replaceChildren(header, scroll);
  scroll.scrollTop = previousScroll;
  if (focused) closeBtn.focus({ preventScroll: true });
}
