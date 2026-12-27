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

function buildProfileDraftForm(member, state, actions) {
  const details = document.createElement("details");
  const summary = document.createElement("summary");
  summary.textContent = "Profil taslağını düzenle";
  const form = document.createElement("form");
  const nameLabel = document.createElement("label");
  nameLabel.textContent = "Görünen ad";
  const name = document.createElement("input");
  name.className = "input";
  name.required = true;
  name.value = member.profile_draft?.display_name ?? member.confirmed_profile?.display_name ?? state.profileName;
  nameLabel.appendChild(name);

  const usernameLabel = document.createElement("label");
  usernameLabel.textContent = "İstenen kullanıcı adı";
  const username = document.createElement("input");
  username.className = "input";
  username.required = true;
  username.maxLength = 32;
  username.value = member.profile_draft?.requested_username ?? member.confirmed_profile?.requested_username ?? "";
  usernameLabel.appendChild(username);

  const note = document.createElement("p");
  note.className = "text-xs text-muted";
  note.textContent = "Taslağı kaydettikten sonra Profil onayı bölümünden kullanıcı adını iste.";
  const feedback = document.createElement("div");
  feedback.setAttribute("role", "status");
  const save = document.createElement("button");
  save.className = "btn";
  save.type = "submit";
  save.textContent = "Taslağı kaydet";
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    feedback.textContent = "Kaydediliyor…";
    save.disabled = true;
    try {
      await actions.onSaveMemberProfileDraft(state.activeRepoId, name.value, username.value);
      feedback.textContent = "Taslak kaydedildi.";
    } catch (error) {
      feedback.textContent = String(error);
    } finally {
      save.disabled = false;
    }
  });
  form.append(nameLabel, usernameLabel, note, save, feedback);
  details.append(summary, form);
  return details;
}

function buildProfileExchange(member, state, actions) {
  const details = document.createElement("details");
  const summary = document.createElement("summary");
  summary.textContent = "Profil onayı";
  const repoId = state.activeRepoId;
  const label = document.createElement("label");
  label.textContent = member.can_confirm_profiles ? "Üyeden gelen istek kodu" : "Yöneticiden gelen onay kodu";
  const input = document.createElement("textarea");
  input.className = "input";
  input.rows = 2;
  input.spellcheck = false;
  label.appendChild(input);
  const handover = document.createElement("details");
  const handoverTitle = document.createElement("summary");
  handoverTitle.textContent = "Onay görevini devret";
  const handoverLabel = document.createElement("label");
  handoverLabel.textContent = "Yeni onay cihazının yönetici kimlik kodu";
  const handoverInput = document.createElement("textarea");
  handoverInput.className = "input";
  handoverInput.rows = 2;
  handoverInput.spellcheck = false;
  handoverLabel.appendChild(handoverInput);
  const handoverNote = document.createElement("p");
  handoverNote.className = "text-xs text-muted";
  handoverNote.textContent = "Devir eşitlenince onayları yeni cihaz yapar.";
  handover.append(handoverTitle, handoverNote, handoverLabel);
  const feedback = document.createElement("p");
  feedback.setAttribute("role", "status");
  const note = document.createElement("p");
  note.className = "text-xs text-muted";
  note.textContent = "İstekler proje eşitlenirken iletilir. Mevcut kullanıcı adın yeni bir onay gelene kadar aktif kalır.";
  const manual = document.createElement("details");
  const manualTitle = document.createElement("summary");
  manualTitle.textContent = "Elle kod aktar";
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
  result.setAttribute("aria-label", "Paylaşılacak profil kodu");
  let refreshOnClose = false;
  copy.addEventListener("click", () => actions.onCopyText(result.value, "Profil kodu"));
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
        feedback.textContent = "Önce kodu yapıştır.";
        codeInput.focus();
        return;
      }
      for (const control of details.querySelectorAll("button")) control.disabled = true;
      copy.hidden = true;
      result.hidden = true;
      feedback.textContent = "İşleniyor…";
      try {
        const exchange = codeInput ? { action, code: codeInput.value } : { action };
        const resultCode = await actions.onExchangeMemberProfile(repoId, exchange);
        if (resultCode) {
          refreshOnClose ||= action === "confirm" || action === "handover";
          result.value = resultCode;
          result.hidden = false;
          copy.textContent = action === "request" ? "İstek kodunu kopyala" : "Onay kodunu kopyala";
          copy.hidden = false;
          if (action !== "request") manual.open = true;
          feedback.textContent = action === "request"
            ? "İstek hazır. Yönetici onayı bekleniyor."
            : "Onay kodu hazır.";
        } else {
          await actions.onRefreshMemberProfiles(repoId);
          feedback.textContent = "Profil kaydı güncellendi.";
        }
      } catch (error) {
        feedback.textContent = String(error);
      } finally {
        for (const control of details.querySelectorAll("button")) control.disabled = false;
      }
    });
    container.appendChild(button);
  }

  addAction(member.can_confirm_profiles ? "Profilimi onayla" : "Kullanıcı adını iste", "request");
  addAction(member.can_confirm_profiles ? "İsteği onayla" : "Onayı uygula", member.can_confirm_profiles ? "confirm" : "import", manual, input);
  addAction("Onay kodu hazırla", "export", manual);
  manual.append(result, copy);
  details.append(summary, note, buttons, manual);
  if (member.can_confirm_profiles) {
    addAction("Bu cihaza devret", "handover", handover, handoverInput);
    details.appendChild(handover);
  }
  if (member.profile_registry_problem) {
    feedback.textContent = "Profil kaydı doğrulanamadı. Üye kimlikleri ve erişim izinleri kullanılabilir.";
  }
  details.append(feedback);
  return details;
}

const memberRoles = {
  Admin: { label: "Yönetici", access: "İçeriği görüntüleyebilir, değişiklikleri paylaşabilir ve erişimi yönetebilir." },
  Member: { label: "Üye", access: "İçeriği görüntüleyebilir ve değişiklikleri paylaşabilir." },
  ReadOnly: { label: "Salt okunur", access: "İçeriği görüntüleyebilir." },
};

function buildMemberAccess(member, canManage, isLastAdmin, actions) {
  const details = document.createElement("details");
  const title = document.createElement("summary");
  title.textContent = "Erişim";
  const permissions = document.createElement("p");
  permissions.textContent = memberRoles[member.role]?.access ?? "İzinler doğrulanamadı.";
  details.append(title, permissions);
  if (member.last_role_change_epoch != null) {
    const history = document.createElement("p");
    history.className = "text-xs text-muted";
    history.textContent = `Son rol değişikliği üyelik kaydı ${member.last_role_change_epoch} ile doğrulandı.`;
    details.appendChild(history);
  }
  if (!canManage || !memberRoles[member.role]) return details;
  if (isLastAdmin) {
    const note = document.createElement("p");
    note.textContent = "Projede en az bir yönetici kalmalı.";
    details.appendChild(note);
    return details;
  }
  const form = document.createElement("form");
  form.className = "stack";
  const label = document.createElement("label");
  label.textContent = "Yeni rol";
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
  save.textContent = "Rolü kaydet";
  save.disabled = true;
  select.addEventListener("change", () => {
    save.disabled = select.value === member.role;
    status.textContent = save.disabled ? "" : memberRoles[select.value].access;
  });
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (save.disabled) return;
    save.disabled = select.disabled = true;
    status.textContent = "Rol kaydediliyor…";
    try {
      await actions.onSetMemberRole(member.user_pubkey_hash, select.value);
      status.textContent = "Rol kaydedildi.";
    } catch (error) {
      status.textContent = error instanceof Error ? error.message : String(error);
      save.disabled = select.disabled = false;
    }
  });
  form.append(label, status, save);
  details.appendChild(form);
  return details;
}

function buildMembersInspector(state, actions) {
  const section = document.createElement("div");
  section.className = "inspector-section";

  const title = document.createElement("div");
  title.className = "inspector-section-title";
  title.textContent = `Ekip Üyeleri (${state.members.length})`;
  section.appendChild(title);

  if (state.members.length === 0) {
    const empty = document.createElement("div");
    empty.className = "text-xs text-muted";
    empty.textContent = "Üye listesi yüklenmedi veya kimlik henüz başlatılmadı.";
    section.appendChild(empty);
    return section;
  }

  const searchLabel = document.createElement("label");
  searchLabel.textContent = "Üye ara";
  const search = document.createElement("input");
  search.type = "search";
  search.className = "input";
  searchLabel.appendChild(search);
  const results = document.createElement("div");
  results.setAttribute("role", "status");
  results.className = "text-xs text-muted";
  const entries = [];
  section.append(searchLabel, results);
  const canManage = state.members.some((member) => member.is_self && member.role === "Admin");
  const hasOneAdmin = state.members.filter((member) => member.role === "Admin").length === 1;

  for (const member of state.members) {
    const card = document.createElement("div");
    card.className = "member-row";

    const top = document.createElement("div");
    top.className = "member-row-top";

    const idWrap = document.createElement("div");
    idWrap.className = "row";
    const id = document.createElement("span");
    id.className = "text-xs font-semibold";
    const fallback = `Üye ${String(member.member_tag || member.user_pubkey_hash || "").slice(0, 9)}`;
    id.textContent = member.confirmed_profile?.display_name ?? (member.is_self ? (state.profileName || fallback) : fallback);
    idWrap.appendChild(id);
    const handle = member.confirmed_profile ? `@${member.confirmed_profile.requested_username}` : "";
    if (handle) {
      const username = document.createElement("span");
      username.className = "text-xs text-muted";
      username.textContent = handle;
      idWrap.appendChild(username);
    }
    if (member.is_self) {
      const selfTag = document.createElement("span");
      selfTag.className = "badge badge-info";
      selfTag.textContent = "Sen";
      idWrap.appendChild(selfTag);
    }

    const roleBadge = document.createElement("span");
    roleBadge.className =
      member.role === "Admin"
        ? "badge badge-verified"
        : member.role === "ReadOnly"
          ? "badge"
          : "badge badge-info";
    const roleLabel = memberRoles[member.role]?.label;
    roleBadge.textContent = roleLabel && ["Admin", "Member"].includes(member.role)
      ? `${roleLabel} · Düzenleyebilir` : roleLabel ?? "Rol doğrulanamadı";

    top.append(idWrap, roleBadge);

    if (member.member_tag) {
      const tag = document.createElement("button");
      tag.type = "button";
      tag.className = "btn btn-ghost";
      tag.textContent = `Üye etiketi ${member.member_tag.slice(0, 9)}…`;
      tag.title = member.member_tag;
      tag.setAttribute("aria-label", `Üye etiketini kopyala ${member.member_tag}`);
      tag.addEventListener("click", () =>
        actions.onCopyText(member.member_tag, "Üye etiketi"),
      );
      card.append(top, tag);
    } else {
      card.appendChild(top);
    }

    const devices = document.createElement("div");
    devices.className = "text-xs text-muted";
    devices.textContent = `${Number(member.device_count ?? 0)} kayıtlı cihaz`;

    const safetyWrap = document.createElement("div");
    safetyWrap.className = "member-safety-row";

    const safety = document.createElement("div");
    safety.className = "safety-number";
    safety.textContent = member.safety_number || "—";

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "btn btn-ghost btn-icon";
    copyBtn.title = "Güvenlik numarasını kopyala";
    copyBtn.setAttribute("aria-label", "Güvenlik numarasını kopyala");
    copyBtn.appendChild(createIcon("copy", { size: 13 }));
    copyBtn.addEventListener("click", () =>
      actions.onCopyText(member.safety_number, "Güvenlik numarası"),
    );

    safetyWrap.append(safety, copyBtn);
    card.append(buildMemberAccess(member, canManage, hasOneAdmin && member.role === "Admin", actions), devices, safetyWrap);
    if (member.is_self) {
      card.append(buildProfileDraftForm(member, state, actions), buildProfileExchange(member, state, actions));
      if (member.profile_draft && (
        member.profile_draft.display_name !== member.confirmed_profile?.display_name
        || member.profile_draft.requested_username !== member.confirmed_profile?.requested_username
      )) {
        const pending = document.createElement("p");
        pending.className = "text-xs text-muted";
        pending.textContent = `@${member.profile_draft.requested_username} onay bekliyor`;
        card.appendChild(pending);
      }
    }
    entries.push({
      card,
      searchable: [id.textContent.toLocaleLowerCase("tr"), handle, member.member_tag].filter(Boolean).join(" "),
    });
    section.appendChild(card);
  }

  search.addEventListener("input", () => {
    const query = search.value.trim();
    let matches = 0;
    for (const { card, searchable } of entries) {
      card.hidden = !searchable.includes(query.toLocaleLowerCase("tr")) && !searchable.includes(query.toLowerCase());
      if (!card.hidden) matches += 1;
    }
    results.textContent = query ? `${matches} üye bulundu.` : "";
  });

  const note = document.createElement("div");
  note.className = "status-banner status-banner--info";
  note.appendChild(createIcon("info", { size: 14 }));
  const txt = document.createElement("span");
  txt.textContent =
    "Ortadaki adam saldırılarına karşı Güvenlik Numaralarını bant dışı doğrulayın.";
  note.appendChild(txt);
  section.appendChild(note);

  return section;
}

function buildCryptoProofInspector(state) {
  const fragment = document.createDocumentFragment();
  const proof = state.cryptoProof;

  const proofSection = document.createElement("div");
  proofSection.className = "inspector-section";

  const title = document.createElement("div");
  title.className = "inspector-section-title";
  title.textContent = "Sıfır Güven Doğrulama";
  proofSection.appendChild(title);

  proofSection.appendChild(
    createVerificationBadge(proof, { compact: false, placement: "top-right" }),
  );

  const list = document.createElement("div");
  list.className = "kv-list";
  list.append(
    makeKvRow("Durum", proof?.status_label || "Yerel Değişiklik — İmzalanmadı"),
    makeKvRow("İmza Şeması", proof?.signature_scheme || "Ed25519 + ML-DSA-65", true),
    makeKvRow(
      "CMT-4 Taahhüdü",
      proof?.key_commitment_verified === true ? "Doğrulandı" : "Doğrulanmadı",
    ),
    makeKvRow("Epoch", proof && typeof proof.epoch === "number" ? `Epoch ${proof.epoch}` : "—", true),
    makeKvRow(
      "Manifest Sırası",
      proof && typeof proof.manifest_seq === "number" ? `#${proof.manifest_seq}` : "—",
      true,
    ),
    makeKvRow("state_root", proof?.state_root_fingerprint || "—", true),
    makeKvRow(
      "Yazar",
      proof?.author_pubkey_hash ? String(proof.author_pubkey_hash).slice(0, 16) : "—",
      true,
    ),
    makeKvRow("Commit", proof?.commit_oid ? `#${String(proof.commit_oid).slice(0, 8)}` : "—", true),
    makeKvRow("Zaman", formatUnixTime(proof?.timestamp_unix), true),
    makeKvRow(
      "Satır Değişimi",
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
    wtTitle.textContent = "Çalışma Ağacı Durumu";
    const wtList = document.createElement("div");
    wtList.className = "kv-list";
    wtList.append(
      makeKvRow("Değişen", state.repoStatus.modified?.length ?? 0, true),
      makeKvRow("Eklenen", state.repoStatus.added?.length ?? 0, true),
      makeKvRow("Silinen", state.repoStatus.deleted?.length ?? 0, true),
      makeKvRow("İzlenmeyen", state.repoStatus.untracked?.length ?? 0, true),
    );
    wtSection.append(wtTitle, wtList);
    fragment.appendChild(wtSection);
  }

  if (state.selectedFileView) {
    const fileSection = document.createElement("div");
    fileSection.className = "inspector-section";
    const fTitle = document.createElement("div");
    fTitle.className = "inspector-section-title";
    fTitle.textContent = "Seçili Dosya";
    const fList = document.createElement("div");
    fList.className = "kv-list";
    fList.append(
      makeKvRow("Yol", state.selectedFileView.path, true),
      makeKvRow("Boyut", `${state.selectedFileView.size_bytes} B`, true),
      makeKvRow("Satır", state.selectedFileView.line_count, true),
      makeKvRow("Tür", state.selectedFileView.is_binary ? "İkili" : "UTF-8 Metin"),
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
  title.textContent = "Proje bilgileri";
  section.appendChild(title);

  if (!activeRepo) {
    const empty = document.createElement("div");
    empty.className = "text-xs text-muted";
    empty.textContent = "Seçili proje yok.";
    section.appendChild(empty);
    return section;
  }

  const list = document.createElement("div");
  list.className = "kv-list";
  list.append(
    makeKvRow("Proje", activeRepo.repo_name),
    makeKvRow("Bu cihazdaki klasör", activeRepo.local_path, true),
    makeKvRow("Paylaşımda insan onayı", activeRepo.strict_human_presence ? "Zorunlu" : "Zorunlu değil"),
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
    inChat ? "Üyeler" : "Proje ayrıntıları");

  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.id = "context-close";
  closeBtn.className = "btn btn-ghost btn-icon";
  closeBtn.setAttribute("aria-label", "Paneli kapat");
  closeBtn.appendChild(createIcon("panel-right-close", { size: 15 }));
  closeBtn.addEventListener("click", () => actions.onToggleInspector());

  header.append(title, closeBtn);

  const scroll = document.createElement("div");
  scroll.className = "inspector-scroll";

  if (inChat) scroll.appendChild(buildMembersInspector(state, actions));
  else scroll.appendChild(buildRepoSummaryInspector(activeRepo));

  const details = document.createElement("details");
  details.className = "inspector-verification-details";
  details.open = container.querySelector(".inspector-verification-details")?.open ?? (state.uiMode === "expert");
  const summary = document.createElement("summary");
  summary.textContent = "Doğrulama ayrıntıları";
  const technical = document.createElement("div");
  technical.className = "kv-list";
  technical.append(
    makeKvRow("Proje kimliği", activeRepo.repo_id, true),
    makeKvRow("Epoch", activeRepo.epoch, true),
    makeKvRow("Manifest Sırası", activeRepo.manifest_seq, true),
    makeKvRow("Sosyal Sıra", activeRepo.social_seq, true),
    makeKvRow("Sosyal Geçmiş", activeRepo.social_history_policy, true),
    makeKvRow("Kod Geçmişi", activeRepo.code_history_policy, true),
  );
  details.append(summary, buildCryptoProofInspector(state), technical);
  scroll.appendChild(details);

  container.replaceChildren(header, scroll);
  scroll.scrollTop = previousScroll;
  if (focused) closeBtn.focus({ preventScroll: true });
}
