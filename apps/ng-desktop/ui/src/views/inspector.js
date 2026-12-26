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

  for (const member of state.members) {
    const card = document.createElement("div");
    card.className = "member-row";

    const top = document.createElement("div");
    top.className = "member-row-top";

    const idWrap = document.createElement("div");
    idWrap.className = "row";
    const id = document.createElement("span");
    id.className = "mono text-xs font-semibold";
    id.textContent = String(member.user_pubkey_hash ?? "").slice(0, 12);
    idWrap.appendChild(id);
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
    roleBadge.textContent = ({ Admin: "Yönetici", Member: "Üye", ReadOnly: "Salt okunur" })[member.role]
      ?? String(member.role ?? "Üye");

    top.append(idWrap, roleBadge);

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
    card.append(top, devices, safetyWrap);
    section.appendChild(card);
  }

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
  details.open = container.querySelector("details")?.open ?? (state.uiMode === "expert");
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
