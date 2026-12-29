import { t } from "../i18n.js";
/**
 * Serverless P2P onboarding, peer management, sync status, and quarantine actions.
 */

import { createIcon } from "../icons.js";

function makeButton(label, icon, onClick, className = "btn") {
  const button = document.createElement("button");
  button.type = "button";
  button.className = className;
  button.appendChild(createIcon(icon, { size: 14 }));
  const text = document.createElement("span");
  text.textContent = label;
  button.appendChild(text);
  button.addEventListener("click", onClick);
  return button;
}

function appendFolderPicker(field, input, actions) {
  const row = document.createElement("div");
  row.className = "path-input-row";
  row.appendChild(input);
  row.appendChild(
    makeButton(t("Klasör Seç..."), "folder", async () => {
      const path = await actions.onPickFolder();
      if (path) {
        input.value = path;
        input.dispatchEvent(new Event("input", { bubbles: true }));
      }
    }, "btn btn-sm"),
  );
  field.appendChild(row);
}

function buildCreateRepoCard(state, actions) {
  const card = document.createElement("section");
  card.className = "card";
  const head = document.createElement("div");
  head.className = "card-header";
  const title = document.createElement("h2");
  title.className = "card-title";
  title.appendChild(createIcon("plus", { size: 16 }));
  const titleText = document.createElement("span");
  titleText.textContent = t("Proje oluştur");
  title.appendChild(titleText);
  head.appendChild(title);

  const form = document.createElement("form");
  form.className = "card-body stack";
  const nameField = document.createElement("div");
  nameField.className = "field";
  const nameLabel = document.createElement("label");
  nameLabel.className = "field-label";
  nameLabel.htmlFor = "p2p-create-name";
  nameLabel.textContent = t("Proje adı");
  const nameInput = document.createElement("input");
  nameInput.id = "p2p-create-name";
  nameInput.className = "input";
  nameInput.required = true;
  nameInput.placeholder = t("Proje adı");
  nameField.append(nameLabel, nameInput);

  const pathField = document.createElement("div");
  pathField.className = "field";
  const pathLabel = document.createElement("label");
  pathLabel.className = "field-label";
  pathLabel.textContent = t("Proje klasörü");
  const pathInput = document.createElement("input");
  pathInput.id = "p2p-create-path";
  pathInput.className = "input mono";
  pathInput.required = true;
  pathInput.placeholder = t("Klasör seçin veya yol girin");
  pathLabel.htmlFor = pathInput.id;
  appendFolderPicker(pathField, pathInput, actions);
  pathField.prepend(pathLabel);

  const templateLabel = document.createElement("div");
  templateLabel.className = "field-label";
  templateLabel.textContent = t("Başlangıç şablonu");
  const templateCards = document.createElement("div");
  templateCards.className = "template-card-grid";
  templateCards.setAttribute("role", "group");
  templateCards.setAttribute("aria-label", t("Başlangıç şablonu"));
  let selectedTemplate = "empty";
  const templates = [
    ["empty", t("Boş Proje"), t("Güvenli depo için temel dosyalar")],
    ["web_static", t("Web Başlangıcı"), t("HTML ve CSS ile statik site")],
    ["rust_api", "Rust API", t("Rust uygulama iskeleti")],
  ];
  for (const [value, name, description] of templates) {
    const option = document.createElement("button");
    option.type = "button";
    option.className = value === selectedTemplate ? "template-card active" : "template-card";
    option.setAttribute("aria-pressed", value === selectedTemplate ? "true" : "false");
    const optionName = document.createElement("strong");
    optionName.textContent = name;
    const optionDescription = document.createElement("span");
    optionDescription.textContent = description;
    option.append(optionName, optionDescription);
    option.addEventListener("click", () => {
      selectedTemplate = value;
      for (const sibling of templateCards.children) {
        sibling.classList.remove("active");
        sibling.setAttribute("aria-pressed", "false");
      }
      option.classList.add("active");
      option.setAttribute("aria-pressed", "true");
      error.hidden = true;
    });
    templateCards.appendChild(option);
  }

  const error = document.createElement("div");
  error.id = "p2p-create-error";
  error.className = "status-banner status-banner--error";
  error.setAttribute("role", "alert");
  error.tabIndex = -1;
  error.hidden = true;
  nameInput.setAttribute("aria-describedby", error.id);
  pathInput.setAttribute("aria-describedby", error.id);
  const clearCreateError = () => {
    error.hidden = true;
  };
  nameInput.addEventListener("input", clearCreateError);
  pathInput.addEventListener("input", clearCreateError);

  const submit = document.createElement("button");
  submit.type = "submit";
  submit.className = "btn btn-primary";
  submit.disabled = !state.identity;
  submit.textContent = t("Projeyi oluştur");
  const summary = document.createElement("p");
  summary.textContent = t("Dosyalar seçtiğiniz klasörde kalır. Projeyi oluşturmak ekip erişimi vermez. Ekibinizi daha sonra davet edebilirsiniz.");
  form.append(
    summary,
    nameField,
    pathField,
    templateLabel,
    templateCards,
    error,
    submit,
  );
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    error.hidden = true;
    submit.disabled = true;
    try {
      await actions.onCreateP2pRepo({
        path: pathInput.value.trim(),
        name: nameInput.value.trim(),
        template: selectedTemplate,
      });
    } catch (err) {
      error.textContent = err instanceof Error ? err.message : String(err);
      error.hidden = false;
      error.focus();
    } finally {
      submit.disabled = false;
    }
  });
  card.append(head, form);
  return card;
}

function buildCloneCard(state, actions) {
  const card = document.createElement("section");
  card.className = "card";
  const head = document.createElement("div");
  head.className = "card-header";
  const title = document.createElement("h2");
  title.className = "card-title";
  title.appendChild(createIcon("download", { size: 16 }));
  const titleText = document.createElement("span");
  titleText.textContent = t("Projeye katıl");
  title.appendChild(titleText);
  head.appendChild(title);

  const form = document.createElement("form");
  form.className = "card-body stack";
  const ticketField = document.createElement("div");
  ticketField.className = "field";
  const ticketLabel = document.createElement("label");
  ticketLabel.className = "field-label";
  ticketLabel.htmlFor = "p2p-clone-ticket";
  ticketLabel.textContent = t("Proje katılım bağlantısı");
  const ticket = document.createElement("textarea");
  ticket.id = "p2p-clone-ticket";
  ticket.className = "textarea mono";
  ticket.required = true;
  ticket.placeholder = t("Yöneticinin verdiği bağlantıyı yapıştırın");
  ticketField.append(ticketLabel, ticket);

  const pathField = document.createElement("div");
  pathField.className = "field";
  const pathLabel = document.createElement("label");
  pathLabel.className = "field-label";
  pathLabel.textContent = t("Hedef klasör");
  const path = document.createElement("input");
  path.id = "p2p-clone-path";
  path.className = "input mono";
  path.required = true;
  path.placeholder = t("Klasör seçin veya yol girin");
  pathLabel.htmlFor = path.id;
  appendFolderPicker(pathField, path, actions);
  pathField.prepend(pathLabel);

  const error = document.createElement("div");
  error.id = "p2p-clone-error";
  error.className = "status-banner status-banner--error";
  error.setAttribute("role", "alert");
  error.tabIndex = -1;
  error.hidden = true;
  ticket.setAttribute("aria-describedby", error.id);
  path.setAttribute("aria-describedby", error.id);
  ticket.addEventListener("input", () => {
    error.hidden = true;
  });
  path.addEventListener("input", () => {
    error.hidden = true;
  });

  const submit = document.createElement("button");
  submit.type = "submit";
  submit.className = "btn btn-success";
  submit.disabled = !state.identity;
  submit.textContent = t("Projeye katıl");
  const guide = document.createElement("p");
  guide.textContent = t("Kimlik paketini proje yöneticisine gönderin. Yönetici kimliğinizi doğrulayıp erişim verdikten sonra gönderdiği katılım bağlantısını açın. Bağlantı tek başına erişim vermez.");
  const identityButton = makeButton("Kimlik paketini kopyala", "copy", async () => {
    const bundle = await actions.onExportInviteBundle(null);
    if (bundle) await actions.onCopyText(bundle, "Kimlik paketi");
  });
  identityButton.disabled = !state.identity;
  form.append(guide, identityButton, ticketField, pathField, error, submit);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    error.hidden = true;
    submit.disabled = true;
    try {
      await actions.onCloneRepoP2p(ticket.value.trim(), path.value.trim());
    } catch (err) {
      error.textContent = err instanceof Error ? err.message : String(err);
      error.hidden = false;
      error.focus();
    } finally {
      submit.disabled = false;
    }
  });
  card.append(head, form);
  return card;
}

function buildNetworkCard(activeRepo, state, actions) {
  const card = document.createElement("section");
  card.className = "card";
  const head = document.createElement("div");
  head.className = "card-header";
  const title = document.createElement("h2");
  title.className = "card-title";
  title.appendChild(createIcon("server", { size: 16 }));
  const titleText = document.createElement("span");
  titleText.textContent = t("Ekip bağlantısı");
  title.appendChild(titleText);
  head.appendChild(title);
  const refresh = makeButton("Durumu Yenile", "refresh", () => actions.onRefreshP2p(), "btn btn-sm");
  refresh.disabled = state.p2pLoading;
  head.appendChild(refresh);

  const body = document.createElement("div");
  body.className = "card-body stack";
  if (!activeRepo) {
    const empty = document.createElement("p");
    empty.className = "text-sm text-secondary";
    empty.textContent = t("Davet göndermek için bir proje açın.");
    body.appendChild(empty);
  } else {
    const repoName = document.createElement("div");
    repoName.className = "font-semibold";
    repoName.textContent = activeRepo.repo_name;
    const guide = document.createElement("p");
    guide.textContent = t("Önce ekip arkadaşınızın kimlik paketini güvenilir bir kanaldan alın. Yönetici kimliği doğrulayıp üyelik verdikten sonra katılım bağlantısını paylaşabilir.");
    const admin = state.members.some(m => m.is_self && m.role === "Admin");
    if (admin) body.append(guide, makeButton(t("Üye davet et"), "user-plus", actions.onOpenMemberAdmission));

    if (state.p2pLoading) {
      const loading = document.createElement("div");
      loading.className = "status-banner";
      loading.textContent = t("Proje bağlantısı kontrol ediliyor…");
      body.appendChild(loading);
    }
    if (state.p2pError) {
      const error = document.createElement("div");
      error.className = "status-banner status-banner--warning";
      error.setAttribute("role", "status");
      error.textContent = state.p2pError;
      body.appendChild(error);
    }
    const tech = document.createElement("details");
    tech.open = state.uiMode === "expert";
    const techSummary = document.createElement("summary");
    techSummary.textContent = t("Bağlantı ayrıntıları ve eş ekleme");
    tech.append(techSummary);
    if (state.p2pStatus) {
      const status = state.p2pStatus;
      const grid = document.createElement("dl");
      grid.className = "p2p-status-grid";
      for (const [label, value] of [
        [t("Düğüm"), status.node_id],
        ["Repo", status.repo_id],
        ["Epoch", String(status.epoch)],
        [t("Epoch 0 güven çapası"), status.epoch0_hash],
        [t("Şifreli kayıt"), String(status.records)],
        [t("Eş / Seed"), String(status.peers.length)],
      ]) {
        const item = document.createElement("div");
        const dt = document.createElement("dt");
        dt.textContent = label;
        const dd = document.createElement("dd");
        dd.className = "mono";
        dd.textContent = value;
        item.append(dt, dd);
        grid.appendChild(item);
      }
      tech.append(grid);

      body.appendChild(
        makeButton(
          t("Katılım bağlantısını kopyala"),
          "copy",
          async () => {
            try {
              const ticket = await actions.getRepoP2pTicket(activeRepo.repo_id);
              actions.onCopyText(ticket, t("katılım bağlantısı"));
            } catch (err) {
              actions.onShowError(err);
            }
          },
        ),
      );
      const syncButton = makeButton(
        state.syncing ? t("Eşitleniyor...") : t("Güncellemeleri al"),
        "refresh",
        () => actions.onSyncP2pRepo(),
        "btn btn-primary",
      );
      syncButton.disabled = state.syncing;
      body.appendChild(syncButton);
    }

    const peerForm = document.createElement("form");
    peerForm.className = "stack";
    const peerControls = document.createElement("div");
    peerControls.className = "row-wrap";
    const peerTicketLabel = document.createElement("label");
    peerTicketLabel.className = "sr-only";
    peerTicketLabel.htmlFor = "p2p-peer-ticket";
    peerTicketLabel.textContent = t("Eş veya Seed davet bileti");
    const peerTicket = document.createElement("input");
    peerTicket.id = "p2p-peer-ticket";
    peerTicket.className = "input mono";
    peerTicket.required = true;
    peerTicket.placeholder = t("Eş veya Seed davet bileti");
    peerTicket.disabled = !state.identity || state.p2pLoading || state.syncing;
    const peerError = document.createElement("div");
    peerError.className = "status-banner status-banner--error";
    peerError.id = "p2p-peer-error";
    peerError.setAttribute("role", "alert");
    peerError.tabIndex = -1;
    peerError.hidden = true;
    peerTicket.setAttribute("aria-describedby", peerError.id);
    peerTicket.addEventListener("input", () => {
      peerError.hidden = true;
    });
    const addPeer = document.createElement("button");
    addPeer.type = "submit";
    addPeer.className = "btn";
    addPeer.disabled = !state.identity || state.p2pLoading || state.syncing;
    addPeer.textContent = t("Eş / Seed Ekle");
    peerControls.append(peerTicketLabel, peerTicket, addPeer);
    peerForm.append(peerControls, peerError);
    peerForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      peerError.hidden = true;
      addPeer.disabled = true;
      try {
        await actions.onAddP2pPeer(peerTicket.value.trim());
        peerTicket.value = "";
      } catch (err) {
        peerError.textContent = err instanceof Error ? err.message : String(err);
        peerError.hidden = false;
        peerError.focus();
      } finally {
        addPeer.disabled = false;
      }
    });
    tech.append(peerForm);

    const peers = state.p2pStatus?.peers ?? [];
    for (const peer of peers) {
      const row = document.createElement("div");
      row.className = "p2p-peer-row";
      const node = document.createElement("span");
      node.className = "mono truncate";
      node.textContent = peer.node_id;
      const remove = makeButton(t("Kaldır"), "x", () => actions.onRemoveP2pPeer(peer.node_id), "btn btn-sm");
      remove.disabled = state.syncing;
      row.append(node, remove);
      tech.append(row);
    }
    body.append(tech);

    for (const finding of state.p2pEquivocations) {
      if (!finding.quarantined) {
        continue;
      }
      const banner = document.createElement("div");
      banner.className = "status-banner status-banner--error p2p-quarantine";
      banner.setAttribute("role", "alert");
      const description = document.createElement("span");
      description.textContent =
        t("Güvenlik karantinası: {kind} çakışması, Epoch {epoch}. Cihaz {device}; imzalayan {author}.", {kind: finding.kind, epoch: finding.epoch, device: finding.device_id ?? t("bilinmiyor"), author: finding.author_pubkey_hash ?? t("bilinmiyor")});
      banner.appendChild(createIcon("shield-alert", { size: 16 }));
      banner.appendChild(description);
      if (admin && finding.author_pubkey_hash) {
        banner.appendChild(
          makeButton(
            t("Admin olarak üyeyi iptal et"),
            "user-minus",
            () => {
              if (typeof globalThis.confirm !== "function") {
                actions.onShowError(new Error(t("Üye iptali için onay iletişim kutusu kullanılamıyor.")));
                return;
              }
              if (globalThis.confirm(
                t("Bu üyeyi yeni epoch ile iptal etmek istediğinizden emin misiniz?"),
              )) {
                actions.onRevokeMember(finding.author_pubkey_hash);
              }
            },
            "btn btn-sm btn-danger",
          ),
        );
      }
      body.appendChild(banner);
    }
  }
  card.append(head, body);
  return card;
}

/**
 * Render serverless P2P onboarding and the active repository's network hub.
 *
 * @param {HTMLElement | null} container
 * @param {object | null} activeRepo
 * @param {object} state
 * @param {object} actions
 */
export function buildProjectPicker(state, actions, { onOpen, onServer } = {}) {
  const chooser = document.createElement("div");
  chooser.className = "stack";
  const buttons = document.createElement("div");
  buttons.className = "row-wrap";
  buttons.setAttribute("role", "group");
  buttons.setAttribute("aria-label", t("Proje işlemleri"));

  const pane = document.createElement("div");
  const existing = document.createElement("section");
  existing.className = "card card-body stack";
  const heading = document.createElement("h2");
  heading.textContent = t("Bu cihazdaki projeler");
  existing.append(heading);
  if (state.workspaces.length === 0) {
    const empty = document.createElement("p");
    empty.textContent = t("Henüz kayıtlı bir proje yok. Başlamak için boş bir klasörde proje oluşturun veya bir katılım bağlantısıyla ekibinizin projesine katılın.");
    existing.append(empty);
  }
  for (const workspace of state.workspaces) {
    existing.append(makeButton(workspace.repo_name, "folder-open", () => {
      onOpen?.();
      actions.onSelectRepoSubItem(workspace.repo_id, "chat");
    }));
  }

  const choices = [
    [t("Proje oluştur"), "plus", () => buildCreateRepoCard(state, actions)],
    [t("Projeye katıl"), "user-plus", () => buildCloneCard(state, actions)],
    [t("Mevcut projeyi aç"), "folder-open", () => existing],
  ];
  function select(index) {
    for (const [i, button] of [...buttons.children].entries()) {
      button.setAttribute("aria-pressed", String(i === index));
    }
    pane.replaceChildren(choices[index][2]());
  }
  for (const [index, [label, icon]] of choices.entries()) {
    buttons.append(makeButton(label, icon, () => select(index)));
  }
  chooser.append(buttons, pane);
  select(state.workspaces.length > 0 ? 2 : 0);

  if (onServer) {
    chooser.append(makeButton(t("Sunucu ile çalışan projeler"), "server", onServer));
  }
  return chooser;
}

export function renderP2pView(container, activeRepo, state, actions) {
  if (!container) return;
  const wrap = document.createElement("div");
  wrap.className = "panel-scroll stack";
  if (!activeRepo) {
    const text = document.createElement("p");
    text.textContent = t("Ekip davetlerini yönetmek için önce bir proje açın.");
    wrap.append(text, makeButton(t("Projeleri aç"), "folder", actions.onOpenRepoModal));
  } else {
    wrap.append(buildNetworkCard(activeRepo, state, actions));
  }
  container.replaceChildren(wrap);
}
