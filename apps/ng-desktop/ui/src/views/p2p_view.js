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
    makeButton("Klasör Seç...", "folder", async () => {
      const path = await actions.onPickFolder();
      if (path) {
        input.value = path;
        input.dispatchEvent(new Event("input", { bubbles: true }));
      }
    }, "btn btn-sm"),
  );
  field.appendChild(row);
}

function buildIdentityCard(state, actions) {
  const card = document.createElement("section");
  card.className = "card";
  const body = document.createElement("div");
  body.className = "card-body";
  const title = document.createElement("h2");
  title.className = "card-title";
  title.appendChild(createIcon("key", { size: 16 }));
  const label = document.createElement("span");
  label.textContent = "Sunucusuz P2P Kimliği";
  title.appendChild(label);
  body.appendChild(title);

  const description = document.createElement("p");
  description.className = "text-sm text-secondary";
  description.textContent = state.identity
    ? `Yerel kimlik hazır: ${state.identity.short_fingerprint}. Yeni P2P depo başlatabilir veya davet biletiyle klonlayabilirsiniz.`
    : "Sunucu kurmadan, bu cihazda yerel kimlik oluşturup şifreli P2P depoları kullanın.";
  body.appendChild(description);

  if (!state.identity) {
    const createIdentity = makeButton(
      "Yerel Kimlik Oluştur",
      "shield-check",
      async () => {
        createIdentity.disabled = true;
        try {
          await actions.onInitIdentityP2p();
        } catch (err) {
          actions.onShowError(err);
        } finally {
          createIdentity.disabled = false;
        }
      },
      "btn btn-primary",
    );
    body.appendChild(createIdentity);
  }
  card.appendChild(body);
  return card;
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
  titleText.textContent = "Yeni P2P Depo ve Başlangıç Şablonu";
  title.appendChild(titleText);
  head.appendChild(title);

  const form = document.createElement("form");
  form.className = "card-body stack";
  const nameField = document.createElement("div");
  nameField.className = "field";
  const nameLabel = document.createElement("label");
  nameLabel.className = "field-label";
  nameLabel.htmlFor = "p2p-create-name";
  nameLabel.textContent = "Proje adı";
  const nameInput = document.createElement("input");
  nameInput.id = "p2p-create-name";
  nameInput.className = "input";
  nameInput.required = true;
  nameInput.placeholder = "Proje adı";
  nameField.append(nameLabel, nameInput);

  const pathField = document.createElement("div");
  pathField.className = "field";
  const pathLabel = document.createElement("label");
  pathLabel.className = "field-label";
  pathLabel.textContent = "Proje klasörü";
  const pathInput = document.createElement("input");
  pathInput.id = "p2p-create-path";
  pathInput.className = "input mono";
  pathInput.required = true;
  pathInput.placeholder = "Klasör seçin veya yol girin";
  pathLabel.htmlFor = pathInput.id;
  appendFolderPicker(pathField, pathInput, actions);
  pathField.prepend(pathLabel);

  const templateLabel = document.createElement("div");
  templateLabel.className = "field-label";
  templateLabel.textContent = "Başlangıç şablonu";
  const templateCards = document.createElement("div");
  templateCards.className = "template-card-grid";
  templateCards.setAttribute("role", "group");
  templateCards.setAttribute("aria-label", "Başlangıç şablonu");
  let selectedTemplate = "empty";
  const templates = [
    ["empty", "Boş Proje", "Güvenli depo için temel dosyalar"],
    ["web_static", "Web Başlangıcı", "HTML ve CSS ile statik site"],
    ["rust_api", "Rust API", "Rust uygulama iskeleti"],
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
  submit.textContent = "P2P Deposunu Oluştur";
  form.append(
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
  titleText.textContent = "P2P Davet Biletiyle Klonla";
  title.appendChild(titleText);
  head.appendChild(title);

  const form = document.createElement("form");
  form.className = "card-body stack";
  const ticketField = document.createElement("div");
  ticketField.className = "field";
  const ticketLabel = document.createElement("label");
  ticketLabel.className = "field-label";
  ticketLabel.htmlFor = "p2p-clone-ticket";
  ticketLabel.textContent = "Repo davet bileti";
  const ticket = document.createElement("textarea");
  ticket.id = "p2p-clone-ticket";
  ticket.className = "textarea mono";
  ticket.required = true;
  ticket.placeholder = "Epoch 0 ile sabitlenmiş repo davet biletini buraya yapıştırın";
  ticketField.append(ticketLabel, ticket);

  const pathField = document.createElement("div");
  pathField.className = "field";
  const pathLabel = document.createElement("label");
  pathLabel.className = "field-label";
  pathLabel.textContent = "Hedef klasör";
  const path = document.createElement("input");
  path.id = "p2p-clone-path";
  path.className = "input mono";
  path.required = true;
  path.placeholder = "Klasör seçin veya yol girin";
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
  submit.textContent = "Şifreli Depoyu Klonla";
  form.append(ticketField, pathField, error, submit);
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
  titleText.textContent = "P2P Ağ ve Seed Merkezi";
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
    empty.textContent = "Bir P2P depo seçin veya aşağıdan yeni bir depo başlatın.";
    body.appendChild(empty);
  } else {
    const repoName = document.createElement("div");
    repoName.className = "font-semibold";
    repoName.textContent = activeRepo.repo_name;
    body.appendChild(repoName);

    if (state.p2pLoading) {
      const loading = document.createElement("div");
      loading.className = "status-banner";
      loading.textContent = "Eşler ve şifreli kayıtlar kontrol ediliyor...";
      body.appendChild(loading);
    }
    if (state.p2pError) {
      const error = document.createElement("div");
      error.className = "status-banner status-banner--warning";
      error.setAttribute("role", "status");
      error.textContent = state.p2pError;
      body.appendChild(error);
    }
    if (state.p2pStatus) {
      const status = state.p2pStatus;
      const grid = document.createElement("dl");
      grid.className = "p2p-status-grid";
      for (const [label, value] of [
        ["Düğüm", status.node_id],
        ["Repo", status.repo_id],
        ["Epoch", String(status.epoch)],
        ["Epoch 0 güven çapası", status.epoch0_hash],
        ["Şifreli kayıt", String(status.records)],
        ["Eş / Seed", String(status.peers.length)],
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
      body.appendChild(grid);

      body.appendChild(
        makeButton(
          "Düğüm / Repo Davet Biletini Kopyala (Epoch 0 sabitli)",
          "copy",
          async () => {
            try {
              const ticket = await actions.getRepoP2pTicket(activeRepo.repo_id);
              actions.onCopyText(ticket, "P2P davet bileti");
            } catch (err) {
              actions.onShowError(err);
            }
          },
        ),
      );
      const syncButton = makeButton(
        state.syncing ? "Eşitleniyor..." : "Eşlerle Şifreli Eşitle",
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
    peerTicketLabel.textContent = "Eş veya Seed davet bileti";
    const peerTicket = document.createElement("input");
    peerTicket.id = "p2p-peer-ticket";
    peerTicket.className = "input mono";
    peerTicket.required = true;
    peerTicket.placeholder = "Eş veya Seed davet bileti";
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
    addPeer.textContent = "Eş / Seed Ekle";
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
    body.appendChild(peerForm);

    const peers = state.p2pStatus?.peers ?? [];
    for (const peer of peers) {
      const row = document.createElement("div");
      row.className = "p2p-peer-row";
      const node = document.createElement("span");
      node.className = "mono truncate";
      node.textContent = peer.node_id;
      const remove = makeButton("Kaldır", "x", () => actions.onRemoveP2pPeer(peer.node_id), "btn btn-sm");
      remove.disabled = state.syncing;
      row.append(node, remove);
      body.appendChild(row);
    }

    for (const finding of state.p2pEquivocations) {
      if (!finding.quarantined) {
        continue;
      }
      const banner = document.createElement("div");
      banner.className = "status-banner status-banner--error p2p-quarantine";
      banner.setAttribute("role", "alert");
      const description = document.createElement("span");
      description.textContent =
        `Güvenlik karantinası: ${finding.kind} çakışması, Epoch ${finding.epoch}. ` +
        `Cihaz ${finding.device_id ?? "bilinmiyor"}; imzalayan ${finding.author_pubkey_hash ?? "bilinmiyor"}.`;
      banner.appendChild(createIcon("shield-alert", { size: 16 }));
      banner.appendChild(description);
      if (finding.author_pubkey_hash) {
        banner.appendChild(
          makeButton(
            "Admin olarak üyeyi iptal et",
            "user-minus",
            () => {
              if (typeof globalThis.confirm !== "function") {
                actions.onShowError(new Error("Üye iptali için onay iletişim kutusu kullanılamıyor."));
                return;
              }
              if (globalThis.confirm(
                "Bu üyeyi yeni epoch ile iptal etmek istediğinizden emin misiniz?",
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
export function renderP2pView(container, activeRepo, state, actions) {
  if (!container) {
    return;
  }
  const wrap = document.createElement("div");
  wrap.className = "panel-scroll stack";
  wrap.append(
    buildIdentityCard(state, actions),
    buildNetworkCard(activeRepo, state, actions),
    buildCreateRepoCard(state, actions),
    buildCloneCard(state, actions),
  );
  container.replaceChildren(wrap);
}
