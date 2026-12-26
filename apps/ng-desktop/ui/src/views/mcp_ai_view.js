/**
 * AI & MCP Hub (`activeMode === "mcp"`):
 * - Claude / Codex / Antigravity / Generic MCP config snippet generator
 * - Per-repo agent grants (`read`, `draft`, `write-guarded`) — never `admin`
 * - Decrypted E2EE MCP audit log table
 * - Read-only & drafting AI Review Drawer with mandatory `AiContextPreview`,
 *   explicit file selection, honest full-worktree diff notice, and in-memory API key handling.
 */

import { aiBuildContextPreview, aiRunAssistant } from "../bridge.js";
import { createIcon } from "../icons.js";
import { formatUnixTime } from "../security_popover.js";

const MAX_AI_CONTEXT_BYTES = 256 * 1024;

let activeSubTab = "hub"; // "hub" | "audit" | "ai"
let aiProvider = "Ollama";
let aiScheme = "http";
let aiHost = "127.0.0.1:11434";
let aiModel = "qwen2.5-coder:7b";
let aiApiKeyMemory = ""; // Session memory only; never written to localStorage or disk.
let aiPromptDraft = "";
let aiPreviewConfirmed = false;
let aiPreviewMeta = null; // { repoId, selectionKey }
let aiPreviewSeq = 0;
let aiRunSeq = 0;
let aiPreviewBusy = false;
let aiRunBusy = false;
let aiError = null;
let aiLastRepoId = null;
let mcpBinPathDraft = "";

function selectionKeyFor(repoId, selectedPaths, includeDiff) {
  const sorted = Array.isArray(selectedPaths) ? [...selectedPaths].sort() : [];
  return JSON.stringify([repoId ?? null, sorted, includeDiff === true]);
}

function composeBaseUrl(scheme, rawHost) {
  const trimmed = String(rawHost ?? "").trim();
  if (!trimmed) {
    return "";
  }
  if (trimmed.includes("://")) {
    return trimmed;
  }
  return `${scheme}://${trimmed}`;
}

function decisionBadgeClass(decision) {
  if (decision === "allowed" || decision === "approved") {
    return "badge badge-verified";
  }
  if (decision === "denied_by_human" || decision === "blocked_by_policy") {
    return "badge badge-warning";
  }
  return "badge badge-danger";
}

function buildClientCards(activeRepo, state, actions, reviewPermissions) {
  const cards = document.createElement("section");
  cards.className = "stack";
  const note = document.createElement("p");
  note.className = "text-sm text-secondary";
  const supported = Boolean(state.serverUrl) && activeRepo?.sync_mode !== "P2p";
  note.textContent = supported
    ? "AI uygulamanızı bağlayın. Projeye erişim için izinleri ayrıca seçin."
    : "AI istemci bağlantısı için bir Sunucu profili gerekir. Cihazlar arası projeler şu anda desteklenmiyor.";
  cards.appendChild(note);

  for (const [client, name] of [
    ["claude", "Claude"], ["codex", "Codex"], ["antigravity", "Antigravity"],
  ]) {
    const card = document.createElement("section");
    card.className = "card";
    const body = document.createElement("div");
    body.className = "card-body stack";
    const title = document.createElement("h2");
    title.className = "card-title";
    title.textContent = name;
    const status = document.createElement("div");
    status.className = "text-sm";
    status.setAttribute("role", "status");
    const result = state.mcpConnectionResults[client];
    if (result?.disconnected) {
      status.textContent = "Netground kaydı kaldırıldı. Açık istemciyi yeniden başlatın.";
    } else if (result) {
      status.textContent = result.stdio_ready && result.ipc_ready
        ? "Yapılandırma yazıldı. Yerel araç ve onay bağlantısı testten geçti. İstemciyi açarak bağlantıyı kontrol edin."
        : "Yapılandırma yazıldı. Yerel bağlantı testinin bir bölümü tamamlanamadı.";
    } else {
      status.textContent = "Bu oturumda bağlantı kontrol edilmedi.";
    }
    const buttons = document.createElement("div");
    buttons.className = "row-wrap";
    for (const [label, handler, disabled] of [
      ["Bağlan", () => actions.onReviewMcpConnection(client, name, mcpBinPathDraft.trim() || null), !supported || state.mcpInstallBusy],
      ["İzinleri incele", () => reviewPermissions(client), false],
      ["Bağlantıyı kes", () => actions.onReviewMcpConnection(client, name, mcpBinPathDraft.trim() || null, true), state.mcpInstallBusy],
    ]) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "btn btn-sm";
      button.textContent = label;
      button.disabled = disabled;
      button.addEventListener("click", handler);
      buttons.appendChild(button);
    }
    body.append(title, status, buttons);
    if (result) {
      const details = document.createElement("details");
      const summary = document.createElement("summary");
      summary.textContent = "Bağlantı ayrıntıları";
      details.appendChild(summary);
      const rows = result.disconnected ? [] : [
        result.stdio_ready ? "Yerel araç çalışıyor." : "Yerel araç yanıt vermedi.",
        result.ipc_ready ? "Onay bağlantısı çalışıyor." : "Onay bağlantısı yanıt vermedi.",
        result.config_path,
      ];
      if (result.backup_path) rows.push(result.backup_path);
      for (const text of rows) {
        const row = document.createElement("p");
        row.textContent = text;
        details.appendChild(row);
      }
      body.appendChild(details);
    }
    card.appendChild(body);
    cards.appendChild(card);
  }
  return cards;
}

function buildHubTab(activeRepo, state, actions) {
  const wrap = document.createElement("div");
  wrap.className = "stack";

  // Card 1: MCP Client Config Generator
  const cfgCard = document.createElement("details");
  cfgCard.className = "card";
  const cfgHead = document.createElement("summary");
  cfgHead.className = "card-header";
  const cfgTitle = document.createElement("h2");
  cfgTitle.className = "card-title";
  cfgTitle.appendChild(createIcon("terminal", { size: 16 }));
  const ct = document.createElement("span");
  ct.textContent = "Elle bağlantı ve araç yolu";
  cfgTitle.appendChild(ct);
  cfgHead.appendChild(cfgTitle);

  const cfgBody = document.createElement("div");
  cfgBody.className = "card-body";

  const controls = document.createElement("div");
  controls.className = "form-grid";

  const clientField = document.createElement("div");
  clientField.className = "field";
  const cLabel = document.createElement("label");
  cLabel.className = "field-label";
  cLabel.htmlFor = "mcp-client-select";
  cLabel.textContent = "İstemci";
  const clientSelect = document.createElement("select");
  clientSelect.id = "mcp-client-select";
  clientSelect.className = "select";
  for (const [val, txt] of [
    ["claude", "Claude"],
    ["codex", "Codex"],
    ["antigravity", "Antigravity"],
    ["generic", "Generic JSON"],
  ]) {
    const opt = document.createElement("option");
    opt.value = val;
    opt.textContent = txt;
    clientSelect.appendChild(opt);
  }
  clientSelect.value = state.mcpClient || "claude";
  clientField.append(cLabel, clientSelect);

  const binField = document.createElement("div");
  binField.className = "field";
  const bLabel = document.createElement("label");
  bLabel.className = "field-label";
  bLabel.htmlFor = "mcp-bin-path";
  bLabel.textContent = "ng İkili Dosya Yolu (isteğe bağlı)";
  const binInput = document.createElement("input");
  binInput.id = "mcp-bin-path";
  binInput.type = "text";
  binInput.className = "input mono";
  binInput.placeholder = "ng";
  binInput.value = mcpBinPathDraft;
  binInput.addEventListener("input", () => {
    mcpBinPathDraft = binInput.value;
  });
  binField.append(bLabel, binInput);

  controls.append(clientField, binField);

  const btnRow = document.createElement("div");
  btnRow.className = "row-wrap";
  const genBtn = document.createElement("button");
  genBtn.type = "button";
  genBtn.className = "btn btn-primary";
  genBtn.textContent = "Yapılandırma Oluştur";
  genBtn.addEventListener("click", () => {
    actions.onLoadMcpConfig(clientSelect.value, binInput.value.trim() || null);
  });
  clientSelect.addEventListener("change", () => {
    actions.onLoadMcpConfig(clientSelect.value, binInput.value.trim() || null);
  });
  btnRow.appendChild(genBtn);
  cfgBody.append(controls, btnRow);

  if (state.mcpConfig) {
    const hintRow = document.createElement("div");
    hintRow.className = "row-between";
    const hint = document.createElement("span");
    hint.className = "text-xs text-muted mono";
    hint.textContent = `Önerilen dosya: ${state.mcpConfig.suggested_path_hint} (${state.mcpConfig.format})`;
    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "btn btn-sm";
    copyBtn.appendChild(createIcon("copy", { size: 13 }));
    const cl = document.createElement("span");
    cl.textContent = "Kopyala";
    copyBtn.appendChild(cl);
    copyBtn.addEventListener("click", () =>
      actions.onCopyText(state.mcpConfig.snippet, "MCP yapılandırması"),
    );
    hintRow.append(hint, copyBtn);

    const snippet = document.createElement("pre");
    snippet.className = "code-snippet-box";
    snippet.textContent = state.mcpConfig.snippet;
    cfgBody.append(hintRow, snippet);
  }

  cfgCard.append(cfgHead, cfgBody);


  // Card 2: Per-Repo Agent Grants
  const grantCard = document.createElement("div");
  grantCard.className = "card";
  const grantHead = document.createElement("div");
  grantHead.className = "card-header";
  const grantTitle = document.createElement("h2");
  grantTitle.className = "card-title";
  grantTitle.appendChild(createIcon("shield", { size: 16 }));
  const gt = document.createElement("span");
  gt.textContent = "Proje erişim izinleri";
  grantTitle.appendChild(gt);

  const refreshBtn = document.createElement("button");
  refreshBtn.type = "button";
  refreshBtn.className = "btn btn-sm";
  refreshBtn.appendChild(createIcon("refresh", { size: 13 }));
  const rLbl = document.createElement("span");
  rLbl.textContent = "Yenile";
  refreshBtn.appendChild(rLbl);
  refreshBtn.addEventListener("click", () => actions.onRefreshMcpHub());

  grantHead.append(grantTitle, refreshBtn);

  const grantBody = document.createElement("div");
  grantBody.className = "card-body";

  const form = document.createElement("form");
  form.className = "form-grid";

  const agentField = document.createElement("div");
  agentField.className = "field";
  const aLbl = document.createElement("label");
  aLbl.className = "field-label";
  aLbl.htmlFor = "mcp-agent-id";
  aLbl.textContent = "Ajan Kimliği";
  const agentInput = document.createElement("input");
  agentInput.id = "mcp-agent-id";
  agentInput.type = "text";
  agentInput.className = "input mono";
  agentInput.value = state.mcpClient || "claude";
  agentInput.placeholder = "claude";
  agentInput.required = true;
  agentField.append(aLbl, agentInput);

  const repoField = document.createElement("div");
  repoField.className = "field";
  const rLabel = document.createElement("label");
  rLabel.className = "field-label";
  rLabel.htmlFor = "mcp-repo-select";
  rLabel.textContent = "Depo";
  const repoSelect = document.createElement("select");
  repoSelect.id = "mcp-repo-select";
  repoSelect.className = "select";
  for (const ws of state.workspaces) {
    const opt = document.createElement("option");
    opt.value = ws.repo_id;
    opt.textContent = ws.repo_name;
    repoSelect.appendChild(opt);
  }
  if (state.activeRepoId) {
    repoSelect.value = state.activeRepoId;
  }
  repoField.append(rLabel, repoSelect);

  const tierField = document.createElement("div");
  tierField.className = "field";
  const tLbl = document.createElement("label");
  tLbl.className = "field-label";
  tLbl.htmlFor = "mcp-tier-select";
  tLbl.textContent = "Erişim düzeyi";
  const tierSelect = document.createElement("select");
  tierSelect.id = "mcp-tier-select";
  tierSelect.className = "select";
  tierSelect.required = true;
  for (const [val, txt] of [
    ["", "Erişim düzeyi seçin"],
    ["read", "Yalnızca okuma"],
    ["draft", "Taslak ve not"],
    ["write-guarded", "Onayla değişiklik yapma"],
  ]) {
    const opt = document.createElement("option");
    opt.value = val;
    opt.textContent = txt;
    tierSelect.appendChild(opt);
  }
  tierField.append(tLbl, tierSelect);

  form.append(agentField, repoField, tierField);

  const submitRow = document.createElement("div");
  submitRow.className = "row-between";
  const tierNote = document.createElement("span");
  tierNote.className = "text-xs text-muted";
  tierNote.textContent = "Admin yetkisi MCP ajanlarına asla verilmez.";
  const addGrantBtn = document.createElement("button");
  addGrantBtn.type = "submit";
  addGrantBtn.className = "btn btn-success";
  addGrantBtn.disabled = state.workspaces.length === 0;
  addGrantBtn.textContent = "İzni Kaydet";
  submitRow.append(tierNote, addGrantBtn);
  form.appendChild(submitRow);

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const agentId = agentInput.value.trim();
    const repoId = repoSelect.value;
    if (!agentId || !repoId || !tierSelect.value) {
      return;
    }
    addGrantBtn.disabled = true;
    try {
      await actions.onSetMcpGrant(agentId, repoId, tierSelect.value);
    } finally {
      addGrantBtn.disabled = state.workspaces.length === 0;
    }
  });
  grantBody.appendChild(form);

  const repoNameById = new Map(state.workspaces.map((ws) => [ws.repo_id, ws.repo_name]));
  const flatGrants = [];
  for (const pol of state.mcpGrants) {
    for (const grant of pol.grants ?? []) {
      flatGrants.push({
        agent_id: pol.agent_id,
        repo_id: grant.repo_id,
        tier: grant.tier,
      });
    }
  }

  if (flatGrants.length === 0) {
    const empty = document.createElement("div");
    empty.className = "text-sm text-muted";
    empty.textContent = "Tanımlı ajan izni yok (varsayılan: tüm erişimler reddedilir).";
    grantBody.appendChild(empty);
  } else {
    const tWrap = document.createElement("div");
    tWrap.className = "audit-table-wrap";
    const table = document.createElement("table");
    table.className = "data-table";
    const thead = document.createElement("thead");
    const hr = document.createElement("tr");
    for (const col of ["Ajan", "Depo", "Yetki", "İşlem"]) {
      const th = document.createElement("th");
      th.textContent = col;
      hr.appendChild(th);
    }
    thead.appendChild(hr);

    const tbody = document.createElement("tbody");
    for (const rowItem of flatGrants) {
      const tr = document.createElement("tr");

      const agentTd = document.createElement("td");
      agentTd.className = "mono";
      agentTd.textContent = rowItem.agent_id;

      const repoTd = document.createElement("td");
      repoTd.textContent = repoNameById.get(rowItem.repo_id) || rowItem.repo_id;

      const tierTd = document.createElement("td");
      const badge = document.createElement("span");
      badge.className =
        rowItem.tier === "write-guarded" ? "badge badge-warning mono" : "badge badge-info mono";
      badge.textContent = rowItem.tier;
      tierTd.appendChild(badge);

      const actTd = document.createElement("td");
      const revBtn = document.createElement("button");
      revBtn.type = "button";
      revBtn.className = "btn btn-sm btn-danger";
      revBtn.textContent = "İptal";
      revBtn.addEventListener("click", () =>
        actions.onRevokeMcpGrant(rowItem.agent_id, rowItem.repo_id),
      );
      actTd.appendChild(revBtn);

      tr.append(agentTd, repoTd, tierTd, actTd);
      tbody.appendChild(tr);
    }

    table.append(thead, tbody);
    tWrap.appendChild(table);
    grantBody.appendChild(tWrap);
  }

  grantCard.append(grantHead, grantBody);
  const permissions = document.createElement("details");
  const permissionsLabel = document.createElement("summary");
  permissionsLabel.textContent = "Proje erişim izinleri";
  permissions.append(permissionsLabel, grantCard);
  wrap.append(
    buildClientCards(activeRepo, state, actions, (client) => {
      permissions.open = true;
      agentInput.value = client;
      agentInput.focus();
    }),
    permissions,
    cfgCard,
  );
  return wrap;
}

function buildAuditTab(state, actions) {
  const card = document.createElement("div");
  card.className = "card";

  const head = document.createElement("div");
  head.className = "card-header";
  const title = document.createElement("h2");
  title.className = "card-title";
  title.appendChild(createIcon("eye", { size: 16 }));
  const t = document.createElement("span");
  t.textContent = `Şifreli MCP Denetim Günlüğü (${state.mcpAudit.length})`;
  title.appendChild(t);

  const refreshBtn = document.createElement("button");
  refreshBtn.type = "button";
  refreshBtn.className = "btn btn-sm";
  refreshBtn.appendChild(createIcon("refresh", { size: 13 }));
  const rl = document.createElement("span");
  rl.textContent = "Yenile";
  refreshBtn.appendChild(rl);
  refreshBtn.addEventListener("click", () => actions.onRefreshMcpAudit());

  head.append(title, refreshBtn);

  const body = document.createElement("div");
  body.className = "card-body";

  if (state.mcpAudit.length === 0) {
    const empty = document.createElement("div");
    empty.className = "text-sm text-muted";
    empty.textContent = "Henüz doğrulanmış MCP denetim kaydı bulunmuyor.";
    body.appendChild(empty);
  } else {
    const tWrap = document.createElement("div");
    tWrap.className = "audit-table-wrap";
    const table = document.createElement("table");
    table.className = "data-table";
    const thead = document.createElement("thead");
    const hr = document.createElement("tr");
    for (const col of ["#", "Zaman", "Ajan", "Eylem", "Seviye", "Karar", "Ayrıntı"]) {
      const th = document.createElement("th");
      th.textContent = col;
      hr.appendChild(th);
    }
    thead.appendChild(hr);

    const tbody = document.createElement("tbody");
    for (const entry of [...state.mcpAudit].reverse()) {
      const tr = document.createElement("tr");

      const seqTd = document.createElement("td");
      seqTd.className = "mono";
      seqTd.textContent = String(entry.seq);

      const timeTd = document.createElement("td");
      timeTd.className = "mono text-xs text-muted";
      timeTd.textContent = formatUnixTime(entry.timestamp_unix);

      const agentTd = document.createElement("td");
      agentTd.className = "mono";
      agentTd.textContent = entry.agent_id;

      const actTd = document.createElement("td");
      actTd.className = "mono text-xs";
      actTd.textContent = entry.action;

      const tierTd = document.createElement("td");
      tierTd.className = "mono text-xs";
      tierTd.textContent = entry.required_tier;

      const decTd = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = decisionBadgeClass(entry.decision);
      badge.textContent = String(entry.decision);
      decTd.appendChild(badge);

      const detTd = document.createElement("td");
      detTd.className = "text-xs text-secondary break-all";
      detTd.textContent = entry.detail || "—";

      tr.append(seqTd, timeTd, agentTd, actTd, tierTd, decTd, detTd);
      tbody.appendChild(tr);
    }

    table.append(thead, tbody);
    tWrap.appendChild(table);
    body.appendChild(tWrap);
  }

  card.append(head, body);
  return card;
}

function buildAiDrawerTab(activeRepo, state, actions) {
  const wrap = document.createElement("div");
  wrap.className = "stack";

  const banner = document.createElement("div");
  banner.className = "status-banner status-banner--info";
  banner.appendChild(createIcon("lock", { size: 15 }));
  const bText = document.createElement("span");
  bText.textContent =
    "Salt Okunur ve Taslak Modu: Bu asistan dosyaları veya anahtarları asla değiştirmez. HTTP çağrıları yalnızca Rust içinde çalışır ve gönderim öncesinde kesin bağlam önizlemesi zorunludur.";
  banner.appendChild(bText);
  wrap.appendChild(banner);

  if (!activeRepo) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.appendChild(createIcon("sparkles", { size: 26 }));
    const title = document.createElement("div");
    title.className = "empty-state-title";
    title.textContent = "Önce bir depo seçin";
    const desc = document.createElement("div");
    desc.className = "empty-state-desc";
    desc.textContent =
      "AI inceleme çekmecesini kullanmak için sol menüden aktif bir şifreli depo seçin.";
    empty.append(title, desc);
    wrap.appendChild(empty);
    return wrap;
  }

  const card = document.createElement("div");
  card.className = "card";
  const head = document.createElement("div");
  head.className = "card-header";
  const title = document.createElement("h2");
  title.className = "card-title";
  title.appendChild(createIcon("bot", { size: 16 }));
  const t = document.createElement("span");
  t.textContent = `AI İnceleme ve Taslak Çekmecesi (${activeRepo.repo_name})`;
  title.appendChild(t);
  head.appendChild(title);

  const body = document.createElement("div");
  body.className = "card-body";

  // Provider Config
  const cfgGrid = document.createElement("div");
  cfgGrid.className = "form-grid";

  const provField = document.createElement("div");
  provField.className = "field";
  const pLbl = document.createElement("label");
  pLbl.className = "field-label";
  pLbl.htmlFor = "ai-provider-select";
  pLbl.textContent = "Sağlayıcı";
  const provSelect = document.createElement("select");
  provSelect.id = "ai-provider-select";
  provSelect.className = "select";
  for (const [val, txt] of [
    ["Ollama", "Ollama (Yerel)"],
    ["OpenAiCompatible", "OpenAI Uyumlu (LM Studio / BYOK)"],
  ]) {
    const opt = document.createElement("option");
    opt.value = val;
    opt.textContent = txt;
    provSelect.appendChild(opt);
  }
  provSelect.value = aiProvider;
  provField.append(pLbl, provSelect);

  const urlField = document.createElement("div");
  urlField.className = "field";
  const uLbl = document.createElement("label");
  uLbl.className = "field-label";
  uLbl.htmlFor = "ai-host-input";
  uLbl.textContent = "Uç Nokta Adresi";
  const urlGroup = document.createElement("div");
  urlGroup.className = "url-input-group";
  const schemeSelect = document.createElement("select");
  schemeSelect.id = "ai-scheme-select";
  schemeSelect.className = "select";
  schemeSelect.setAttribute("aria-label", "Protokol");
  for (const s of ["http", "https"]) {
    const opt = document.createElement("option");
    opt.value = s;
    opt.textContent = s;
    schemeSelect.appendChild(opt);
  }
  schemeSelect.value = aiScheme;
  const hostInput = document.createElement("input");
  hostInput.id = "ai-host-input";
  hostInput.type = "text";
  hostInput.className = "input mono";
  hostInput.placeholder = "127.0.0.1:11434";
  hostInput.value = aiHost;
  hostInput.setAttribute("aria-label", "Uç nokta sunucu adresi");
  urlGroup.append(schemeSelect, hostInput);
  const urlHint = document.createElement("span");
  urlHint.className = "field-hint";
  urlHint.textContent = "Yerel loopback için http, uzak sunucular için https kullanın.";
  urlField.append(uLbl, urlGroup, urlHint);

  const modelField = document.createElement("div");
  modelField.className = "field";
  const mLbl = document.createElement("label");
  mLbl.className = "field-label";
  mLbl.htmlFor = "ai-model-input";
  mLbl.textContent = "Model";
  const modelInput = document.createElement("input");
  modelInput.id = "ai-model-input";
  modelInput.type = "text";
  modelInput.className = "input mono";
  modelInput.value = aiModel;
  modelInput.placeholder = "qwen2.5-coder:7b";
  modelField.append(mLbl, modelInput);

  const modeField = document.createElement("div");
  modeField.className = "field";
  const mdLbl = document.createElement("label");
  mdLbl.className = "field-label";
  mdLbl.htmlFor = "ai-mode-select";
  mdLbl.textContent = "Görev Modu";
  const modeSelect = document.createElement("select");
  modeSelect.id = "ai-mode-select";
  modeSelect.className = "select";
  for (const [val, txt] of [
    ["CodeReview", "Kod İncelemesi (CodeReview)"],
    ["AskQuestion", "Soru Sor (AskQuestion)"],
    ["DraftCommitAndPing", "Commit ve Ping Taslağı"],
  ]) {
    const opt = document.createElement("option");
    opt.value = val;
    opt.textContent = txt;
    modeSelect.appendChild(opt);
  }
  modeSelect.value = state.aiMode || "CodeReview";
  modeField.append(mdLbl, modeSelect);

  cfgGrid.append(provField, urlField, modelField, modeField);
  body.appendChild(cfgGrid);

  if (aiProvider === "OpenAiCompatible") {
    const keyField = document.createElement("div");
    keyField.className = "field";
    const kLbl = document.createElement("label");
    kLbl.className = "field-label";
    kLbl.htmlFor = "ai-api-key-input";
    kLbl.textContent = "API Anahtarı (yalnızca oturum belleğinde tutulur)";
    const keyInput = document.createElement("input");
    keyInput.id = "ai-api-key-input";
    keyInput.type = "password";
    keyInput.className = "input mono";
    keyInput.placeholder = "İsteğe bağlı Bearer anahtarı (diske yazılmaz)";
    keyInput.value = aiApiKeyMemory;
    keyInput.addEventListener("input", () => {
      aiApiKeyMemory = keyInput.value;
      invalidateConsent();
    });
    keyField.append(kLbl, keyInput);
    body.appendChild(keyField);
  }

  let confirmCbRef = null;
  let sendBtnRef = null;

  function invalidateConsent() {
    aiPreviewConfirmed = false;
    if (confirmCbRef) {
      confirmCbRef.checked = false;
    }
    if (sendBtnRef) {
      sendBtnRef.disabled = true;
    }
  }

  provSelect.addEventListener("change", () => {
    aiProvider = provSelect.value;
    aiPreviewConfirmed = false;
    if (aiProvider === "Ollama") {
      aiApiKeyMemory = "";
      if (!aiHost) {
        aiHost = "127.0.0.1:11434";
      }
      aiScheme = "http";
    }
    actions.onRerender();
  });
  schemeSelect.addEventListener("change", () => {
    aiScheme = schemeSelect.value;
    invalidateConsent();
  });
  hostInput.addEventListener("input", () => {
    aiHost = hostInput.value;
    invalidateConsent();
  });
  modelInput.addEventListener("input", () => {
    aiModel = modelInput.value;
    invalidateConsent();
  });
  modeSelect.addEventListener("change", () => {
    aiPreviewConfirmed = false;
    actions.onUpdateAiDraft({ aiMode: modeSelect.value });
  });

  // Explicit File Selection
  const filesField = document.createElement("div");
  filesField.className = "field";
  const fLbl = document.createElement("div");
  fLbl.className = "row-between";
  const fTitle = document.createElement("span");
  fTitle.id = "ai-files-heading";
  fTitle.className = "field-label";
  fTitle.textContent = `Gönderilecek Dosyaları Seçin (${state.aiSelectedPaths.length} seçili)`;
  const clearBtn = document.createElement("button");
  clearBtn.type = "button";
  clearBtn.className = "btn btn-sm btn-ghost";
  clearBtn.textContent = "Seçimi Temizle";
  clearBtn.disabled = state.aiSelectedPaths.length === 0;
  clearBtn.addEventListener("click", () => {
    aiPreviewSeq += 1;
    aiPreviewBusy = false;
    aiPreviewMeta = null;
    aiPreviewConfirmed = false;
    actions.onUpdateAiDraft({ aiSelectedPaths: [], aiPreview: null });
  });
  fLbl.append(fTitle, clearBtn);

  const checklist = document.createElement("div");
  checklist.className = "ai-file-checklist";
  checklist.setAttribute("role", "group");
  checklist.setAttribute("aria-labelledby", "ai-files-heading");
  if (state.repoFiles.length === 0) {
    const none = document.createElement("div");
    none.className = "text-xs text-muted";
    none.textContent = "Depoda seçilebilecek dosya yok.";
    checklist.appendChild(none);
  } else {
    const selectedSet = new Set(state.aiSelectedPaths);
    for (const entry of state.repoFiles) {
      const opt = document.createElement("label");
      opt.className = "ai-file-option";
      const left = document.createElement("span");
      left.className = "row";
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = selectedSet.has(entry.path);
      cb.addEventListener("change", () => {
        const next = new Set(state.aiSelectedPaths);
        if (cb.checked) {
          next.add(entry.path);
        } else {
          next.delete(entry.path);
        }
        aiPreviewSeq += 1;
        aiPreviewBusy = false;
        aiPreviewMeta = null;
        aiPreviewConfirmed = false;
        actions.onUpdateAiDraft({
          aiSelectedPaths: Array.from(next).sort(),
          aiPreview: null,
        });
      });
      const name = document.createElement("span");
      name.className = "truncate";
      name.textContent = entry.path;
      left.append(cb, name);

      const sz = document.createElement("span");
      sz.className = "text-muted";
      sz.textContent = `${entry.size_bytes} B`;

      opt.append(left, sz);
      checklist.appendChild(opt);
    }
  }
  filesField.append(fLbl, checklist);
  body.appendChild(filesField);

  // Include Diff Checkbox with Honest Full-Worktree Warning
  const diffWrap = document.createElement("div");
  diffWrap.className = "stack-xs";
  const diffRow = document.createElement("label");
  diffRow.className = "checkbox-row";
  const diffCheck = document.createElement("input");
  diffCheck.type = "checkbox";
  diffCheck.checked = state.aiIncludeDiff === true;
  diffCheck.addEventListener("change", () => {
    aiPreviewSeq += 1;
    aiPreviewBusy = false;
    aiPreviewMeta = null;
    aiPreviewConfirmed = false;
    actions.onUpdateAiDraft({ aiIncludeDiff: diffCheck.checked, aiPreview: null });
  });
  const diffLabel = document.createElement("span");
  diffLabel.textContent = "Diff'i Dahil Et (tüm depo çalışma ağacı diff'i)";
  diffRow.append(diffCheck, diffLabel);

  const diffNotice = document.createElement("div");
  diffNotice.className = "field-hint";
  diffNotice.textContent =
    "Dikkat: Diff'i Dahil Et açıkken seçili dosyalara ek olarak yalnızca o dosyaların değil, tüm depo çalışma ağacının (worktree) diff çıktısı dahil edilir.";
  diffWrap.append(diffRow, diffNotice);
  body.appendChild(diffWrap);

  // Preview Button
  const previewBtnRow = document.createElement("div");
  previewBtnRow.className = "row-wrap";
  const previewBtn = document.createElement("button");
  previewBtn.type = "button";
  previewBtn.className = "btn";
  previewBtn.disabled = aiPreviewBusy || aiRunBusy;
  previewBtn.appendChild(createIcon("eye", { size: 14 }));
  const pBtnLbl = document.createElement("span");
  pBtnLbl.textContent = "Bağlam Önizlemesini Oluştur";
  previewBtn.appendChild(pBtnLbl);
  previewBtn.addEventListener("click", async () => {
    const seq = ++aiPreviewSeq;
    const reqRepoId = activeRepo.repo_id;
    const reqPaths = [...state.aiSelectedPaths];
    const reqIncludeDiff = state.aiIncludeDiff === true;
    const reqKey = selectionKeyFor(reqRepoId, reqPaths, reqIncludeDiff);
    aiPreviewBusy = true;
    aiError = null;
    aiPreviewMeta = null;
    aiPreviewConfirmed = false;
    actions.onRerender();
    try {
      const preview = await aiBuildContextPreview(reqRepoId, reqPaths, reqIncludeDiff);
      const current = actions.getState ? actions.getState() : state;
      const curKey = selectionKeyFor(
        current.activeRepoId,
        current.aiSelectedPaths,
        current.aiIncludeDiff,
      );
      if (seq !== aiPreviewSeq || current.activeRepoId !== reqRepoId || curKey !== reqKey) {
        return;
      }
      aiPreviewMeta = { repoId: reqRepoId, selectionKey: reqKey };
      actions.onUpdateAiDraft({ aiPreview: preview });
    } catch (err) {
      const current = actions.getState ? actions.getState() : state;
      if (seq !== aiPreviewSeq || current.activeRepoId !== reqRepoId) {
        return;
      }
      aiError = err instanceof Error ? err.message : String(err);
      aiPreviewMeta = null;
      actions.onUpdateAiDraft({ aiPreview: null });
    } finally {
      if (seq === aiPreviewSeq) {
        aiPreviewBusy = false;
        actions.onRerender();
      }
    }
  });
  previewBtnRow.appendChild(previewBtn);
  body.appendChild(previewBtnRow);

  if (aiError) {
    const errBox = document.createElement("div");
    errBox.className = "status-banner status-banner--error";
    errBox.setAttribute("role", "alert");
    errBox.appendChild(createIcon("alert-triangle", { size: 14 }));
    const msg = document.createElement("span");
    msg.textContent = aiError;
    errBox.appendChild(msg);
    body.appendChild(errBox);
  }

  // Pre-send AiContextPreview Box
  if (state.aiPreview) {
    const prev = state.aiPreview;
    const prevBox = document.createElement("div");
    prevBox.className = "ai-context-preview";

    const pHead = document.createElement("div");
    pHead.className = "row-between";
    const pTitle = document.createElement("span");
    pTitle.className = "text-sm font-semibold";
    pTitle.textContent = `Gönderilecek Bağlam Önizlemesi — ${prev.repo_name}`;
    const pTotal = document.createElement("span");
    pTotal.className = "epoch-pill";
    pTotal.textContent = `${prev.total_bytes} / ${MAX_AI_CONTEXT_BYTES} B`;
    pHead.append(pTitle, pTotal);
    prevBox.appendChild(pHead);

    const chips = document.createElement("div");
    chips.className = "ai-chip-list";
    if ((prev.files ?? []).length === 0) {
      const none = document.createElement("span");
      none.className = "text-xs text-muted";
      none.textContent = "Açıkça seçilmiş dosya yok.";
      chips.appendChild(none);
    } else {
      for (const f of prev.files) {
        const chip = document.createElement("span");
        chip.className = "ai-file-chip";
        chip.textContent = `${f.path} (${f.bytes} B · ${f.line_count} satır)`;
        chips.appendChild(chip);
      }
    }
    prevBox.appendChild(chips);

    if (prev.include_diff === true) {
      const warn = document.createElement("div");
      warn.className = "ai-preview-notice";
      warn.appendChild(createIcon("alert-triangle", { size: 14 }));
      const wt = document.createElement("span");
      wt.textContent = `Tüm depo çalışma ağacı diff'i bu isteğe dahil edilecek (${prev.diff_bytes} bayt) — seçili dosya listesiyle sınırlı değildir.`;
      warn.appendChild(wt);
      prevBox.appendChild(warn);
    }

    const confirmRow = document.createElement("label");
    confirmRow.className = "checkbox-row";
    const confirmCb = document.createElement("input");
    confirmCb.id = "ai-preview-confirm";
    confirmCb.type = "checkbox";
    confirmCb.checked = aiPreviewConfirmed;
    confirmCbRef = confirmCb;
    confirmCb.addEventListener("change", () => {
      aiPreviewConfirmed = confirmCb.checked;
      const currentKey = selectionKeyFor(
        activeRepo.repo_id,
        state.aiSelectedPaths,
        state.aiIncludeDiff,
      );
      const previewFresh =
        aiPreviewMeta &&
        aiPreviewMeta.repoId === activeRepo.repo_id &&
        aiPreviewMeta.selectionKey === currentKey;
      sendBtn.disabled =
        aiPreviewBusy || aiRunBusy || !aiPreviewConfirmed || !state.aiPreview || !previewFresh;
    });
    const confirmLbl = document.createElement("span");
    confirmLbl.textContent =
      "Yukarıdaki bağlam önizlemesini inceledim ve seçilen AI uç noktasına gönderilmesini onaylıyorum.";
    confirmRow.append(confirmCb, confirmLbl);
    prevBox.appendChild(confirmRow);

    body.appendChild(prevBox);
  }

  // Prompt & Send
  const promptField = document.createElement("div");
  promptField.className = "field";
  const prLbl = document.createElement("label");
  prLbl.className = "field-label";
  prLbl.htmlFor = "ai-prompt-input";
  prLbl.textContent = "İstek / Soru";
  const promptArea = document.createElement("textarea");
  promptArea.id = "ai-prompt-input";
  promptArea.className = "textarea";
  promptArea.placeholder = "Örn. Seçili dosyalarda güvenlik veya hata riski var mı incele.";
  promptArea.value = aiPromptDraft;
  promptArea.addEventListener("input", () => {
    aiPromptDraft = promptArea.value;
  });
  promptField.append(prLbl, promptArea);

  const curSelKey = selectionKeyFor(
    activeRepo.repo_id,
    state.aiSelectedPaths,
    state.aiIncludeDiff,
  );
  const isPreviewFresh =
    Boolean(state.aiPreview) &&
    aiPreviewMeta !== null &&
    aiPreviewMeta.repoId === activeRepo.repo_id &&
    aiPreviewMeta.selectionKey === curSelKey;

  const sendBtn = document.createElement("button");
  sendBtn.type = "button";
  sendBtn.className = "btn btn-primary";
  sendBtn.disabled = aiPreviewBusy || aiRunBusy || !isPreviewFresh || !aiPreviewConfirmed;
  sendBtnRef = sendBtn;
  sendBtn.appendChild(createIcon("send", { size: 14 }));
  const sbLbl = document.createElement("span");
  sbLbl.textContent = aiRunBusy ? "Gönderiliyor..." : "Önizlemeyi Onayla ve Gönder";
  sendBtn.appendChild(sbLbl);

  sendBtn.addEventListener("click", async () => {
    const reqRepoId = activeRepo.repo_id;
    const reqPaths = [...state.aiSelectedPaths];
    const reqIncludeDiff = state.aiIncludeDiff === true;
    const reqKey = selectionKeyFor(reqRepoId, reqPaths, reqIncludeDiff);
    if (
      !state.aiPreview ||
      !aiPreviewConfirmed ||
      !aiPreviewMeta ||
      aiPreviewMeta.repoId !== reqRepoId ||
      aiPreviewMeta.selectionKey !== reqKey
    ) {
      aiError = "Lütfen önce güncel seçim için bağlam önizlemesini oluşturup onaylayın.";
      actions.onRerender();
      return;
    }
    const baseUrl = composeBaseUrl(aiScheme, aiHost);
    const trimmedPrompt = aiPromptDraft.trim();
    if (!baseUrl || !aiModel.trim() || !trimmedPrompt) {
      aiError = "Uç nokta adresi, model ve istek metni zorunludur.";
      actions.onRerender();
      return;
    }
    const seq = ++aiRunSeq;
    aiRunBusy = true;
    aiError = null;
    actions.onRerender();
    try {
      const config = {
        provider: aiProvider,
        base_url: baseUrl,
        model: aiModel.trim(),
        api_key:
          aiProvider === "OpenAiCompatible" && aiApiKeyMemory.trim()
            ? aiApiKeyMemory.trim()
            : null,
      };
      const response = await aiRunAssistant({
        config,
        repoId: reqRepoId,
        selectedPaths: reqPaths,
        includeDiff: reqIncludeDiff,
        mode: state.aiMode || "CodeReview",
        prompt: trimmedPrompt,
      });
      const current = actions.getState ? actions.getState() : state;
      if (seq !== aiRunSeq || current.activeRepoId !== reqRepoId) {
        return;
      }
      actions.onUpdateAiDraft({ aiResponse: response });
    } catch (err) {
      const current = actions.getState ? actions.getState() : state;
      if (seq !== aiRunSeq || current.activeRepoId !== reqRepoId) {
        return;
      }
      aiError = err instanceof Error ? err.message : String(err);
    } finally {
      if (seq === aiRunSeq) {
        aiRunBusy = false;
        actions.onRerender();
      }
    }
  });

  body.append(promptField, sendBtn);

  if (state.aiResponse) {
    const respCard = document.createElement("div");
    respCard.className = "stack-xs";
    const respHead = document.createElement("div");
    respHead.className = "row-between";
    const rTitle = document.createElement("span");
    rTitle.className = "text-sm font-semibold";
    rTitle.textContent = `AI Yanıtı (${state.aiResponse.model})`;
    const rCopy = document.createElement("button");
    rCopy.type = "button";
    rCopy.className = "btn btn-sm";
    rCopy.appendChild(createIcon("copy", { size: 13 }));
    const rcl = document.createElement("span");
    rcl.textContent = "Kopyala";
    rCopy.appendChild(rcl);
    rCopy.addEventListener("click", () =>
      actions.onCopyText(state.aiResponse.reply, "AI yanıtı"),
    );
    respHead.append(rTitle, rCopy);

    const replyBox = document.createElement("div");
    replyBox.className = "ai-reply-box";
    replyBox.textContent = state.aiResponse.reply;
    respCard.append(respHead, replyBox);
    body.appendChild(respCard);
  }

  card.append(head, body);
  wrap.appendChild(card);
  return wrap;
}

/**
 * Render MCP Hub & AI Review Drawer (`activeMode === "mcp"`).
 *
 * @param {HTMLElement | null} container
 * @param {object | null} activeRepo
 * @param {object} state
 * @param {object} actions
 */
export function renderMcpAiView(container, activeRepo, state, actions) {
  if (!container) {
    return;
  }

  const repoId = activeRepo?.repo_id ?? null;
  if (repoId !== aiLastRepoId) {
    aiLastRepoId = repoId;
    aiPreviewSeq += 1;
    aiRunSeq += 1;
    aiPreviewMeta = null;
    aiPreviewConfirmed = false;
    aiPreviewBusy = false;
    aiRunBusy = false;
    aiError = null;
  }

  const tabs = document.createElement("div");
  tabs.className = "tab-bar";
  tabs.setAttribute("role", "tablist");
  tabs.setAttribute("aria-label", "MCP ve AI sekmeleri");

  for (const [id, label, icon] of [
    ["hub", "Bağlantılar ve izinler", "cpu"],
    ["audit", "Denetim günlüğü", "eye"],
    ["ai", "AI inceleme", "sparkles"],
  ]) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = activeSubTab === id ? "tab-btn active" : "tab-btn";
    btn.setAttribute("role", "tab");
    btn.setAttribute("aria-selected", activeSubTab === id ? "true" : "false");
    btn.appendChild(createIcon(icon, { size: 14 }));
    const lbl = document.createElement("span");
    lbl.textContent = label;
    btn.appendChild(lbl);
    btn.addEventListener("click", () => {
      activeSubTab = id;
      actions.onRerender();
    });
    tabs.appendChild(btn);
  }

  const wrap = document.createElement("div");
  wrap.className = "panel-scroll";

  if (Array.isArray(state.pendingApprovals) && state.pendingApprovals.length > 0) {
    const banner = document.createElement("div");
    banner.className = "status-banner status-banner--warning";
    banner.appendChild(createIcon("shield-alert", { size: 16 }));
    const txt = document.createElement("span");
    txt.textContent = `${state.pendingApprovals.length} işlem onayı bekliyor.`;
    banner.appendChild(txt);
    wrap.appendChild(banner);
  }

  if (activeSubTab === "audit") {
    wrap.appendChild(buildAuditTab(state, actions));
  } else if (activeSubTab === "ai") {
    wrap.appendChild(buildAiDrawerTab(activeRepo, state, actions));
  } else {
    wrap.appendChild(buildHubTab(activeRepo, state, actions));
  }

  container.replaceChildren(tabs, wrap);
}
