import { LANGUAGES, t } from "../i18n.js";
import { createIcon } from "../icons.js";
import { avatar, identity, profileEditor } from "../identity.js";
import {
  getChannelNotificationRule,
  getShortcuts,
  getSoundEnabled,
} from "../preferences.js";
import { buildMembersInspector, buildProfileExchange, memberRoles } from "./inspector.js";
import { renderVaultView, renderSecurityView } from "./vault_security_view.js";
import { renderP2pView } from "./p2p_view.js";
import { renderMcpAiView } from "./mcp_ai_view.js";

const user = [
  ["profile", "user", "Profilim", "Görünen adını ve kullanıcı adını düzenle.", "hesap adım @ isim"],
  ["appearance", "columns", "Görünüm", "Tema ve teknik ayrıntılar bu cihazda saklanır.", "açık koyu sistem renk"],
  ["device", "key", "Cihaz ve güvenlik", "Kimlik paketini paylaş veya kurtarma kitini güvenli bir yere kaydet.", "parola anahtar davet"],
  ["mcp", "sparkles", "Yapay zekâ ve entegrasyonlar", "İstemcileri bağla, izinleri ve işlem geçmişini denetle.", "ai mcp onay bağlantı denetim"],
  ["server", "server", "Bağlantılar", "Kendi sunucunu kullanan ekipler için bu cihazın sunucu adresi.", "url ağ host http sunucu adresi"],
  ["about", "info", "Hakkında", "Netground masaüstü uygulaması", "yayıncı mini dev works lisans sürüm"],
];
const project = [
  ["general", "layers", "Genel", "Bu projeyi ve yerel çalışma klasörünü incele.", "dosya yol proje adı"],
  ["people", "users", "Üyeler ve roller", "Erişimi görmek veya değiştirmek için bir kişi seç.", "moderatör yönetici yetki davet üye ekle"],
  ["labels", "hash", "Görev etiketleri", "Kimin ne üzerinde çalıştığını göster. Görev etiketleri izin vermez.", "backend frontend tasarımcı etiket ata"],
  ["p2p", "server", "Paylaşım ve bağlantı", "Ekip bağlantısını, eşitlemeyi ve geçmiş paylaşımını yönet.", "ağ seed bağlantılar p2p eş imza"],
  ["security", "shield-check", "Güvenlik ve izinler", "Erişimini incele ve ekip kimliklerini doğrula.", "gelişmiş kimliği doğrula güvenlik numarası parmak izi anahtar doğrulama kimlik onay devir kod cihaz yetki"],
  ["vault", "archive", "Yedekleme ve kurtarma", "Yedek oluştur veya ayrı bir klasöre geri yükle.", "ngbak geri al zaman makinesi geçmiş snapshot"],
];
export const projectCategory = id => project.some(item => item[0] === id);
const fold = text => text.normalize("NFKC").toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").replaceAll("ı", "i").normalize("NFC");
const verificationAliases = "gelişmiş|doğrula|doğrulama|güvenlik numarası|parmak izi|kimlik";
function verificationWords() {
  return [...new Set([verificationAliases, t(verificationAliases)].flatMap(value => fold(value).split("|")))];
}

export function settingsTargetForQuery(category, text) {
  const query = fold(text.trim());
  if (category !== "security" || !query || [fold("Güvenlik"), fold(t("Güvenlik"))].includes(query)) return null;
  return verificationWords().some(word => word && (query.includes(word) || (query.length >= 2 && word.startsWith(query))))
    ? "advanced" : null;
}

export function settingsEntryMatches(entry, scope, text) {
  const verification = entry[0] === "security" ? verificationWords().join(" ") : "";
  return fold([scope, ...entry, ...entry.map(value => t(value)), verification].join(" ")).includes(fold(text.trim()));
}
function node(tag, text, cls) {
  const el = document.createElement(tag);
  if (text) el.textContent = text;
  if (cls) el.className = cls;
  return el;
}
function button(text, icon, handler, cls = "btn") {
  const el = node("button", text, cls);
  el.type = "button";
  if (icon) el.prepend(createIcon(icon, { size: 16 }));
  el.addEventListener("click", handler);
  return el;
}

export function renderSettingsView(container, state, actions) {
  const repo = state.workspaces.find(ws => ws.repo_id === state.activeRepoId);
  const id = state.category || "profile";
  const self = state.members.find(m => m.is_self);
  const admin = self?.role === "Admin";
  const old = container.querySelector(".preferences");
  const same = old?.dataset.category === id && old?.dataset.project === (repo?.repo_id || "");
  const scroll = same ? old.querySelector(".preferences-pane").scrollTop : 0;
  // Data refreshes can rebuild the settings view while someone is navigating
  // with the keyboard. Retain the stable navigation target and search caret.
  const restoreNavFocus = same && old.dataset.target === String(state.settingsTarget)
    && old.querySelector(".preferences-nav").contains(document.activeElement);
  const focused = restoreNavFocus ? document.activeElement : null;
  const searchFocused = focused?.matches("input[type=search]");
  const caret = searchFocused ? [focused.selectionStart, focused.selectionEnd, focused.selectionDirection] : null;
  const categoryFocus = focused?.dataset.category;
  const backFocused = focused === old?.querySelector("[data-settings-back]");
  const root = node("div", "", "preferences");
  root.dataset.category = id;
  root.dataset.project = repo?.repo_id || "";
  const nav = node("nav", "", "preferences-nav");
  nav.setAttribute("aria-label", t("Ayar kategorileri"));
  const back = button(t("Çalışma alanına dön"), "x", actions.onBack, "btn btn-ghost");
  back.dataset.settingsBack = "";
  const search = node("input", "", "input");
  search.type = "search";
  search.placeholder = t("Ayarlarda ara");
  search.setAttribute("aria-label", search.placeholder);
  search.value = same ? old.querySelector("input[type=search]").value : "";
  const results = node("div", "", "preferences-links");
  function filter() {
    const query = fold(search.value.trim());
    results.replaceChildren();
    for (const [scope, entries] of [[t("Kullanıcı ayarları"), user], [t("Proje ayarları"), project]]) {
      const found = entries.filter(entry => settingsEntryMatches(entry, scope, query));
      if (!found.length) continue;
      results.append(node("h2", scope));
      if (entries === project && !repo) {
        results.append(node("p", t("Önce bir proje aç."), "text-secondary"));
        if (state.identity) results.append(button(t("Proje aç"), "folder", actions.onOpenRepoModal));
        else results.append(button(t("Profil oluştur"), "user", actions.onBack));
      }
      for (const [key, icon, label] of found) {
        const item = button(t(label), icon, () => {
          const target = settingsTargetForQuery(key, query);
          if (search.value) {
            search.value = "";
            filter();
          }
          actions.onSettings(key, target);
        }, "nav-item");
        item.dataset.category = key;
        item.disabled = entries === project && !repo;
        if (key === id) {
          item.classList.add("active");
          item.setAttribute("aria-current", "page");
        }
        results.append(item);
      }
    }
    if (!results.childElementCount) results.append(node("p", t("Ayar bulunamadı. Başka bir sözcük dene.")));
  }
  filter();
  search.addEventListener("input", e => { if (!e.isComposing) filter(); });
  search.addEventListener("compositionend", filter);
  search.addEventListener("keydown", e => {
    if (e.isComposing || e.keyCode === 229) { e.stopPropagation(); return; }
    const first = results.querySelector("button:not(:disabled)");
    if (e.key === "Enter") { e.preventDefault(); first?.click(); }
    if (e.key === "ArrowDown") { e.preventDefault(); first?.focus(); }
  });
  nav.append(back, search, results);
  const pane = node("section", "", "preferences-pane");
  const body = node("div", "", "preferences-body");
  const [, icon, title, description] = [...user, ...project].find(entry => entry[0] === id);
  const heading = node("h1", t(title));
  heading.tabIndex = -1;
  heading.prepend(createIcon(icon, { size: 22 }));
  const scope = projectCategory(id) ? t("Proje ayarları") : t("Kullanıcı ayarları");
  body.append(node("div", [scope, repo?.repo_name].filter(Boolean).join("  /  "), "scope"),
    heading, node("p", t(description), "text-secondary"));
  const content = node("div", "", "settings-controls");
  body.append(content);
  pane.append(body);
  root.append(nav, pane);

  switch (id) {
    case "profile":
      if (state.identity) {
        content.append(profileEditor(state, actions));
        if (repo) {
          const avCard = node("div", "", "card avatar-card");
          const avHead = node("div", "", "card-header");
          const avTitle = node("h2", "", "card-title");
          avTitle.append(createIcon("user", { size: 16 }), node("span", t("Profil görseli (Avatar)")));
          avHead.append(avTitle);
          const avBody = node("div", "", "card-body stack");
          const selfAvatar = state.memberAvatars?.find(a => a.user_pubkey_hash === self?.user_pubkey_hash)?.data_url || null;
          const selfPerson = identity(self || { is_self: true }, state);
          const avPreview = node("div", "", "row-wrap");
          avPreview.append(avatar(selfPerson, selfAvatar), node("span", t("En fazla 256 KiB, 512×512 px. PNG, JPEG veya WebP kabul edilir; EXIF ve üst veriler yükleme öncesi silinir."), "text-xs text-muted"));
          const avLabel = node("label", t("Görsel dosyası"));
          avLabel.htmlFor = "avatar-file-path";
          const avRow = node("div", "", "row");
          const avInput = node("input", "", "input attachment-path-input");
          avInput.id = avLabel.htmlFor;
          const avStatus = node("p", "", "text-xs text-muted");
          avStatus.setAttribute("role", "status");
          const pickBtn = button(t("Görsel seç…"), "upload", async () => {
            try {
              const picked = await actions.onPickAvatarFile?.();
              if (picked) avInput.value = picked;
            } catch (err) {
              avStatus.textContent = String(err?.message || err);
            }
          });
          avRow.append(avInput, pickBtn);
          const avBtns = node("div", "", "row-wrap");
          const uploadBtn = button(t("Avatarı yükle"), "shield-check", async () => {
            const fp = avInput.value.trim();
            if (!fp) {
              avStatus.textContent = t("Önce bir görsel dosyası seçin.");
              return;
            }
            uploadBtn.disabled = true;
            avStatus.textContent = "";
            try {
              await actions.onSetProfileAvatar?.(repo.repo_id, fp);
              avStatus.textContent = t("Avatar güncellendi.");
            } catch (err) {
              avStatus.textContent = String(err?.message || err);
            } finally {
              uploadBtn.disabled = false;
            }
          }, "btn btn-primary");
          const clearBtn = button(t("Avatarı kaldır"), "x", async () => {
            clearBtn.disabled = true;
            avStatus.textContent = "";
            try {
              await actions.onSetProfileAvatar?.(repo.repo_id, null);
              avStatus.textContent = t("Avatar kaldırıldı.");
            } catch (err) {
              avStatus.textContent = String(err?.message || err);
            } finally {
              clearBtn.disabled = false;
            }
          });
          avBtns.append(uploadBtn, clearBtn);
          avBody.append(avPreview, avLabel, avRow, avBtns, avStatus);
          avCard.append(avHead, avBody);
          content.append(avCard);
        }
      } else content.append(button(t("Profil oluştur"), "user", actions.onBack));
      break;
    case "appearance": {
      const themes = node("div", "", "theme-options");
      for (const [key, label] of [["light", t("Açık")], ["dark", t("Koyu")], ["system", t("Sistem")]]) {
        const option = button(label, null, () => actions.onTheme(key), "theme-option");
        option.dataset.choice = key;
        option.setAttribute("aria-pressed", String(key === state.theme));
        option.prepend(node("span", "", "theme-preview"));
        if (key === state.theme) option.append(createIcon("check", { size: 16 }));
        themes.append(option);
      }
      const languageLabel = node("label", t("Dil"));
      languageLabel.htmlFor = "ui-language";
      const language = node("select", "", "input");
      language.id = "ui-language";
      for (const [code, name] of Object.entries(LANGUAGES)) {
        const option = node("option", name);
        option.value = code;
        option.selected = code === state.language;
        language.append(option);
      }
      language.addEventListener("change", () => actions.onLanguage(language.value));
      content.append(languageLabel, language,
        node("p", t("Ana ekranlar çevrildi. Bazı gelişmiş ekranlar Türkçe kalabilir."), "text-secondary"));
      content.append(node("h2", t("Tema")), themes, actions.modeSwitch(state),
        node("p", t("Dosya ve bağlantı ayrıntılarını varsayılan olarak açık tutar."), "text-secondary"));
      {
        const userHash = state.identity?.pubkey_hash || "local";
        const prefsCard = node("div", "", "card prefs-card");
        const prefsHead = node("div", "", "card-header");
        const prefsTitle = node("h2", "", "card-title");
        prefsTitle.append(createIcon("settings", { size: 16 }), node("span", t("Bildirimler ve kısayollar")));
        prefsHead.append(prefsTitle);
        const prefsBody = node("div", "", "card-body stack");
        prefsBody.append(node("p", t("Bu ayarlar yalnızca bu cihazda saklanır."), "text-xs text-muted"));

        const soundLabel = node("label", "", "technical-preference");
        const soundCb = document.createElement("input");
        soundCb.type = "checkbox";
        soundCb.id = "pref-sound-enabled";
        soundCb.checked = getSoundEnabled(userHash);
        soundCb.addEventListener("change", () => actions.onSetSoundEnabled?.(soundCb.checked));
        soundLabel.append(soundCb, t("Yerel bildirim sesi"));
        prefsBody.append(soundLabel);

        if (repo && state.activeChannel) {
          const ruleLabel = node("label", t("Aktif kanal bildirim kuralı"));
          ruleLabel.htmlFor = "pref-channel-notify";
          const ruleSelect = node("select", "", "input");
          ruleSelect.id = ruleLabel.htmlFor;
          for (const [val, lbl] of [
            ["all", t("Tüm mesajlar")],
            ["mentions", t("Yalnızca bahsedilmeler")],
            ["muted", t("Sessiz")],
          ]) {
            const opt = node("option", lbl);
            opt.value = val;
            ruleSelect.append(opt);
          }
          ruleSelect.value = getChannelNotificationRule(userHash, repo.repo_id, state.activeChannel);
          ruleSelect.addEventListener("change", () =>
            actions.onSetChannelNotificationRule?.(repo.repo_id, state.activeChannel, ruleSelect.value),
          );
          prefsBody.append(ruleLabel, ruleSelect);
        }

        const shortcuts = getShortcuts(userHash);
        const scStatus = node("p", "", "text-xs text-muted");
        scStatus.id = "shortcut-status";
        scStatus.setAttribute("role", "status");
        const shortcutRows = [
          ["toggle_inspector", t("Sağ paneli aç/kapat")],
          ["open_settings", t("Ayarları aç")],
          ["focus_composer", t("Mesaj kutusuna odaklan")],
        ];
        for (const [actionKey, labelText] of shortcutRows) {
          const row = node("div", "", "shortcut-row");
          const lbl = node("label", labelText);
          lbl.htmlFor = `shortcut-${actionKey}`;
          const input = node("input", "", "input mono");
          input.id = lbl.htmlFor;
          input.value = shortcuts[actionKey] || "";
          const saveBtn = button(t("Kaydet"), null, () => {
            const res = actions.onSetShortcut?.(actionKey, input.value);
            if (!res?.ok) {
              scStatus.textContent = res?.reason === "reserved"
                ? t("Bu kısayol sistem tarafından ayrılmıştır (Ctrl+K, Ctrl+F, Esc, Shift+F10).")
                : res?.reason === "duplicate"
                  ? t("Bu kısayol başka bir işlem için zaten kullanılıyor.")
                  : t("Geçersiz kısayol bileşimi.");
            } else {
              input.value = res.combo;
              scStatus.textContent = t("Kısayol kaydedildi: {combo}", { combo: res.combo });
            }
          }, "btn btn-sm");
          saveBtn.dataset.saveShortcut = actionKey;
          row.append(lbl, input, saveBtn);
          prefsBody.append(row);
        }
        prefsBody.append(scStatus);
        prefsCard.append(prefsHead, prefsBody);
        content.append(prefsCard);
      }
      break;
    }
    case "server": content.append(actions.serverForm(state), button(t("Durumu yenile"), "refresh", actions.onReload)); break;
    case "about":
      content.append(node("h2", "Netground 0.1.0"), node("p", t("Yayıncı: Mini Dev Works")),
        node("p", t("Lisans · FSL-1.1-ALv2")), node("p", t("Ctrl + K ile projelerde, dosyalarda ve komutlarda ara. Esc ile çalışma alanına dön.")));
      break;
    case "general": {
      const shortcuts = node("div", "", "row-wrap");
      shortcuts.append(button(t("Projeleri aç"), "folder-open", actions.onHome),
        button(t("Durumu yenile"), "refresh", actions.onReload));
      content.append(node("h2", repo.repo_name), node("p", t("Bu cihazdaki klasör")),
        node("code", repo.local_path || t("Klasör bilgisi alınamadı")),
        node("p", repo.sync_mode === "P2p" ? t("Cihazlar arası eşitleme") : t("Sunucu üzerinden eşitleme")), shortcuts);
      break;
    }
    case "people":
    case "labels":
      if (!admin) content.append(node("p", t("Değişiklikleri yalnızca proje yöneticileri yapabilir."), "text-secondary"));
      content.append(buildMembersInspector(state, actions, same ? old.querySelector(".settings-controls") : null, id === "labels"));
      if (id === "people" && state.settingsTarget === "invite" && admin) {
        const invite = node("div");
        renderSecurityView(invite, repo, state, actions, "invite");
        content.prepend(invite);
      }
      break;
    case "device":
      renderSecurityView(content, null, state, actions, "device");
      break;
    case "security": {
      const access = memberRoles[self?.role];
      content.append(node("h2", access?.label || t("Erişim doğrulanamadı")), node("p", access?.access),
        button(t("Yapay zekâ izinleri"), "sparkles", () => actions.onSettings("mcp")));
      if (self?.profile_registry_problem) content.prepend(node("p", t("Profil kaydı doğrulanamadı."), "status-banner status-banner--error"));
      const advanced = node("details", "", "advanced-security");
      advanced.open = Boolean(state.settingsTarget) || (same && old.querySelector(".advanced-security")?.open);
      const verification = node("div");
      renderSecurityView(verification, repo, state, actions, "security");
      advanced.append(node("summary", t("Gelişmiş · Kimliği doğrula ve cihazları incele")),
        node("p", t("Güvenlik numaralarını başka bir güvenilir kanaldan karşılaştır. Farklıysa paylaşımı durdur ve ekip yöneticisine ulaş.")),
        verification);
      if (self) advanced.append(buildProfileExchange(self, state, actions));
      advanced.append(button(t("Kurtarma kiti"), "key", () => actions.onSettings("device")));
      content.append(advanced);
      break;
    }
    case "mcp":
      renderMcpAiView(content, repo, state, actions, same ? old.querySelector(".mcp-permissions") : null);
      break;
    case "p2p": {
      if (repo.sync_mode === "P2p") renderP2pView(content, repo, state, actions);
      else content.append(button(t("Sunucu adresi"), "server", () => actions.onSettings("server")),
        button(t("Güncellemeleri al"), "download", actions.onFetchAndRefresh));
      const policy = node("div");
      renderSecurityView(policy, repo, state, actions, "policy");
      content.append(policy);
      break;
    }
    case "vault":
      renderVaultView(content, repo, state, actions);
      if (repo) content.prepend(button(t("Değişiklikleri geri al"), "history", () => actions.onNavigateMode("time-machine")));
      break;
  }
  container.replaceChildren(root);
  pane.scrollTop = scroll;
  if (!same || old.dataset.target !== String(state.settingsTarget)) {
    (content.querySelector("#member-admission-heading, .verify-target") || heading).focus();
    results.querySelector(".active")?.scrollIntoView({ block: "nearest" });
  } else if (restoreNavFocus) {
    const target = searchFocused ? search : backFocused ? back
      : [...results.querySelectorAll("button[data-category]")].find(item => item.dataset.category === categoryFocus);
    if (target && !target.disabled) {
      target.focus({ preventScroll: true });
      if (caret) search.setSelectionRange(...caret);
    }
  }
  root.dataset.target = String(state.settingsTarget);
}
