import { t } from "./i18n.js";
export function normalizeUsername(input) {
  const value = input.trim().replace(/^@/, "");
  return /^[a-zA-Z0-9_]{3,32}$/.test(value) ? value.toLowerCase() : "";
}

export function isDisplayHint(hint) {
  return typeof hint === "string" && Boolean(hint.trim()) &&
    !/^(?:üye\s*)?#?[a-f0-9]{8,}$/iu.test(hint.trim()) &&
    !/^refs\/remotes\/p2p\//iu.test(hint.trim()) &&
    !/[\p{Cc}\p{Cf}]/u.test(hint);
}

export function identity(member, state, hint = "") {
  const legacy = isDisplayHint(hint) ? hint.trim() : "";
  const profile = member?.confirmed_profile;
  const name = profile?.display_name || (member?.is_self && state.profileName) ||
    legacy || (member?.is_self ? t("Profilini tamamla") : t("Yeni üye"));
  const words = name.trim().split(/\s+/);
  const initials = [words[0], ...(words.length > 1 ? [words.at(-1)] : [])]
    .map(word => Array.from(word)[0]).join("").toLocaleUpperCase("tr");
  return { name, handle: profile ? `@${profile.requested_username}` : "", initials };
}

export function profileStatus(member, members) {
  if (member?.profile_registry_problem) return t("Profil doğrulanamadı. Proje güvenliğini kontrol et.");
  const draft = member?.profile_draft;
  if (!draft) return "";
  if (members.some(other => !other.is_self &&
    other.confirmed_profile?.requested_username === draft.requested_username)) {
    return t("Kullanıcı adı alınmış, başka bir ad seç.");
  }
  return member.confirmed_profile?.requested_username === draft.requested_username &&
    member.confirmed_profile.display_name === draft.display_name
    ? t("Kaydedildi") : t("@{username} · Eşitlenmeyi bekliyor", {username: draft.requested_username});
}

export function avatar(person, avatarDataUrl = null) {
  const el = document.createElement("span");
  el.className = "person-avatar";
  el.setAttribute("aria-hidden", "true");
  if (typeof avatarDataUrl === "string" && avatarDataUrl.startsWith("data:image/")) {
    const img = document.createElement("img");
    img.className = "person-avatar-img";
    img.alt = "";
    img.src = avatarDataUrl;
    el.append(img);
    return el;
  }
  el.textContent = person.initials;
  return el;
}

export function profileEditor(state, actions, first = false) {
  const self = state.members.find(m => m.is_self);
  const initial = self?.profile_draft || self?.confirmed_profile;
  const form = document.createElement("form");
  form.className = "profile-editor stack";
  const preview = document.createElement("div");
  preview.className = "profile-preview";
  form.append(preview);
  function field(title, value, example, max) {
    const label = document.createElement("label");
    label.textContent = title;
    const input = document.createElement("input");
    input.className = "input";
    input.required = true;
    input.placeholder = example;
    input.maxLength = max;
    input.defaultValue = value || "";
    label.append(input);
    form.append(label);
    return input;
  }
  const name = field(t("Görünen ad"), initial?.display_name ?? state.profileName, "Buğra Özel", 64);
  if (first) name.id = "onboard-profile-name";
  const user = field(t("Kullanıcı adı"), initial?.requested_username ?? state.profileUsername, "@bugra", 33);
  user.autocapitalize = "none";
  user.spellcheck = false;
  function update() {
    const person = identity({ is_self: true }, { profileName: name.value.trim() || t("Adın") });
    preview.replaceChildren(avatar(person), person.name, ` @${user.value.trim().replace(/^@/, "") || t("kullanıcıadı")}`);
  }
  form.addEventListener("input", () => { form.dataset.dirty = "true"; update(); });
  update();
  const note = document.createElement("p");
  note.className = "text-secondary";
  note.textContent = t("3–32 karakter kullan. İngilizce harf, rakam ve alt çizgi geçerli. ") +
    (state.activeRepoId ? t("Adın bu proje için onaylanır ve yeni projelerde önerilir.")
      : t("Kullanıcı adın her projede ayrı onaylanır."));
  const status = document.createElement("p");
  status.setAttribute("role", "status");
  status.textContent = profileStatus(self, state.members);
  const save = document.createElement("button");
  save.className = "btn btn-primary";
  save.textContent = first ? t("Devam et") : t("Kaydet");
  const controls = document.createElement("div");
  controls.className = "row-wrap";
  controls.append(save);
  if (!first) {
    const cancel = document.createElement("button");
    cancel.type = "reset";
    cancel.className = "btn btn-ghost";
    cancel.textContent = t("İptal");
    form.addEventListener("reset", () => {
      status.textContent = profileStatus(self, state.members);
      delete form.dataset.dirty;
      queueMicrotask(update);
    });
    controls.append(cancel);
  }
  form.append(note, status, controls);
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const username = normalizeUsername(user.value);
    if (!name.value.trim() || !username) {
      status.textContent = !name.value.trim() ? t("Görünen adını yaz.") : t("Kullanıcı adı geçersiz. Örnek: @bugra");
      (!name.value.trim() ? name : user).focus();
      return;
    }
    save.disabled = true;
    status.textContent = t("Kaydediliyor…");
    try {
      status.textContent = await actions.onSaveProfile(name.value.trim(), username, first);
      delete form.dataset.dirty;
      user.value = username;
      user.defaultValue = username;
      name.defaultValue = name.value;
      update();
    } catch (error) {
      const message = error?.message || String(error);
      status.textContent = message.includes("zaten kullanılıyor")
        ? t("Kullanıcı adı alınmış, başka bir ad seç.") : message;
    } finally {
      save.disabled = false;
    }
  });
  return form;
}
