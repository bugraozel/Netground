import { readChannelMessages } from "./bridge.js";
import { identity } from "./identity.js";
import { t } from "./i18n.js";

function localDay(seconds) {
  const date = new Date(seconds * 1000);
  return [date.getFullYear(), date.getMonth() + 1, date.getDate()]
    .map(n => String(n).padStart(2, "0")).join("-");
}

export function buildChatSearch(body, close, state, isCurrent, navigate) {
  const panel = document.createElement("div");
  panel.className = "chat-search";
  panel.dataset.repoId = state.activeRepoId;
  body.append(panel);
  function field(tag, label) {
    const el = document.createElement(tag);
    el.className = "input";
    el.setAttribute("aria-label", label);
    panel.append(el);
    return el;
  }
  const query = field("input", t("Mesajlarda ara"));
  query.type = "search";
  query.placeholder = t("Mesajlarda ara");
  const channel = field("select", t("Tüm kanallar"));
  channel.add(new Option(t("Tüm kanallar"), ""));
  const channels = new Map(state.channels.map(c => [c.id ?? c.name, c.name]));
  for (const [id, name] of channels) channel.add(new Option("#" + name, id));
  const author = field("select", t("Tüm üyeler"));
  author.add(new Option(t("Tüm üyeler"), ""));
  const names = new Map();
  for (const member of state.members) {
    const person = identity(member, state);
    const label = [person.name, person.handle].filter(Boolean).join(" ");
    names.set(member.user_pubkey_hash, label);
    author.add(new Option(label, member.user_pubkey_hash));
  }
  const day = field("input", t("Tarih"));
  day.type = "date";
  const list = document.createElement("div");
  list.className = "chat-results";
  list.setAttribute("aria-live", "polite");
  panel.append(list);
  const visible = m => m.kind === "chat_note" && !m.hidden && !m.retracted && m.verified;
  const fold = text => text.normalize("NFC").toLowerCase().replaceAll("i\u0307", "i");
  let messages = [];
  let request = 0;
  async function refresh(target) {
    const seq = ++request;
    messages = [];
    list.replaceChildren();
    try {
      const rows = await readChannelMessages(state.activeRepoId, target?.channel ?? null);
      if (!panel.isConnected || seq !== request || !isCurrent()) return;
      if (target) {
        if (!rows.some(m => visible(m) && m.message_id === target.message_id)) {
          return refresh();
        }
        close();
        await navigate(target.channel);
        requestAnimationFrame(() => {
          if (!isCurrent()) return;
          const row = [...document.querySelectorAll(".chat-msg[data-message-id]")]
            .find(el => el.dataset.messageId === target.message_id);
          row?.focus({ preventScroll: true });
          row?.scrollIntoView({ block: "center" });
        });
        return;
      }
      messages = rows.filter(visible).reverse();
      render();
    } catch {
      if (seq !== request || !panel.isConnected) return;
      messages = [];
      list.textContent = t("Mesajlara erişilemiyor.");
    }
  }
  function render() {
    list.replaceChildren();
    if (!isCurrent()) return;
    const term = fold(query.value.trim());
    const hits = messages.filter(m =>
      (!channel.value || m.channel === channel.value) &&
      (!author.value || author.value === m.author_pubkey_hash) &&
      (!day.value || localDay(m.created_at_unix) === day.value) && fold(m.message).includes(term));
    if (!hits.length) list.textContent = t("Sonuç bulunamadı.");
    let start = 0;
    function appendPage() {
      const page = hits.slice(start, start + 50);
      for (const hit of page) {
        const button = document.createElement("button");
        button.className = "chat-hit";
        button.type = "button";
        const info = document.createElement("small");
        info.textContent = ["#" + (channels.get(hit.channel) ?? hit.channel),
          names.get(hit.author_pubkey_hash) ?? hit.author_hint, localDay(hit.created_at_unix)].join(" · ");
        button.append(info, hit.message.slice(0, 240));
        button.onclick = () => refresh(hit);
        list.append(button);
      }
      start += page.length;
      if (start < hits.length) {
        const more = document.createElement("button");
        more.type = "button";
        more.className = "btn";
        more.textContent = t("Daha fazla göster");
        more.onclick = () => { more.remove(); appendPage(); };
        list.append(more);
      }
    }
    appendPage();
  }
  panel.addEventListener("input", render);
  void refresh();
}

