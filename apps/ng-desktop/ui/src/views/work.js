import { t } from "../i18n.js";

function node(tag, cls, label) {
  const el = document.createElement(tag);
  el.className = cls;
  if (label) el.textContent = label;
  return el;
}

function field(tag, label) {
  const el = node(tag, tag === "select" ? "select" : "input");
  el.setAttribute("aria-label", label);
  if (tag !== "select") el.placeholder = label;
  return el;
}

export function renderWork(body, state, api) {
  const writable = state.members.some(m => m.is_self && ["Admin","Moderator","Member"].includes(m.role));
  const names = new Map(state.members.map(m => [m.user_pubkey_hash,
    m.confirmed_profile?.display_name || m.member_tag || m.user_pubkey_hash.slice(0,8)]));
  const labels = new Map(state.taskLabels.map(l => [l.id,l.name]));
  const statuses = {todo:t("Yapılacak"), doing:t("Devam ediyor"), done:t("Tamamlandı")};
  const list = node("div", "work-list");
  const info = node("div", "text-sm");
  info.setAttribute("role","status");
  let busy = false;

  async function refresh(change, focusId) {
    if (busy || (change && !api.active())) return false;
    busy = true;
    list.inert = true;
    try {
      if (change) await api.write(change);
      const cards = await api.read();
      if (!api.active()) return false;
      list.replaceChildren();
      info.textContent = cards.length ? "" : t("Henüz iş kartı yok.");
      for (const [key,label] of Object.entries(statuses)) {
        const group = cards.filter(c => c.status === key);
        if (!group.length) continue;
        list.append(node("h3","text-sm",label+" · "+group.length));
        for (const {draft,id,revision} of group) {
          const card = node("article","work-card");
          card.append(node("strong","",draft.title));
          if (draft.description) card.append(node("p","review-text",draft.description));
          const row = node("div","row-wrap");
          const owner = draft.member ? names.get(draft.member) : labels.get(draft.label);
          row.append(node("span","badge",owner || (draft.member || draft.label ? t("Artık mevcut değil") : t("Atanmamış"))));
          if (draft.commit) {
            const link = node("button","inline-hash-link","#"+draft.commit.slice(0,8));
            link.title = draft.commit;
            link.onclick = () => { if (api.active()) api.show(draft.commit); };
            row.append(link);
          }
          if (writable) {
            const status = field("select",t("Durum")+" · "+draft.title);
            for (const [k,v] of Object.entries(statuses)) status.add(new Option(v,k));
            status.value = key;
            status.onchange = async () => {
              if (!await refresh({move:{id,revision,status:status.value}},id)) status.value = key;
            };
            row.append(status);
            if (id === focusId) requestAnimationFrame(() => status.focus());
          }
          card.append(row);
          list.append(card);
        }
      }
      return true;
    } catch (err) {
      info.textContent = api.error(err);
      return false;
    } finally { busy = false; list.inert = false; }
  }

  if (writable) {
    const form = node("form","work-form");
    const title = field("input",t("İş başlığı"));
    title.required = true;
    title.maxLength = 100;
    const description = field("textarea",t("Açıklama"));
    description.maxLength = 1000;
    description.rows = 2;
    const owner = field("select",t("Kişi veya görev etiketi"));
    owner.add(new Option(t("Atanmamış"),""));
    for (const [id,name] of names) owner.add(new Option("@"+name,"m"+id));
    for (const [id,name] of labels) owner.add(new Option("#"+name,"l"+id));
    const commit = field("select",t("İlgili kayıt"));
    commit.add(new Option(t("Kayıt bağlama"),""));
    for (const c of state.commitHistory) commit.add(new Option("#"+c.short_oid+" · "+c.message_summary,c.oid));
    const send = node("button","btn btn-primary",t("Kart oluştur"));
    form.append(title,description,owner,commit,send);
    form.onsubmit = async e => {
      e.preventDefault();
      if (busy || !title.value.trim()) return;
      const target = owner.value;
      const create = {title:title.value.trim(),description:description.value.trim(),
        member:target.startsWith("m")?target.slice(1):null, label:target.startsWith("l")?target.slice(1):null,
        commit:commit.value||null};
      form.inert = true;
      if (await refresh({create})) form.reset();
      form.inert = false;
      title.focus();
    };
    body.append(form);
  }
  body.append(info,list);
  refresh();
}
