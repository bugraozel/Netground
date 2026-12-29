import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {LANGUAGES, normalizeLanguage, setLanguage, t} from "../ui/src/i18n.js";
import {LABELS} from "../ui/src/labels.js";
import {settingsEntryMatches, settingsTargetForQuery} from "../ui/src/views/settings_view.js";
import {memberRoles} from "../ui/src/views/inspector.js";
import {formatApprovalAction} from "../ui/src/approval_modal.js";
for (const [lang, nav, send] of [
  ["tr","Ayarlar","Gönder"],["en","Settings","Send"],["de","Einstellungen","Senden"],
  ["fr","Paramètres","Envoyer"],["es","Ajustes","Enviar"],
  ["zh-Hant","設定","傳送"],["zh-Hans","设置","发送"],["ja","設定","送信"],["ko","설정","보내기"],
]) {
  setLanguage(lang);
  assert.equal(LABELS.settings, nav);
  assert.equal(t("Gönder"), send);
  assert.match(t("{count} mesaj", {count: 5}), /5/);
  assert.equal(t("untranslated key"), "untranslated key");
}
for (const [lang, zero, one, two] of [
  ["tr","0 mesaj","1 mesaj","2 mesaj"],
  ["en","0 messages","1 message","2 messages"],
  ["de","0 Nachrichten","1 Nachricht","2 Nachrichten"],
  ["fr","0 message","1 message","2 messages"],
  ["es","0 mensajes","1 mensaje","2 mensajes"],
  ["ko","메시지 0개","메시지 1개","메시지 2개"],
]) {
  setLanguage(lang);
  assert.deepEqual([0,1,2].map(count => t("{count} mesaj", {count})), [zero, one, two]);
}
setLanguage("en");
assert.equal(t("{count} satır · {size}", {count:1, size:"4 KB"}), "1 line · 4 KB");
assert.equal(t("{count} dosya değişti, +{added} / -{removed} satır", {count:1, added:2, removed:0}), "1 file changed, +2 / -0 lines");
assert.equal(t("Ekip güncellemeleri tamamlandı ({count} yeni etkinlik).", {count:1}), "Team updates complete (1 new event).");
assert.equal(Object.keys(LANGUAGES).length,9);
assert.equal(normalizeLanguage("unknown"),"tr");
setLanguage("unknown");
assert.equal(LABELS.settings,"Ayarlar");

const source = readFileSync(new URL("../ui/src/i18n.js", import.meta.url), "utf8");
const catalog = JSON.parse(source.split("const catalogs = ")[1].split("\n};")[0] + "\n}");
assert(Object.keys(catalog.en).length >= 760);
for (const lang of Object.keys(catalog)) {
  assert.deepEqual(Object.keys(catalog[lang]), Object.keys(catalog.en));
  setLanguage(lang);
  for (const [key, value] of Object.entries(catalog[lang])) {
    assert(value.trim());
    assert.deepEqual((value.match(/\{\w+\}/g) || []).sort(), (key.match(/\{\w+\}/g) || []).sort());
    assert.equal(t(key),value);
    if (key.includes("{count}")) {
      const single = t(key, {count:1});
      assert(single.includes("1"));
      assert.deepEqual((single.match(/\{\w+\}/g) || []).sort(),
        (key.replaceAll("{count}", "").match(/\{\w+\}/g) || []).sort());
    }
  }
}
assert.notEqual(catalog["zh-Hant"]["Dosyalar"], catalog["zh-Hans"]["Dosyalar"]);
for (const [input, output] of [["zh-TW","zh-Hant"],["zh_HK","zh-Hant"],["ZH-hans-CN","zh-Hans"],["zh-CN","zh-Hans"],["ja-JP","ja"],["ko-KR","ko"],["en-US","en"],[null,"tr"]]) assert.equal(normalizeLanguage(input),output);
const examples = {
  en: ["Restore selected version", "Allow once", "Close verification summary"],
  de: ["Ausgewählte Version wiederherstellen", "Einmal zulassen", "Verifizierungsübersicht schließen"],
  fr: ["Restaurer la version sélectionnée", "Autoriser une fois", "Fermer le résumé de vérification"],
  es: ["Restaurar versión seleccionada", "Permitir una vez", "Cerrar resumen de verificación"],
  "zh-Hant": ["還原選取的版本", "僅允許一次", "關閉驗證摘要"],
  "zh-Hans": ["还原选定版本", "仅允许一次", "关闭验证摘要"],
  ja: ["選択したバージョンに戻す", "今回のみ許可", "検証概要を閉じる"],
  ko: ["선택한 버전으로 복원", "한 번만 허용", "검증 요약 닫기"],
};
for (const [lang, expected] of Object.entries(examples)) {
  setLanguage(lang);
  assert.deepEqual(["Seçilen sürüme geri dön", "Bir kez izin ver", "Doğrulama özetini kapat"].map(key => t(key)), expected);
  const summary = t("{count} dosya değişti, +{added} / -{removed} satır", {count: 7, added: 3, removed: 2});
  assert.match(summary, /7/);
  assert.match(summary, /\+3/);
  assert.match(summary, /-2/);
  assert(t("#{channel} kanalına mesaj yaz…", {channel: "测试-dev"}).includes("#测试-dev"));
}
const queries = {en:"security number",de:"Sicherheitsnummer",fr:"numéro de sécurité",es:"número de seguridad","zh-Hant":"安全號碼","zh-Hans":"安全号码",ja:"セキュリティ番号",ko:"보안 번호",tr:"güvenlik numarası"};
const expectedRoles = {en:"Administrator",de:"Administrator",fr:"Administrateur",es:"Administrador","zh-Hant":"管理員","zh-Hans":"管理员",ja:"管理者",ko:"관리자",tr:"Yönetici"};
for (const [lang, query] of Object.entries(queries)) {
  setLanguage(lang);
  assert.equal(settingsTargetForQuery("security",query),"advanced");
  assert(settingsEntryMatches(["security","shield","Güvenlik"],"Projeler",query));
  assert.equal(memberRoles.Admin.label, expectedRoles[lang]);
  const action = formatApprovalAction({Push:{repo_name:"測試-project",message:"özgün mesaj"}});
  assert.equal(action.repoName,"測試-project");
  assert.equal(action.detail,"özgün mesaj");
  assert.equal(action.kindLabel,t("Ekiple değişiklik paylaş"));
}
const uiRoot = fileURLToPath(new URL("../ui/src", import.meta.url));
let literalCount = 0;
function verifyKeys(folder) {
  for (const entry of readdirSync(folder,{withFileTypes:true})) {
    const path = join(folder,entry.name);
    if (entry.isDirectory()) verifyKeys(path);
    else if (entry.name.endsWith(".js") && entry.name !== "i18n.js") {
      const code = readFileSync(path,"utf8");
      for (const match of code.matchAll(/\bt\(\s*("(?:[^"\\]|\\.)*")/g)) {
        const key = JSON.parse(match[1]);
        assert(Object.hasOwn(catalog.en,key), `Missing translation: ${entry.name}: ${key}`);
        literalCount++;
      }
    }
  }
}
verifyKeys(uiRoot);
assert(literalCount >= 800);
console.log(`All nine languages, eight ${Object.keys(catalog.en).length}-key catalogs, ${literalCount} literal call sites, placeholder, role, permission, and localized search checks passed`);
