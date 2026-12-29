# Netground — Faz 4E ürün boşlukları ve günlük kullanım önerisi
28 Aralık 2026 tarihli ilk değerlendirme. 29 Aralık'ta [Faz 4E uygulama planı](../plans/2026-12-25-phase4-p2p-network.md) Görev 19 ile başladı. Aşağıdaki tablo başlangıç durumunu gösterir. Sonraki işler öncelik sırasındadır. Faz 4D'nin açık kabul koşulları korunur.

## 1. Neyi zaten yaptık, ne eksik?
Kaynak incelemesi: `apps/ng-desktop/src/tauri_commands.rs`, `backend.rs` (update_chat_channel, search_palette), `ui/src/views/sidebar.js`, `chat_view.js`, `code_view.js`, `crates/ng-social/src/events.rs`, `crates/ng-core/src/store.rs`. Önceki Sandbox kanal testleri ve mevcut plan/progress referans alındı.

| Alan | Mevcut | Açık boşluk / karar |
|---|---|---|
| Sohbet kanalları | Oluştur, yeniden adlandır, arşivle (Admin/Moderatör); sabit kanal ID'si, eski mesajlar, genel/sistem korumalı | Arşivden çıkarma yok: backend arşivli kaydı düzenlenebilir kabul etmiyor; yalnız UI düğmesi eklemek yetmez. Kanal düzenleme eylemi var ama sağ tık/üç nokta, konu, sıralama ve kategori yok. |
| Mesajlaşma | İmzalı/şifreli sohbet, commit paylaşımı, satır inceleme yorumu, moderatör gizle/geri göster; görünen ad | Yanıtlama, kendi mesajını düzenleme/geri çekme, reaksiyon, sabitleme, okunmamış ve taslak akışı bulunmadı. Mention alanı protokolde var; masaüstü gönderiminde boş bırakılıyor. |
| Arama | Ctrl+K proje, kanal, dosya ve commit arama | Sohbet içeriği araması, Unicode dil duyarlı arama ve sonuçtan mesaja gitme ayrı iş. |
| Proje yaşam döngüsü | Oluştur / katıl, kayıtlı projeler, proje adı eşitleme, yönetici rolleri, kurtarma ve yedek | Projeyi listeden çıkar/yeniden ekle, yerel klasöre git, taşınmış klasörü yeniden bağla, projeden ayrıl ve yönetici devri günlük akışı açık değil. Dosya silme ile üyelikten ayrılmayı kesinlikle ayır. |
| Geliştirici deneyimi | Dosya, diff, commit geçmişi, kaydet/paylaş, getir/çek, satır yorumu, Time Machine, MCP yetkileri | Masaüstü dal seçimi/yaratımı, dal arası karşılaştırma, bekleyen inceleme/çözüm ve iş takibini bütünleştirme açık ürün fırsatları; Git motoru/CLI mevcutken kopyalamayın. |
| Dil | 9 dilde katalog ve seçim var; genişletme çalışması sürüyor | Tüm görünür metin / hata / onay / erişilebilirlik yerelleştirmesi ve dil başına kalite kontrolü. Kimlik, proje adı ve sohbet içeriğini çevirmeyin. |

## 2. Faz 4E-1 — Öncelikli: günlük kullanım için eksik temel akışlar (kapalı beta öncesi)
**Kanal yönetimi:** Kanal yanındaki üç nokta ve sağ tık menüsü (klavye alternatifli); ad, konu/açıklama, kategori, sıralama, bildirim sessize alma, arşiv/geri yükle. Yönetici/moderatör izinleri mevcut imzalı kurala göre; kullanıcıya açık durum/önizleme ve arşiv onayı. Arşivden çıkarıldığında aynı ID, aynı geçmiş; ad çakışması güvenli çözülsün. Varsayılan sistem kanalları korunsun. Kalıcı silme ÖNERİLMEZ: P2P'de başka kopyaların gerçekten yok edileceği söylenemez. Varsayılan silme arşivleme, arşiv görünümü daraltılabilir.

**Sohbet temel akışı:** Mesaja yanıtla (kaynak olay hash'i, güvenli atıf), kendi mesajını düzenle/geri çek (orijinal imzalı olayın üzerine yazma; yeni imzalı olay ve sürüm), moderator gizle/geri göster ile ayrı; yerel kanal başına gönderilmemiş taslak, okunmamış işareti, son okunana dön, Ctrl+F yerel yetkili mesaj araması (kanal/yazar/tarih), tek tık mesaj bağlantısını kopyala. @kullanici önerisi gerçek proje üyelerinden; kişi referansına göre mention, yerel bildirim tercihi ve rahatsız etmeyin; izinli olmayan kopya veya dış telemetri yok. Pin ve basit reaksiyonlar düşük maliyetli ama temel mesaj akışı oturduktan sonra. Yanıtlar eski/erişilemeyen mesajdan gizli içerik açığa çıkarmamalı.

**Proje yaşam döngüsü:** Proje menüsü: yeniden adlandırma (imzalı yönetici kararı), Explorer'da klasörü aç, klasörü yeniden bağla (geçerli repo ID'si kontrolü), yerel favori/sıralama, projeyi listeden kaldır (disk dosyalarını asla silme), tekrar ekleme. Üyelikten ayrılmayı yerel listeden kaldırmadan ayır. Ayrılmada sonuçları açıklayan teyit, son yönetici koruması, yetkili devretme ve yeni epoch; mevcut yetki iptali eski veriyi uzak cihazdan sihirli şekilde silmez. Proje silme ayrı, yedek/çok açık onay gerektiren ileri iş; ilk beta için gerekmez.

**Kabul:** İki bağımsız sentetik profil ve hem P2P hem hosted akışta Admin/Moderator/Member/ReadOnly matrisi; UI ve backend reddi; Unicode/Japonca/Çince isimler; offline bekleyen olaylar, aynı anda kanal değişiklikleri, yeniden başlatma, eski istemci ve backup/restore. Mevcut kanal ID'si ve olay hash'leri korunmalı. Tema/9 dil/klavye ve gerçek temiz Sandbox kanıtı.

## 3. Faz 4E-2 — Geliştirici iş akışını diğer araçlardan ayıran özellikler
- Dal seçici (aktif dal, değişiklik var uyarısı), dal oluştur ve güvenli geçiş, karşılaştırma; birleştirme/çatışma önizlemesi, otomatik destructive reset yok. CLI/native Git'in mevcut güvenli işleyişini kullan.
- İnceleme kutusu: açık/çözülmüş satır yorumları, değişiklik/onay isteği durumu, doğru commit/diff bağlantısı. Kod işbirliği için Discord benzeri sohbetin en değerli farkı.
- Ekip iş listesi: sade görev kartı (başlık, açıklama, kişiye/etikete atama, durum, ilgili commit veya mesaj). Ayrı görev etiketleri zaten var; izinlerle karıştırma. Tam Jira klonu değil.
- Paylaşım/çakışma durumu: yerel kaydedildi / paylaşılmayı bekliyor / senkron / ayrıştı / engellendi; bekleyen iş listesi, gerekçesi ve açık yeniden deneme; gerçek durumdan üret, sahte çevrimiçi durumu gösterme.
- MCP yetkileri: proje/ajan bazlı grant özet, son işlem ve hızlı iptal; mevcut Read/Draft/Write/Project-full ve strict policy, audit korunur. Küçük değişiklik özetlerinde ayrım, kullanıcı onayını atlama yok.

**Kabul:** Kirli dosya ve aynı anda değişiklik senaryoları, dosya kaybı yok, snapshot/restore ve izin regresyonu, iki ayrı ekip üyesi, model bağlantısında gerçek yetki iptali, veri dışarı sızmaz.

## 4. Faz 4E-3 — İleri / beta geri bildiriminden sonra
- Gerçek özel kanal / rol bazlı erişim: mevcut proje epoch anahtarıyla yalnız UI'da saklamak gizlilik değildir. Ayrı kanal anahtarı, imzalı üyelik/rotasyon, eski üyelerin geçmişe erişim politikası, blind seed ve offline/cold-backup uyumluluğu tasarlanmalı. Güvenlik denetimi olmadan özel kanal pazarlama iddiası yok.
- Ek dosya / görsel paylaşımı: şifreli blob, boyut limiti, imzalı metadata, mime doğrulama, tehlikeli dosyayı otomatik açmama, offline aktarım, diskte kotaya sayma. Her dosya hash bağlamında yetki kontrolü.
- Kişisel görünüm: avatar (güvenli dosya formatı ve boyut), durum/çevrimiçi yalnız gerçek sinyallerle, kanalları kendi tarafında favorileme, klavye kısayolları, yerel bildirimler ve ses tercihi.
- Davet kullanım süresi, iptal, denetim kaydı: mevcut imzalı kabul/peer ticket akışını incele; sızıntı halinde süreli/audience-bağlı yetki ve yeni epoch, eski token'lar geriye dönük yanlış güven yaratmamalı.
- İsteğe bağlı yönetilen relay/seed, Pro lisanslama Faz 5; beta kalite kapılarından sonra.

## 5. Sıralama ve yapılmayacaklar
Önce 4D'de kalan güvenlik, i18n ve native testleri tamamla. 4E-1 küçük kabul dilimleri: kanal geri yükleme → proje menüsü → mesaj yanıt/düzenleme/geri çekme → okunmamış/taslak/mention/arama. Sonra 4E-2. Yeni protokol nesnesi gerekiyorsa tasarım ve uyumluluk testleri önce. Mevcut kaynak dosyaları, ağ kimliği, imzalı geçmiş, eski paket ve gerçek test kanıtları korunur. Tam çalışma alanı regresyonu yalnız anlamlı değişiklik sonunda; yerel hedefli test ve bağımsız Sandbox, güncel paket hash'i. Kaynak kod özel, dağıtım yok. Üç gerçek kullanıcı ile talimatsız kullanım, iki fiziksel cihaz ve farklı ağlar, imzalı kurulum ve güvenlik incelemesi açık beta kapıları. Kapsamı şişirmemek için ses/video, bot mağazası, sosyal ağ / genel Discord klonu, mobil ve web sürümü şimdilik yok.

Kanalı geri açma ve kendi mesajını geri çekme P0, sabitleme ve tepkiler P1, özel kanal ve dosya aktarımı P2 olarak sıralandı. Protokol ayrıntıları gelişmiş ekranda kalır.
