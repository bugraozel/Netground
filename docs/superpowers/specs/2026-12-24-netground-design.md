# Netground — Uçtan Uca Kuantum-Sonrası Şifreli İşbirlikçi Yazılım Geliştirme Platformu Tasarım Belgesi

**Tarih:** 2026-12-24  
**Durum:** İncelendi — Kullanıcı Onayına Hazır  
**Hedef Dil / Ekosistem:** Rust (Çekirdek, CLI, Sunucu, MCP, Masaüstü Arka Ucu) + Tauri 2 (Özel Masaüstü Yazılım Arayüzü)

---

## 1. Amaç ve Vizyon (Intent & Why)

Netground, geliştiricilerin kaynak kodlarını, geliştirme geçmişlerini ve ekip içi iletişimlerini üçüncü parti bulut platformlarına (GitHub vb.) düz metin olarak emanet etmeden birlikte yazılım geliştirebilecekleri, **tamamen uçtan uca şifreli (E2EE)** ve **kuantum sonrası kriptografi (PQC)** ile korunan yeni nesil bir geliştirme platformudur.

Platform yalnızca soğuk bir kod deposu değildir; küçük ve orta ölçekli geliştirici ekiplerinin gündelik akışına uyacak şekilde:
- `"knk auth tarafını güncelledim, pull al"` tarzında samimi, hızlı ve doğrudan commit'lere bağlı **uçtan uca şifreli anlık bildirim ve aktivite akışı** sunar.
- Ekip üyelerinin birbirinden güncel kodu kesintisiz **fetch/pull** edebilmesini ve projelerini **doğrulanabilir şifreli yedekler (snapshot & cold backup)** halinde saklayabilmesini sağlar.
- Geliştiricinin kendi makinesinde çalışan **Codex, Antigravity, Claude** gibi yapay zeka kodlama ajanlarının ve harici **MCP (Model Context Protocol)** araçlarının, sunucu sıfır-bilgi (Zero-Knowledge) kuralını bozmadan yerel politika ve onay kapılarıyla projeye bağlanmasına olanak tanır.
- Tarayıcıda uzak bir web sunucusuna güvenmek yerine, çekirdeği doğrudan içinde barındıran **Netground'un kendi özel masaüstü yazılım arayüzü (`ng-desktop`)** ve hızlı **CLI (`ng`)** ile çalışır.

---

## 2. Hedefler, Kapsam Dışı Olanlar ve Kırmızı Çizgiler

### Hedefler (Goals)
1. **Gerçek Sıfır-Bilgi (Zero-Knowledge) E2EE:** Uzak sunucu (kendi barındırılan veya ortak) hiçbir zaman düz metin kaynak kodu, dosya/dizin adları, commit mesajları, branch/tag isimleri veya `"knk güncelledim"` ekip mesajlarını göremez.
2. **Kuantum Sonrası Hibrit Güvenlik (HNDL Koruması):** "Şimdi Topla, Sonra Kuantum Bilgisayarla Çöz" (Harvest-Now-Decrypt-Later) saldırılarına karşı tüm anahtar değişimi ve dijital imzalarda **Klasik + NIST PQC hibrit** şemalar kullanılır.
3. **Sıfır Sürtünmeli Geliştirici & Ajan Akışı:** Yerel çalışma klasörü Git-uyumlu kalır; mevcut IDE'ler, terminal araçları ve Claude/Codex/Antigravity ajanları projeyi ek dönüşüm gerekmeden doğrudan kullanabilir.
4. **Sosyal Commit & Anlık Ekip Akışı:** Push/commit anında ekip üyelerine E2EE anlık bildirim düşer; ekip arkadaşları bildirim üzerinden tek tıkla/komutla farkları (diff) inceleyip güncel hali çekebilir.
5. **Çok Katmanlı Şifreli Yedekleme:** Ekip kopyaları + kör sunucuda değiştirilemez şifreli snapshot'lar + sunucu tamamen kaybolsa bile Kurtarma Kiti ile açılabilen çevrimdışı (cold) şifreli yedek arşivleri.
6. **Politika Kontrollü MCP & AI Köprüsü:** Yerel `ng-mcp` sunucusu sayesinde Codex, Antigravity, Claude ve diğer MCP istemcileri izin verilen repolarda güvenli biçimde çalışır; kritik işlemler (push, ekip bildirimi, yedek geri yükleme) insan onay kapısından geçer.
7. **Özel Masaüstü Yazılım Arayüzü:** GitHub benzeri repo/kod/diff gezgini, canlı `"knk güncelledim"` ekip akışı, yedekleme zaman çizelgesi, üye güvenlik numarası doğrulama ve MCP ajan izin/onay merkezi sunan yerel masaüstü uygulaması.

### Kapsam Dışı Olanlar — V1 (Non-Goals)
- Herkese açık, şifresiz sosyal kod keşif ağı (public star/trending/fork ekosistemi).
- Sunucu tarafında çalışan CI/CD runner'lar veya sunucu tarafı AI kod indeksleme (Zero-Knowledge prensibini doğrudan bozar).
- Sıfırdan Git-uyumsuz yepyeni bir VCS nesne modeli icat etmek.
- V1'de tam sunucusuz NAT-delici P2P senkronizasyonu (çekirdekteki `SyncTransport` soyutlamasıyla V2/Faz 4 eklentisi olarak önü açık bırakılır).
- V1'de mobil (iOS/Android) istemciler.

### Kırmızı Çizgiler (Anti-Goals)
- Uzak sunucunun, proxy'nin veya üçüncü parti bir servisin düz metin kod, dosya adı, commit mesajı veya ekip sohbeti görmesi — sistem teknik olarak çalışsa bile **başarısızlık** sayılır.
- Bir AI ajanının (Claude/Codex/Antigravity) kullanıcının açık politikası ve onayı olmadan koda push atması, anahtar döndürmesi, üye eklemesi/çıkarması veya yetkisiz bir repoyu okuması.
- Yalnızca PQC'ye (klasik yedek olmadan) güvenmek veya kendi kriptografik primitifimizi icat etmek.
- Kullanıcının anahtarlarını uzak bir web sunucusundan indirilen JavaScript kodunun yönetmesi.

---

## 3. Değerlendirilen Yaklaşımlar ve Seçilen Mimari (Approaches)

### Yaklaşım A (Seçilen): Git-Uyumlu Hibrit E2EE + Kör Sunucu + Yerel MCP + Özel Masaüstü Uygulaması
- **Özet:** Yerel çalışma dizini Git uyumludur (`gitoxide`/`gix` Rust motoru). Push/fetch sırasında Rust çekirdeği tüm nesneleri, referansları (branch/tag), commit metadata'sını ve ekip mesajlarını istemcide Hibrit PQC ile şifreleyip kör bir Rust sunucusuna (`netground-server`) iletir. Taşıma katmanı `SyncTransport` trait'i ile soyutlanır; böylece ileride P2P yedek düğümü çekirdeği değiştirmeden eklenebilir.
- **Ödünler:** Git'in nesne/commit modelini şifreli paketler içinde taşır; senkronizasyon ve çevrimdışı erişim için tek binary'lik bir kör sunucu (self-host veya ortak) çalıştırılır.
- **Neden Seçildi:** Codex, Antigravity ve Claude gibi yerel ajanlarla sıfır sürtünmeyle çalışır; arkadaş çevrimdışı olsa bile fetch ve yedekleme kesintisiz çalışır; sağlam PQC + MCP + özel masaüstü uygulamasını gerçekçi sürede kararlı hale getirmeyi sağlar.

### Yaklaşım B (Elendi — Faz 4 Eklentisine Ayrıldı): Tamamen P2P (Iroh/QUIC) Sunucusuz Ağ
- **Özet:** Merkezi sunucu olmadan doğrudan eşler arası senkronizasyon ve isteğe bağlı `ng-vault` yedek düğümü.
- **Ödünler:** NAT geçişi, çevrimdışı çakışma yönetimi ve grup anahtar tutarlılığı V1 karmaşıklığını 2–3 kat artırır. `SyncTransport` soyutlaması sayesinde P2P yedek/eşitleme ileride eklenti olarak getirilecektir.

### Yaklaşım C (Elendi): Sıfırdan Kuantum-Sonrası Özel VCS Motoru
- **Özet:** Git'i tamamen bırakıp sıfırdan patch/DAG tabanlı yeni bir VCS yazmak.
- **Ödünler:** Çok yüksek mühendislik maliyeti ve mevcut IDE/AI ajan ekosistemiyle uyumsuzluk riski.

---

## 4. Sistem Mimarisi ve Rust Workspace Yapısı

Tüm proje tek bir Cargo Workspace altında modüler Rust crate'leri ve Tauri 2 masaüstü uygulaması olarak organize edilir:

```text
Netground/
├── Cargo.toml                  # Rust workspace tanımı
├── crates/
│   ├── ng-crypto/              # Hibrit PQC (ML-KEM-768+X25519, ML-DSA-65+Ed25519), AEAD, KDF, Recovery Kit
│   ├── ng-vcs/                 # gitoxide (gix) tabanlı Git köprüsü, şifreli chunk/pack deposu, şifreli manifest
│   ├── ng-social/              # E2EE "knk güncelledim" aktivite/ping akışı, yorum ve inceleme olay DAG'ı
│   ├── ng-sync/                # SyncTransport trait, HTTPS/WS kör sunucu istemcisi, şifreli snapshot & cold backup
│   ├── ng-core/                # Kimlik, OS Keychain, yerel repo kayıt defteri, politika motoru, birleşik API
│   ├── ng-server/              # Tek binary Kör (Zero-Knowledge) Rust sunucusu (axum + SQLite/Postgres + blob store)
│   ├── ng-cli/                 # Hızlı komut satırı istemcisi (`ng`)
│   └── ng-mcp/                 # Yerel MCP sunucusu (stdio / localhost SSE) + ajan politika & onay köprüsü
└── apps/
    └── ng-desktop/             # Özel Netground Masaüstü Uygulaması (Tauri 2: ng-core gömülü + yerel UI)
```

### Temel Tasarım Kararları
- **Kullanıcı Kararları:**
  - Rust çekirdek ve sunucu ekosistemi.
  - Kuantum sonrası uçtan uca şifreleme.
  - Samimi, hızlı ekip commit/bildirim deneyimi (`"knk güncelledim haberin olsun"`).
  - Karşılıklı güncel fetch ve güvenilir yedekleme.
  - Codex, Antigravity, Claude entegrasyonu ve MCP bağlanabilirliği.
  - Netground'un kendi özel yazılım arayüzü (`ng-desktop`).
- **Teknik Tercihlerimiz (Mimari Öneriler — Onayınızla Kesinleşir):**
  - **Özel Masaüstü Arayüzü için Tauri 2:** `ng-core` Rust kodu doğrudan masaüstü uygulamasının ana sürecinde (in-process) çalışır; şifre çözme ve kriptografi Rust'ta yapılır, arayüz yalnızca yerel olarak paketlenmiş (bundled) statik dosyalardan yüksek kaliteli kod/diff/sohbet deneyimi sunar. Uzak sunucudan hiçbir script/UI yüklenmez (katı CSP).
  - **Git Motoru için `gitoxide` (`gix`):** Saf Rust Git nesne/pack/diff motoru; C `libgit2` derleme sürtünmesinden kaçınır ve Windows/Linux/macOS'ta tek araç zinciriyle derlenir. (Karmaşık 3-way merge kenar durumları için standart Git merge algoritması `ng-vcs` içinde deterministik olarak uygulanır veya isteğe bağlı sistem `git` yedeklemesi net arayüzle ayrılır.)
  - **Sunucu Yığını (`ng-server`):** `axum` (HTTP/2 + WebSocket) + varsayılan gömülü `SQLite` (tek komutla sıfır kurulum self-host) ve isteğe bağlı `PostgreSQL` + yerel disk veya S3-uyumlu nesne deposu.
  - **Yerel Kimlik & Daemon Paylaşımı:** `ng-cli`, `ng-mcp` ve `ng-desktop` aynı yerel kullanıcı veritabanı/kasasına (`~/.netground` veya `%LOCALAPPDATA%\Netground`) ve tek bir yerel arka plan servisine (`ngd` veya `ng-desktop` gömülü IPC — Windows Named Pipe / Unix Domain Socket) bağlanır. Böylece `ng-mcp` üzerinden bir ajan push istediğinde canlı onay penceresi doğrudan `ng-desktop`'ta açılabilir!

---

## 5. Kriptografi ve Güvenlik Modeli (`ng-crypto`)

### 5.1 Kriptografik Primitifler (Sıfır Özel Algoritma)
- **Hibrit Anahtar Kapsülleme (KEM):** `X25519` + **NIST FIPS 203 `ML-KEM-768`**. İki paylaşılan sır X-Wing tarzı IND-CCA2 transcript bağlamıyla `BLAKE3` KDF üzerinden birleştirilir (`derive_key("netground-v1-hybrid-kem", x25519_ss || mlkem_ss || ephemeral_x25519_pk || recipient_x25519_pk || len(mlkem_ct) || mlkem_ct || len(context) || context)`). Algoritmalardan biri kırılsa dahi diğeri gizliliği korur.
- **Hibrit Dijital İmza:** `Ed25519` + **NIST FIPS 204 `ML-DSA-65`**. Her iki imza da doğrulanmadan hiçbir manifest, commit paketi, üye değişikliği veya ekip mesajı kabul edilmez.
- **Simetrik Doğrulamalı Şifreleme (CMT-4 Key-Committing AEAD):** `XChaCha20-Poly1305` (192-bit rastgele nonce) + mesaj başına `BLAKE3` alt-anahtar türetimi ve 32 baytlık `key_commitment = BLAKE3_keyed(key, "netground-v1-aead-cmt4\0" || nonce || aad || poly1305_tag)` doğrulaması (invisible salamanders / çok-anahtarlı saldırılara karşı tam anahtar-bağlılık). Tüm şifreli zarflarda sabit genişlikli **Associated Data (AAD)** olarak `protocol_version || repo_id || epoch || object_type` bağlanır (cross-context replay engellenir).
- **İçerik Adresleme ve Anahtar Türetme:** `BLAKE3` (KDF + anahtarlı MAC).
- **Kurtarma Kiti Şifreleme:** `Argon2id` (yüksek bellek/iterasyon parametreleriyle) + 24 kelimelik kurtarma ifadesi veya çevrimdışı kurtarma dosyası.

### 5.2 Anahtar Hiyerarşisi ve Yaşam Döngüsü
1. **Kullanıcı Kök Kimliği (`User Root Identity`):** Hem Hibrit İmza çifti (`Ed25519 + ML-DSA-65`) hem de uzun ömürlü bir **Hibrit Kurtarma KEM çifti (`X25519 + ML-KEM-768`)** içerir *(mühendislik tercihi)*. Yeni cihaz yetkilendirme, cihaz iptal sertifikaları ve felaket kurtarma için kullanılır; Argon2id ile korunan çevrimdışı **Kurtarma Kiti** içinde saklanır.
2. **Cihaz Kimliği (`Device Identity`):** Her makine için benzersiz Hibrit İmza + Hibrit KEM çifti. Özel anahtarlar işletim sisteminin güvenli kasasında (Windows Credential Manager / macOS Keychain / Linux Secret Service) saklanır; düz metin diske yazılmaz.
3. **Ayrıştırılmış Repo Epoch Anahtarları (`VCS_REK_e` ve `SOCIAL_REK_e`):** Her repo için **kod** ve **sosyal akış** anahtar zincirleri birbirinden bağımsız tutulur; böylece depo sahibi geçmiş erişim politikasını esnek biçimde yönetebilir:
   - `VCS_REK_e` → `BLAKE3` KDF ile `blob_enc_key` (kod chunk'ları), `manifest_enc_key` (branch/tag/repo adı), `dedup_mac_key` (**anahtarlı tekilleştirme:** `blob_id = BLAKE3_keyed(dedup_mac_key, plaintext_chunk)` — sunucu/saldırgan bilinen bir dosyanın repoda olup olmadığını test edemez).
   - `SOCIAL_REK_e` → `social_enc_key` (`"knk güncelledim"` mesajları, ping'ler ve kod inceleme yorumları).
   - **Anahtar Zarflama (Key Wrapping):** Her aktif epoch anahtarı hem yetkili üyelerin aktif **Cihaz KEM** anahtarlarına hem de her aktif üyenin **Kök Kurtarma KEM** anahtarına ayrı ayrı sarılır. Bu sayede cihaz ve sunucu aynı anda kaybedilse bile herhangi bir aktif üye kendi Kurtarma Kiti ile `.ngbak` soğuk yedeğini veya yeni cihazını açabilir.
4. **Depo Sahibi Kontrollü Geçmiş Erişimi (Yeni Üye Politikası):**
   - Depo sahibi (`Admin`), repo ayarı veya davet bazında yeni katılan üyenin geçmiş erişimini belirler:
     - **Sohbet / Ping Geçmişi (`social_history`):** `FromJoin` *(varsayılan — yeni üye yalnızca katıldığı epoch'tan sonraki `"knk güncelledim"` mesajlarını görür)* veya `Full` *(yeni üyenin zarfına eski `SOCIAL_REK` anahtar çantası da eklenir; O(1) işlem)*.
     - **Kod Geçmişi (`code_history`):** `Full` *(varsayılan — `VCS_REK` tarihsel anahtar çantasıyla tam `git clone` geçmişi O(1) olarak açılır)* veya isteğe bağlı `FreshBaseline` *(katı gizlilik istenirse yeni epoch'ta temiz bir başlangıç snapshot'ı yeniden şifrelenir)*.
5. **Üye Ekleme ve Güvenlik Numarası (TOFU + Doğrulama):**
   - Davet edilen arkadaşın cihaz ve kurtarma genel anahtarları hibrit zarfla ilgili epoch anahtarlarını sarar.
   - İlk eşleşmede iki geliştiriciye kısa bir **Güvenlik Numarası / QR kod** (genel anahtar özetleri) gösterilir; yan kanaldan doğrulandığında sunucu kaynaklı MITM anahtar değiştirme saldırısı engellenir.
6. **Üye Çıkarma (Revocation) ve İleri Gizlilik:**
   - Bir üye çıkarıldığında `Admin` yeni `epoch + 1` oluşturur, yeni `VCS_REK_{e+1}` ve `SOCIAL_REK_{e+1}` üretir ve yalnızca kalan aktif üyelerin anahtarlarına sarıp hibrit imza ile yayınlar.
   - Çıkarılan üye yeni commit, yeni mesaj ve yeni yedekleri asla çözemez. *(Temel E2EE gerçeği: Üyenin çıkarılmadan önce kendi diskine indirip çözdüğü eski geçmiş kriptografik olarak geri alınamaz; bu durum arayüzde açıkça belirtilir.)*

### 5.3 Sunucu Yetkilendirme, Tehdit Modeli ve Geri Alma (Rollback) Koruması
- **Sunucunun Gördüğü *(minimum metadata — mühendislik tercihi)*:** Rastgele `repo_id` (UUID), opak üye kimlik özetleri (`pubkey_hash`), repo rol tablosu (`Admin` / `Member` / `Read-Only` — yönetici imzalı geçişlerle güncellenir), şifreli blob kimlikleri ve boyutları (isteğe bağlı blok doldurma/padding destekli), monotonik `epoch` ve `seq` sayaçları, zaman damgaları.
  - Sunucu bu rol tablosu sayesinde yetkisiz veya çıkarılmış üyelerin CAS yazma, blob flood ve WebSocket abonelik isteklerini düz metin görmeden reddeder. Eşzamanlı yönetici güncellemeleri sunucu CAS (`expected_seq`) kuralıyla deterministik olarak sıralanır.
  - **Kayıt & Keşif *(mühendislik tercihi)*:** Sunucu düzeyinde takma-adlı/anonim `pubkey_hash` kaydı kullanılır (self-host'ta açık veya davet-kodlu kayıt yapılandırılabilir); ekip içi keşif sunucu dizini yerine dış-kanal davet linki + Güvenlik Numarası doğrulamasıyla yapılır.
- **Sunucunun ASLA Görmediği:** Repo adı, açıklaması, kullanıcı gerçek adları, dosya yolları, kod içeriği, commit mesajları, branch/tag isimleri, ekip mesajları, diff'ler, AI sorguları.
- **Anti-Rollback ve Split-View Sınırı *(mühendislik tercihi — şeffaf V1 garantisi)*:**
  - Her şifreli manifest güncellemesi ve sosyal olay önceki durum özetine (`prev_state_hash`) zincirlenir, `epoch` ve `seq` içerir ve yazarın Hibrit PQC anahtarıyla imzalanır.
  - **V1 Garantisi:** İstemci son gördüğü `(epoch, seq, state_hash)` değerini yerelde sabitler (pinning); sunucu eski bir durumu tekrar sunmaya (**rollback**) çalışırsa anında yakalanır ve reddedilir. Çatışan iki zincir karşılaşırsa çatal (**fork**) anında tespit edilir; ek olarak CLI/UI'da ekip arkadaşlarının dış kanaldan karşılaştırabileceği kısa bir **Durum Kök Parmak İzi (State Root Fingerprint)** gösterilir.
  - **Faz 4 Genişlemesi:** Tekil güvenilmeyen bir sunucunun iki geliştiriciye kalıcı olarak farklı ama kendi içinde tutarlı zincir göstermesine (sessiz **split-view / equivocation**) karşı aktif gerçek zamanlı koruma, Faz 4'teki P2P dedikodu (`gossip`) / `ng-vault` tanık düğümleriyle sağlanacaktır.

---

## 6. Veri Modeli, Git Senkronizasyonu ve Sosyal Commit Akışı

### 6.1 Şifreli Repo ve Senkronizasyon (`ng-vcs` + `ng-sync`)
- Yerel çalışma dizini normal bir Git deposudur (`.git` + `.netground/config.toml`).
- `ng push` çalıştığında:
  1. Yeni/değişen Git nesneleri toplanır, sabit üst sınırlı (örn. 1 MiB) şifreli chunk'lara bölünür ve `VCS_REK_e` alt anahtarlarıyla şifrelenir.
  2. Güncel branch/tag haritasını, repo adını ve son commit özetini içeren **Manifest** şifrelenir, `prev_state_hash` ile zincirlenir ve yazarın Hibrit PQC anahtarıyla imzalanır.
  3. Kör sunucu yeni şifreli chunk'ları alır ve **Compare-And-Swap (CAS)** kuralıyla (`expected_seq == current_seq`) yeni manifest başlığını kaydeder. Başkası araya push attıysa sunucu çatışmayı reddeder; istemci önce `ng fetch` yapıp birleştirmeyi (merge/rebase) lokalde tamamlar.
- `ng fetch` / `ng pull` çalıştığında:
  1. İstemci yeni şifreli manifest'i indirir, yazarın Hibrit PQC imzasını ve `prev_state_hash` zincirini doğrular.
  2. Eksik şifreli chunk'ları indirir, deşifre eder, Git nesne deposuna yazar ve yerel remote ref'lerini (`refs/remotes/netground/<branch>`) günceller.

### 6.2 `"knk güncelledim haberin olsun"` — Sosyal Commit & Ekip Akışı (`ng-social`)
- Sosyal katman, repoya bağlı **şifreli ve imzalı bir olay akışıdır (Encrypted Event Log)**.
- Olay türleri:
  - `CommitPing`: Push ile tek seferde veya sonradan gönderilen samimi güncelleme notu (`"knk ödeme akışını güncelledim, pull atıp bi baksana"`), ilgili `commit_oid`, değişen dosya sayısı özeti ve opsiyonel `@üye` etiketlerini içerir.
  - `ChatNote`: Kod dışı hızlı ekip notları.
  - `ReviewComment`: Belirli bir `commit_oid` + dosya/satır aralığına bağlı şifreli kod inceleme yorumu ve onay durumu (`LGTM` / `Değişiklik Gerekli`).
- `ng-server` yeni bir şifreli olay aldığında, bağlı ekip üyelerine WebSocket üzerinden yalnızca *"repo_id X için yeni şifreli olay #seq geldi"* sinyalini iter. İstemci olayı çekip lokalde çözer ve `ng-desktop` (veya CLI) üzerinden masaüstü bildirimi + tek tıkla **"Farkı Gör & Fetchle"** eylemi sunar.

### 6.3 Çok Katmanlı Şifreli Yedekleme ve Kurtarma
1. **Otomatik Sunucu Snapshot'ları:** Her push'ta veya belirlenen aralıklarla (örn. günlük) repo manifest'i ve ilişkili tüm şifreli blob'lar silinmeye karşı korumalı (immutable) bir **Snapshot Etiketi** olarak işaretlenir. Yanlış force-push veya bozulma durumunda önceki herhangi bir snapshot'a tek tıkla dönülebilir.
2. **Çevrimdışı Soğuk Yedek (Cold Backup Export):** `ng backup export --repo <ad> --out yedek.ngbak` komutu (veya masaüstü uygulamasındaki tek tuş), tüm şifreli repo paketlerini, sosyal geçmişi ve tüm aktif üyelerin Kök Kurtarma KEM anahtarlarına sarılı epoch zarflarını tek bir **PQC imzalı taşınabilir arşive** yazar. Harici disk, NAS veya S3'e kopyalanabilir; kör sunucu ve kullanıcının eski bilgisayarı aynı anda kaybolsa bile herhangi bir aktif üye kendi Kurtarma Kiti ile eksiksiz geri yükleme yapabilir.
3. **Gelecek P2P Yedek Düğümü (`SyncTransport`):** Faz 4'te aynı `SyncTransport` arayüzüne eklenecek `ng-vault` düğümü ile ekip üyeleri kendi ev/ofis sunucularını otomatik ikincil kör yedek olarak bağlayabilecektir.

---

## 7. Yapay Zeka Entegrasyonları ve MCP Mimarisi (`ng-mcp`)

### 7.1 Yerel MCP Sunucusu — Codex, Antigravity, Claude Entegrasyonu
- `ng-mcp`, kullanıcının makinesinde yalnızca **yerel** olarak çalışır (`stdio` taşıması varsayılan; ek olarak yalnızca `127.0.0.1` üzerinde rastgele oturum token'lı Streamable HTTP/SSE seçeneği). Ağ dışına asla dinleme açmaz.
- **Otomatik Kurulum Yardımcıları:** `ng mcp config --client claude|codex|antigravity|generic` komutu (ve `ng-desktop` içindeki **"AI Ajanı Bağla"** sihirbazı), ilgili istemcinin standart MCP yapılandırma bloğunu üretir ve kullanıcı onaylarsa yazar.

### 7.2 Dört Katmanlı Ajan Güvenlik Politikası ve İsteğe Bağlı "Sıkı İmza Modu"
Her bağlı ajan (veya MCP istemcisi) için repo bazında izin seviyesi atanır:

| Politika Seviyesi | İzin Verilen Eylemler | Onay Gereksinimi |
| :--- | :--- | :--- |
| **`read` (Varsayılan)** | Repo listesi, durum, diff, commit geçmişi, şifresi çözülmüş `"knk güncelledim"` ekip akışı, yedek listesi | Sessiz (denetim kaydına yazılır) |
| **`draft`** | Yerel branch oluşturma, çalışma dizininde taslak commit/ping hazırlama (ağa çıkış yok) | Opsiyonel bildirim |
| **`write_guarded`** | `commit_and_push`, `team_ping_send`, `fetch_and_merge`, `backup_create`, `backup_restore` | **Zorunlu canlı insan onayı** (`ng-desktop` onay penceresi veya CLI TTY onayı) — onay olmadan PQC imza anahtarına erişilmez |
| **`admin`** | Üye ekleme/çıkarma, anahtar döndürme, kurtarma kiti dışa aktarma | **AI ajanlarına ASLA açılmaz** (yalnızca doğrudan insan eylemi) |

- **Hibrit Güvenlik Sınırı & Repo Bazlı "Sıkı Mod" (Strict Signing Mode):**
  - **Standart Mod (Varsayılan):** `ng-mcp` üzerinden gelen tüm yazma/push/ping istekleri zorunlu canlı insan onayından geçer; geliştiricinin kendi terminalinden attığı `ng push` işlemleri OS Keychain üzerinden hızlıca imzalanır.
  - **Sıkı Mod (Repo Bazında Açılabilir):** Hassas repolarda `strict_human_presence = true` etkinleştirildiğinde, `ng-cli` dahil **tüm** push, ping, geri yükleme ve yönetim işlemlerinde `ng-desktop` canlı onay penceresi veya işletim sistemi biyometrik/parola doğrulaması (Windows Hello / Touch ID / parola) zorunlu tutulur. Böylece terminal erişimi olan yerel bir kodlama ajanı `ng push` komutunu doğrudan çalıştırsa bile insan onayı olmadan PQC imza anahtarını kullanamaz.
- **Denetim Kaydı (Local Audit Log):** Her MCP araç çağrısı (hangi ajan, hangi repo, hangi araç, zaman damgası, onaylandı/reddedildi) yerel şifreli günlükte tutulur ve `ng-desktop`'ta görüntülenir.

### 7.3 V1 MCP Araçları (Tools) ve Kaynakları (Resources)
- **Tools:**
  - `netground_repo_list` — Yetkili yerel repoları ve senkron durumlarını listeler.
  - `netground_repo_status` — Çalışma dizini, uzak fark (ahead/behind) ve aktif epoch bilgisi.
  - `netground_repo_diff` — İki commit veya çalışma dizini arasındaki diff'i döndürür.
  - `netground_team_feed` — Son `"knk güncelledim"` mesajlarını, yorumları ve bağlı commit özetlerini okur.
  - `netground_fetch_updates` — Kör sunucudan şifreli güncellemeleri çekip doğrular.
  - `netground_commit_and_push` *(guarded)* — Commit oluşturur, şifreler, PQC ile imzalar, pushlar ve opsiyonel ekip ping'i gönderir.
  - `netground_send_ping` *(guarded)* — Ekibe şifreli anlık bildirim/yorum gönderir.
  - `netground_backup_create` / `netground_backup_list` — Şifreli snapshot oluşturur/listeler.
- **Resources:**
  - `netground://repos`
  - `netground://repo/{repo_id}/feed`
  - `netground://repo/{repo_id}/status`

### 7.4 Netground İçi İnceleme & Taslak AI Paneli ve Harici MCP İstemcisi (Faz 3)
- `ng-desktop` içinde isteğe bağlı, **kodu doğrudan değiştirmeyen** bir **Gizlilik Odaklı İnceleme & Taslak Asistanı** bulunur *(ağır kod yazma ve düzenleme görevleri zaten MCP üzerinden bağlanan Codex, Antigravity ve Claude ajanları tarafından yürütülür)*:
  - Seçili dosya veya diff üzerinde soru-cevap, güvenlik/kalite incelemesi, commit mesajı ve `"knk güncelledim"` bildirim taslağı üretimi yapar.
  - Kullanıcı kendi yerel modelini (Ollama / `llama.cpp` / LM Studio) veya kendi API anahtarını (BYOK) bağlayabilir; hangi dosyaların bağlama gideceği gönderim öncesinde şeffaf biçimde gösterilir.
  - Kullanıcı isterse harici MCP sunucularını (ör. issue tracker, dokümantasyon, test aracı) salt-okunur bağlam/sorgu için Netground arayüzüne ekleyebilir.

---

## 8. Özel Masaüstü Yazılım Arayüzü (`ng-desktop`)

`ng-desktop`, Netground'un birincil görsel deneyimidir (**Tauri 2** + doğrudan süreç-içi gömülü `ng-core` / `ng-mcp`, sıfır `node_modules` bağımlılığı, katı çevrimdışı CSP `default-src 'self'; connect-src 'none'`).

### 8.1 4 Bölgeli Hibrit Yerleşim (Discord Ergonomisi + GitHub Kod Çalışma Alanı)
1. **En Sol Şerit (Workspace / Ekip Rayı):** Dahil olunan ekipler/organizasyonlar; altta Hızlı Arama (`Ctrl+K` / `Cmd+K`), Güvenlik/Anahtar Merkezi (Kurtarma Kiti, Güvenlik Numaraları & Cihazlar), AI & MCP Merkezi ve Ayarlar.
2. **Sol Navigasyon Paneli (Repolar & Kanallar):**
   - **Repolar:** Açılır-kapanır (accordion) repo listesi — altında **Kod / Dosyalar**, **Commit Geçmişi**, **Değişiklik İstekleri / Diff**, **Repo Sohbeti** ve **Yedekleme Kasası** sekmeleri.
   - **Ekip Kanalları (`#`):** `#genel`, `#duyurular`, `#sistem-olaylari` gibi tamamen şifreli metin kanalları (kanal adları dahi şifreli sosyal zarf içinde taşınır; sunucu görmez).
   - **Alt Durum Şeridi:** Kullanıcı profili, çevrimiçi/senkron durumu ve anlaşılır bağlantı/güvenlik durumu; PQC ve epoch ayrıntıları isteğe bağlı.
3. **Ana Çalışma Alanı (Dinamik İçerik):**
   - **Kod Modu (GitHub):** Üstte dosya yolu, değişiklik/paylaşım durumu ve doğrulanmışsa anlaşılır durum etiketi; branch/epoch/repo kimliği ayrıntıları bağlamdan açılır; ortada dosya ağacı + sözdizimi renklendirmeli kod/diff görüntüleyici.
   - **Sohbet & Akış Modu (Discord):** Gerçek zamanlı şifreli `"knk güncelledim"` mesajlaşma, kod blokları, satır içi **`#a1b2c3` commit önizleme kartları**, sistem olayları (yeni üye, epoch değişimi, manifest güncellemesi) ve tek tıkla **"Güncellemeleri al ve incele"**.
4. **Sağ Bağlam Paneli (Varsayılan olarak ihtiyaç halinde açılır; kapatılabilir):**
   - **Sohbet Modunda:** Ekip üyeleri, roller (`Admin` / `Member` / `ReadOnly`) ve Güvenlik Numarası doğrulama durumları.
   - **Kod Modunda:** Seçili dosya/commit'in kriptografik özeti (yazarın PQC imzası `Ed25519 + ML-DSA-65`, CMT-4 `key_commitment` doğrulama durumu, epoch, `state_root_fingerprint`, zaman damgası, değişen satır sayısı).

### 8.2 Temel Etkileşimler ve Görsel Dil
- **Komut Paleti (`Ctrl+K` / `Cmd+K`):** Fare kullanmadan repolar, dosyalar, commit'ler ve kanallar arasında anında geçiş.
- **Sohbet ↔ Kod Köprüsü:** Kod satırına tıklayıp doğrudan repo sohbetinde satır-bağlı tartışma (`ReviewComment`) başlatabilme; sohbetteki `#a1b2c3` commit kartına tıklandığında sayfadan kopmadan **bölünmüş ekranda (split-view)** diff açabilme.
- **Zero-Trust Doğrulama Rozetleri:** Her doğrulanmış commit/manifest/olayda minimal `"Doğrulandı (Ed25519 + ML-DSA-65)"` rozeti ve tıklandığında teknik detayları (hash, epoch, `key_commitment`, imza) gösteren popover.
- **AI & MCP Merkezi + Canlı Onay Penceresi:** Claude / Codex / Antigravity config üretimi, repo bazlı ajan izinleri, şifreli denetim günlüğü, **`ng mcp serve --transport stdio` ile yerel IPC köprüsü üzerinden canlı onay modalı** ve şeffaf bağlam önizlemeli **İnceleme & Taslak AI Paneli** (Ollama / BYOK).
- **Görsel Estetik:** Varsayılan karanlık tema (`#0E1014`, `#161920`), sans-serif arayüz (`Inter` / `Geist` / sistem UI) + monospace kod/hash/epoch tipografisi (`JetBrains Mono` / `Geist Mono`), temiz inline SVG ikonlar, gereksiz gölge/animasyonsuz keskin native masaüstü hissi.

### 8.3 Tek, sade ürün deneyimi — herkes için (Faz 4D, 26 Aralık 2026 kararı)

Netground'un tamamı Discord gibi sezgisel olmalıdır: kullanıcı önce projesini, ekibini, sohbetini ve dosyalarını görür; Git, P2P, MCP veya kriptografi protokollerini öğrenmek zorunda kalmaz. Bu bir Discord kopyası değil, Netground'un kendi marka kimliğiyle tanıdık bir çalışma düzenidir. Faz 4C Görev 7'nin işlevleri korunur. Yeni tasarım kararı önceki ayrı Basit/Uzman deneyiminin yerine geçer: tek ortak navigasyon ve akış; mevcut mod tercihi, gerekiyorsa yalnızca teknik ayrıntı yoğunluğu olarak korunabilir. Uzman kullanıcı da aynı sade gündelik ekranı kullanır; dal, diff, hash, imza, epoch ve denetim ayrıntıları bağlamında açılır. Hiçbir normal eylem mod değiştirmeyi gerektirmez.

- **İlk açılış:** kısa, anlaşılır başlangıç; proje oluştur, mevcut proje aç veya davetle katıl; klasör seçici ve gerçek sonraki adım. Bağlantı türü ve teknik ayarlar gerektiğinde açıklanır. Kurtarma kiti ile kimlik doğrulama açıkça anlatılır.
- **Günlük ekran:** sol çalışma alanları, projeler/kanallar; merkezde sohbet, dosyalar veya değişiklikler; üyeler ve ayrıntılar açılır panelde. Arama, bildirim, geçmiş ve ayarlar kolay bulunur; boş/çevrimdışı durumlar yol gösterir.
- **Dosya ve ekip akışı:** “Değişikliklerimi kaydet”, “Ekiple paylaş”, “Güncellemeleri al”, “Geçmiş”, “Arkadaşını davet et”. Kaydedilen, paylaşılan ve doğrulanan durumlar birbirine karıştırılmaz. Çakışmada yerel çalışma korunur; karşılaştırma ve geri alma etkileri önceden gösterilir.
- **AI bağlantısı:** AI istemcilerini anlaşılır bağlantı kartlarıyla göster; kurulum/izin kapsamı ve yedekleme açık, sonuç gerçekten doğrulanmış olmalı. Onayda hangi ajan, ne yapacak, hangi proje/dosyalar etkilenecek ve kullanıcı hangi izni veriyor görünür. İnsan onayı ve güvenlik politikasından ödün verilmez.
- **Güvenlik ve yedekleme:** gündelik etikette anlam, gerektiğinde teknik kanıt. Riskli durumlar veya eksik bağlantılar gizlenmez. Davet bileti üyelik değildir; yetki, doğrulama ve geçmiş paylaşımı kuralları aynı kalır. Teknik ayarların taşınması güvenlik kontrollerinin kaldırılması anlamına gelmez.
- **Tasarım:** native masaüstü hissi, tutarlı tipografi/ikon/alanlar, sade metin, net birincil aksiyon; gereksiz kart yığınları, süs rozetleri, jargon ve kopya Discord markalaması yok. Klavye, ölçekleme, kontrast ve ekran boyutu kontrolleri yayından önce zorunlu.
- **Başarı ölçütü:** yeni kullanıcı terminal veya rehber gerekmeksizin temel görevleri tamamlar. Gerçek iki cihaz, ağ hataları, yerel veri korunumu, izinler ve kapalı beta testleri Faz 4D çıkış kapılarıdır. İlgili adımlar [Faz 4 planı — 4D Görev 8–12](../plans/2026-12-25-phase4-p2p-network.md#sub-phase-4d--product-wide-ux-simplification--closed-beta-gate-next) içinde tanımlıdır. Bu bölüm planlanan tasarımdır, tamamlanmış uygulama iddiası değildir.

---

## 9. Ürün Konumlandırması, Lisanslama (Apache-2.0 + FSL-1.1), Gelir Modeli ve Aşamalı Yol Haritası

### 9.1 Ürün Konumlandırması, Hibrit Lisanslama ve Gelir Modeli
Netground, kaynak kodu, commit geçmişini, kod inceleme / değişiklik isteklerini (Change Request / PR akışı), ekip sohbetlerini ve yedekleri **baştan sona kuantum sonrası uçtan uca şifrelemeyle (PQ-E2EE)** koruyan tam teşekküllü, yeni nesil bir **yazılım geliştirme platformudur**. Geliştiriciler merkezi buluta düz metin emanet etmeden yerel masaüstü uygulaması (`ng-desktop`) ve CLI (`ng`) üzerinden doğrudan P2P, kendi sunucularında (self-host) veya yönetilen kör bulut tohum düğümleriyle çalışır; isteyen geliştiriciler yerel MCP köprüsüyle Claude/Codex/Antigravity ajanlarını da güvenli onay kapılarıyla bağlayabilir.

**Hibrit Lisanslama Stratejisi (Sıfır Arka-Kapı Şüphesi + Ticari Klon Koruması):**
- **Kripto, Protokol & CLI Çekirdeği (`Apache-2.0` — Gerçek OSI Açık Kaynak):** `ng-crypto`, `ng-vcs`, `ng-social`, `ng-sync`, `ng-core`, `ng-p2p`, `ng-mcp`, `ng-cli`. Güvenlik araştırmacıları ve kurumsal hukuk ekipleri kriptografiyi ve protokolü sınırsızca denetleyebilir.
- **Masaüstü Uygulaması, Sunucu/Seed & Pro Katmanı (`FSL-1.1-Apache-2.0` — Source-Available):** `apps/ng-desktop`, `ng-server`, `ng-seed` ve Faz 5 **Pro / Managed / Enterprise** modülleri. Kodun **tamamı okunabilir ve derlenebilir** (masaüstünde arka kapı şüphesi sıfır), bireysel ve ekip self-host kullanımı tamamen serbesttir; ancak üçüncü tarafların bu kodu **rakip ticari ürün / bulut hizmeti (SaaS)** olarak satması hukuken yasaktır (2 yıl sonra eski sürümler otomatik `Apache-2.0`'a dönüşür).

**Altın Kural & 4 Gelir Kanalı:** Çekirdek kriptografi, PQC güvenliği, doğrudan P2P eşitleme, self-host çalışma ve yerel MCP güvenliği **her zaman ücretsizdir**. Gelir; operasyon yükünü kaldıran yönetilen 7/24 bulut altyapısı, büyük dosya depolama ve kurumsal uyumluluk/ekip özellikleri üzerinden üretilir:

| Katman | Kapsam & Gelir Kanalı |
| :--- | :--- |
| **Ücretsiz (Community / Self-Host)** | Tam Hibrit PQC (`ML-KEM-768 + ML-DSA-65 + CMT-4`), sınırsız yerel depo, dal/commit/kod inceleme ve şifreli ekip kanalları, doğrudan **P2P** eşitleme, kendi VPS'inde self-host `ng-server` / `ng-seed`, `ng-cli`, `ng-desktop` (Basit + Uzman modu), yerel MCP (`Claude` / `Codex` / `Antigravity` + canlı insan onayı), çevrimdışı `.ngbak` ve Kurtarma Kiti; küçük bulut deneme kotası (ör. 1 GB / 2–3 kişi). |
| **Pro & Team — Netground Cloud *(Faz 5 — Ana MRR)*** | **Yönetilen 7/24 Kör Bulut Seed & Şifreli Zaman Makinesi** (VPS kurmadan tek tıkla 7/24 ayakta şifreli eşitleme, 50–100+ GB kota, 1 yıl otomatik snapshot geçmişi, yüksek hızlı şifreli relay), **ekip organizasyonları**, merkezi güvenlik politikaları ve öncelikli destek. |
| **Self-Host Enterprise (`license.nglic`) *(Faz 5)*** | Kendi sunucusunda kalan finans/savunma/sağlık/AI kurumları için sıfır-telemetri, PQC imzalı çevrimdışı `license.nglic`: çoklu organizasyon, zorunlu `strict_human_presence` & cihaz politikaları, ISO27001/SOC2/KVKK için imzalı dışa aktarılabilir **MCP & erişim denetim raporları**, çoklu `ng-seed` HA kümesi + S3/R2 otomatik soğuk yedekleme. |
| **Ek Paketler *(Faz 5+)*** | Büyük projeler (Unreal/Unity/AI modelleri) için kullanım bazlı **şifreli Git LFS & ek depolama paketleri**; yeni başlayanlar için isteğe bağlı (BYOK/Ollama hep ücretsiz kalarak) tek-tık yönetilen gizli AI kredi paketi. |

*(Not: Faz 4A–4C tamamlanıp kapalı beta olgunlaşana kadar koda hiçbir lisans kilidi, ödeme duvarı veya token/staking katmanı eklenmez.)*

### 9.2 Aşamalı Platform Yol Haritası

- **Faz 1 — Çekirdek, PQC Kriptografi, Kör Sunucu ve CLI MVP *(TAMAMLANDI)*:**
  - `ng-crypto` (Hibrit `ML-KEM-768 + X25519` X-Wing, `ML-DSA-65 + Ed25519`, CMT-4 `XChaCha20-Poly1305`, BLAKE3, Argon2id Recovery Kit), `ng-vcs`, `ng-social`, `ng-sync`, `ng-core`, `ng-server` ve `ng-cli`.

- **Faz 2 — Yerel MCP Sunucusu ve AI Ajan Entegrasyonları *(TAMAMLANDI)*:**
  - `ng-mcp` (`stdio` + loopback token'lı HTTP/SSE), 4 katmanlı politika motoru, canlı insan onayı ve şifreli denetim günlüğü; Claude, Codex ve Antigravity için `ng mcp config`. *(Güvenlik notu: MCP izinleri yazılım/politika katmanı savunmasıdır; terminale tam erişimli bir ajanı OS seviyesinde izole etmez — yüksek güvenlikli repolarda repo-seviyesi `strict_human_presence` zorunlu tutulur.)*

- **Faz 3 — Özel Masaüstü Yazılım Arayüzü (`ng-desktop`) *(TAMAMLANDI)*:**
  - Sıfır-Node Tauri 2 masaüstü uygulaması (`connect-src 'none'` CSP), 4 bölgeli Discord+GitHub karanlık Zero-Trust kabuğu, Kod↔Sohbet köprüsü, canlı MCP onay IPC'si ve salt-okunur/taslak AI paneli.

- **Faz 3.1 — Güvenlik, Git Veri Bütünlüğü ve Geçmiş Gizliliği *(TAMAMLANDI — `6155407`)*:**
  - **Güvenli `pull` / `checkout`:** Kirli çalışma dizini (uncommitted changes) kontrolü, yalnızca temiz fast-forward checkout, silinen dosyaların güvenli temizliği, sapma/çakışma tespiti, hata durumunda atomik geri alma ve `ng-desktop` çakışma bildirimi.
  - **Gerçek `FreshBaseline`:** Eski Git commit/ref/tag geçmişini yeniden paketlemeden yalnızca aktif çalışma ağacından ebeveynsiz temiz **orphan baseline commit** üretimi.
  - **Sürümlü `.netground/repo.bin`:** `postcard` `v1` okuma geriye dönük uyumu + `NGRS` magic-header'lı `v2` yazma (kırılmadan `RepoSyncMode` taşıma) + eski `v1` göç testleri.
  - **Uzak Bağlantıda Zorunlu HTTPS:** Loopback (`127.0.0.1` / `localhost` / `[::1]`) dışındaki uzak sunucularda `https://` varsayılan zorunlu (`--allow-insecure-http` yalnızca açık geliştirici opt-in bayrağıyla).
  - *Plan:* [2026-12-25-phase3-1-safety-and-privacy.md](../plans/2026-12-25-phase3-1-safety-and-privacy.md)

- **Faz 4A — Merkeziyetsiz PQC P2P Çekirdeği (`ng-p2p`, `iroh 1.7`) *(main dalına alındı, 699cdda)*:**
  - ML-KEM QUIC (`iroh 1.7`) + `iroh-gossip`, akışlı/sayfalı şifreli blob aktarımı (1 MiB üstü zarf/imza sorunsuz), `ciphertext_hash` içerik adresleme (rastgele nonce çakışmasız), `(author_pubkey_hash, device_id)` çoklu-cihaz sıralaması, `epoch0_hash` klon güven çapası, çevrimdışı üye iptali (`StaleEpoch`) ve karantina/çözüm akışı.

- **Faz 4B — Çevrimdışı Kör VPS Tohum Düğümü (`ng-seed`) ve Çok-Yazarlı `.ngbak` v2 *(main dalına alındı, 9f57b55)*:**
  - Tek-binary kör VPS tohum düğümü (`Allowlist` varsayılan + kota) ve çok-yazarlı P2P geçmişini koruyan sürümlü `.ngbak` v2 soğuk yedek + `v1` okuma uyumu.

- **Faz 4C — `ng-desktop` Tam Kapsamlı Platform Deneyimi (Yeni Başlayan / AI-Öncelikli + Uzman Modu) & Kapalı Beta *(Görev 6–7 tamamlandı; sırada Faz 4D)*:**
  - **Basit Mod ↔ Uzman Modu** geçişi, native klasör seçici + başlangıç şablonları (sıfır terminal).
  - **Tek Tıkla MCP Otomatik Bağlama Sihirbazı** (Claude / Codex / Antigravity config dosyalarını yedekleyerek otomatik yazma + canlı bağlantı testi) ve **AI Güvenlik Ağı / Zaman Makinesi (1-Tık Geri Al)**.
  - Sunucusuz P2P kurulumu, P2P Ağ & Seed Merkezi, çok-yazarlı dal/diff karşılaştırma, görsel çakışma çözücü ve karantina/iptal ekranları → Faz 4D kullanıcı deneyimi ve kapalı beta çıkış testleri.
  - *Tasarım & Plan:* [2026-12-25-netground-p2p-phase4-design.md](./2026-12-25-netground-p2p-phase4-design.md), [2026-12-25-phase4-p2p-network.md](../plans/2026-12-25-phase4-p2p-network.md)

- **Faz 4D — Uygulama genelinde sade kullanıcı deneyimi ve kapalı beta doğrulaması (Görev 8–12, sırada):** Tek ortak navigasyon; sade ilk açılış/projeler/davetler, sohbet/dosyalar/değişiklikler, geçmiş/geri alma, AI izinleri ve güvenlik/ayarlar. Teknik ayrıntılar bağlamında açılır; herkes aynı anlaşılır günlük akıştan yararlanır. Gerçek iki cihaz ve ilk kullanım testleri tamamlanmadan kapalı beta hazır sayılmaz. [Uygulama planı](../plans/2026-12-25-phase4-p2p-network.md).

- **Faz 5 — Pro / Team Katmanı, Managed 7/24 Kör Bulut Seed, Büyük Proje Ölçeği & Bağımsız Kripto Denetimi *(Kapalı Beta Sonrası)*:**
  - Çok-kiracılı (multi-tenant) **Managed 7/24 Kör Bulut Seed** & otomatik şifreli yedekleme servisi + kota/faturalama.
  - Self-host Pro kurumlar için sıfır-telemetri, PQC imzalı çevrimdışı `license.nglic`, çoklu organizasyon/ekip yönetimi ve dışa aktarılabilir imzalı erişim/MCP denetim raporları.
  - Büyük projeler (`> 256 MiB` — oyun motorları, monorepo, medya varlıkları) için akışlı pack aktarımı, kaldığı yerden devam (resumable sync), **şifreli Git LFS** desteği ve disk/RAM profilleme.
  - Hibrit PQC protokol katmanı için bağımsız üçüncü parti kriptografi denetimi.
  - *(İsteğe bağlı gelecek: gerçek kullanıcı talebi oluşursa harici seed düğümleri için hafif PQC teşvik/ödeme katmanı.)*

---

## 10. Uygulayıcıya (Planlayıcıya) Bırakılan Teknik Detaylar

Aşağıdaki ayrıntılar bu tasarım belgesinin kısıtlarını koruduğu sürece uygulama planı ve geliştirme aşamasında netleştirilir:
- Rust kripto crate seçiminin güncel denetim durumuna göre kesinleştirilmesi (ör. RustCrypto `ml-kem` / `ml-dsa` veya `fips203` / `fips204` + `x25519-dalek` + `ed25519-dalek` + `chacha20poly1305` + `blake3` + `argon2`).
- `ng-server` iç SQL tablo şemaları, sayfalama limitleri, yeniden deneme/backoff parametreleri ve rate-limit eşikleri.
- `ng-desktop` ön yüz UI bileşen kütüphanesi, tema/tasarım token'ları ve kısayol tuşları.
- Geliştirme makinesindeki eksik araç zincirlerinin (Rust `rustup`/`cargo`, Git, Tauri 2 için WebView2/Node) kurulum kontrol listesi.
