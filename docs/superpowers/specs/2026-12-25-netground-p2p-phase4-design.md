# Netground Faz 4 — Merkeziyetsiz Kuantum Ötesi P2P Ağı (Faz 4A / 4B / 4C) ve Faz 5 Pro/Managed Yol Haritası Tasarım Belgesi

**Tarih:** 2026-12-25 *(Revize: Faz 3.1 ön-koşulu, akışlı blob çerçeveleme, `ciphertext_hash` adresleme, cihaz-bazlı sıralama, sürümlü `repo.bin`/`.ngbak` v2 ve Free/Pro ayrımı işlendi)*
**Ön Koşul:** [Faz 3.1 Planı](../plans/2026-12-25-phase3-1-safety-and-privacy.md) (Güvenli `pull`/checkout, gerçek orphan `FreshBaseline`, sürümlü `repo.bin` v1/v2, uzak sunucuda zorunlu HTTPS)
**Ana Tasarım:** [2026-12-24-netground-design.md](./2026-12-24-netground-design.md)

---

## 1. Platform Vizyonu, Kapsam ve Free / Pro Sınırı

Netground, **kuantum sonrası uçtan uca şifrelemeli (PQ-E2EE) tam teşekküllü bir yazılım geliştirme platformudur**: kaynak kod, dal/commit geçmişi, kod inceleme ve değişiklik istekleri, şifreli ekip kanalları, doğrulanabilir soğuk yedekler, yerel MCP ajan köprüsü ve merkeziyetsiz P2P / self-host eşitleme tek çatı altında sıfır-bilgi (Zero-Knowledge) kuralıyla çalışır.

- **Hibrit Lisanslama (`Apache-2.0` + `FSL-1.1-Apache-2.0`):** `ng-p2p` çekirdek protokol kütüphanesi `Apache-2.0` (tam açık kaynak, bağımsız denetime açık); `ng-seed` VPS tohum düğümü ve `apps/ng-desktop` masaüstü uygulaması `FSL-1.1-Apache-2.0` (kodun tamamı görünür ve self-host serbest, ancak rakip ticari SaaS/klon satışı yasak; 2 yıl sonra `Apache-2.0`).
- **Ücretsiz (Community / Self-Host — Faz 1–4C'nin tamamı):** Tam Hibrit PQC güvenliği, sınırsız yerel depo, dal/commit/inceleme ve şifreli ekip kanalları, doğrudan **P2P** eşitleme, self-host `ng-server` ve `ng-seed`, `ng-cli`, `ng-desktop`, yerel MCP (`Claude` / `Codex` / `Antigravity` + canlı insan onayı), çevrimdışı `.ngbak` ve Kurtarma Kiti.
- **Pro / Team / Enterprise (Faz 5 — Kapalı Beta Sonrası):** Netground Cloud **Yönetilen 7/24 Kör Bulut Seed & Şifreli Zaman Makinesi** (ana MRR), büyük projeler için akışlı pack / şifreli Git LFS depolama paketleri, self-host Enterprise kurumlar için sıfır-telemetri PQC imzalı `license.nglic` (çoklu organizasyon, zorunlu politika, imzalı MCP/erişim denetim raporları, çoklu `ng-seed` HA + S3/R2 yedekleme).
- **YAGNI Kuralı:** Faz 4A–4C içinde **hiçbir token, staking, ödeme, DRM veya kullanılmayan `StorageReceipt` kodu yer almaz**. Yalnızca `ng-seed`'in gerçek ihtiyacı olan `PinningPolicy` (izin listesi + repo/toplam bayt kotası) uygulanır.

**26 Aralık 2026 ürün UX kararı:** Faz 4C Görev 6–7 tamamlandı. Aşağıdaki çift-modlu teslimat tarihsel uygulama kapsamıdır; Faz 4D tüm ekranlarda tek sade günlük deneyim, isteğe bağlı teknik ayrıntılar ve kapalı beta doğrulaması getirir. Ayrıntılı yeni tasarım ana belgenin 8.3 bölümünde, Görev 8–12 ise [aktif Faz 4 planında](../plans/2026-12-25-phase4-p2p-network.md). Bu değişiklik protokol, yetki veya lisans kararlarını değiştirmez.

### Alt Fazlara Bölünmüş Platform Teslimatı
- **Faz 4A — Merkeziyetsiz PQC P2P Çekirdeği (`crates/ng-p2p`):** `iroh 1.7.0` (ML-KEM QUIC) + `iroh-gossip 0.103.0`, çoklu-cihaz `(author_pubkey_hash, device_id)` akışları, akışlı/sayfalı şifreli blob aktarımı, `ciphertext_hash` adresleme, `epoch0_hash` klon güven çapası, çevrimdışı üye iptali (`StaleEpoch`) ve karantina/çözüm akışı.
- **Faz 4B — Çevrimdışı Kör VPS Tohumu (`ng-seed`) + Çok-Yazarlı `.ngbak` v2 (`crates/ng-seed`, `crates/ng-cli`, `crates/ng-core`):** Tek-binary kör VPS tohum düğümü (`Allowlist` varsayılan + kota) ve çok-yazarlı P2P geçmişini koruyan sürümlü `.ngbak` v2 soğuk yedek + `v1` okuma uyumu.
- **Faz 4C — `ng-desktop` Tam Kapsamlı Platform Deneyimi (Yeni Başlayan / AI-Öncelikli ↔ Uzman Modu) & Kapalı Beta (`apps/ng-desktop`):**
  - **Basit Mod ↔ Uzman Modu** geçişi: hiç kodlama bilmeden AI ajanlarıyla proje yapan kullanıcılar için insan diliyle sade akışlar (*Kaydet & Paylaş*, *Güncellemeleri Al*, *Zaman Makinesi / 1-Tık Geri Al*, *Arkadaşını Davet Et*), uzmanlar için tam Git/PQC/epoch/diff görünümü.
  - **Sıfır Terminal & Tam Entegrasyon:** Native klasör seçici diyalog, hazır başlangıç şablonları, kurulu **Claude / Codex / Antigravity** istemcilerine yedek alarak **tek tıkla otomatik MCP bağlama + canlı bağlantı testi**, ve **AI Güvenlik Ağı** (AI'nin değiştirdiği dosyaların sade özeti + 1-tık geri alma).
  - Sunucusuz P2P kurulumu, P2P Ağ & Seed Merkezi, çok-yazarlı dal/diff karşılaştırma, görsel çakışma çözücü ve karantina/iptal ekranları → hem yeni başlayanlarla hem ileri düzey geliştirici ekipleriyle kapalı beta.

---

## 2. Değerlendirilen Mimari Yaklaşımlar

| Yaklaşım | Artıları | Eksileri | Karar |
| :--- | :--- | :--- | :--- |
| **A. `iroh 1.7` + `iroh-gossip 0.103` + Paralel Per-Device P2P Katmanı + `ng-seed`** | Saf Rust; QUIC + varsayılan **ML-KEM TLS 1.3 (`tls-ring-ml-kem`)**; dahili NAT hole-punching + relay yedeği; tek `Endpoint` + ALPN `Router` mimarisi; mevcut `Server` moduna sıfır kırıcı değişiklik; Windows MSVC uyumlu. | NAT delme başarısız olursa relay şifreli taşıyıcı rolü oynar (ancak içerik çift katmanlı PQC E2EE'dir ve özel `iroh-relay` veya doğrudan VPS adresi kullanılabilir). | **SEÇİLDİ** |
| **B. `rust-libp2p`** | Geniş Gossipsub/Kademlia ekosistemi. | DCUtR/AutoNAT bakımı ağır; klasik Noise XX taşıma; yüksek bağımlılık/derleme maliyeti. | Elendi |
| **C. Çoklu `ng-server` HTTP/WS Federasyonu** | Mevcut HTTP/WS kodu yeniden kullanılır. | Ev/ofis NAT arkasında doğrudan eşleşme yok; tek global `seq` çevrimdışı çok-yazarlı çalışmada sürekli çatışır. | Elendi |

---

## 3. Teknik Protokol ve Güvenlik Tasarımı (Doğrulanmış İyileştirmelerle)

### 3.1 Sürümlü Yerel Durum (`repo.bin` v1/v2) ve Depo Bazlı `RepoSyncMode`
- **Önemli `postcard` kuralı (Faz 3.1'de çözülür):** `postcard` kendini tanımlamayan (non-self-describing) ikili formattır; mevcut `LocalRepoState` yapısına doğrudan `#[serde(default)]` alan eklemek eski `.netground/repo.bin` dosyalarını bozar. Bu yüzden Faz 3.1'de `.netground/repo.bin` dosyası magic header (`b"NGRS" || version: u8`) ile sürümlenir:
  - Magic header yoksa eski `LocalRepoStateV1` şemasıyla okunur (`sync_mode = RepoSyncMode::Server`).
  - Yeni yazımlar `v2` başlığıyla `RepoSyncMode::{Server, P2p}` alanını saklar.
- `RepoSyncMode`, repo oluşturulurken veya klonlanırken sabitlenir; tek bir kullanıcı profili aynı anda hem `Server` hem `P2p` repolarını yönetebilir.

### 3.2 Cihaz-Bazlı (Per-Device) Çok-Yazarlı Akışlar ve Çakışmasız Birleştirme
Aynı geliştiricinin birden fazla cihazı (ör. dizüstü + masaüstü) çevrimdışı çalışırken birbirine yanlış pozitif `Equivocation` üretmemesi için P2P akışları yalnızca `author_pubkey_hash` yerine **`StreamId = (author_pubkey_hash: [u8; 32], device_id: Uuid)`** anahtarıyla izlenir:
1. **`EpochBundle` (Admin İmzalı Doğrusal Zincir):** Mevcut `ng_crypto::verify_epoch_bundle` aynen korunur (`epoch == 0` kök `UserRootIdentity`; `epoch > 0` önceki epoch'taki herhangi bir `Role::Admin`'in kök veya kayıtlı `DeviceIdentity` anahtarı). Aynı `(repo_id, epoch)` için iki farklı geçerli `EpochBundle` gelirse `EquivocationProof::EpochConflict` kaydedilir.
2. **Manifest Akışları (`P2pManifestEnvelope`):** Mevcut `SignedManifest` wire formatı kırılmaz; P2P depolamada her `SignedManifest` cihaz kimliği (`device_id`) ile birlikte `(repo_id, author_pubkey_hash, device_id, seq)` anahtarında tutulur (`device_id`, ilgili `epoch`'taki `MemberEntry.devices` içinde doğrulanır; `SignedManifest.signature` o cihazın `signing_vk`'sı ile doğrulanır).
3. **Sosyal Akışlar (`P2pSocialEnvelope`):** Aynı şekilde `(repo_id, author_pubkey_hash, device_id, seq)` anahtarında tutulur. İstemci tüm karantinada olmayan akışları çözüp `(created_at_unix, author_pubkey_hash, device_id, seq)` deterministik sırasıyla birleştirir — çevrimdışı sohbet ve `"knk güncelledim"` mesajları sıfır çakışmayla birleşir.
4. **Kümülatif `pack_manifest` ve Gerçek `FreshBaseline` (Faz 3.1'den gelen):** Her cihazın son manifest'i yayınladığı ref'ler için gereken paketlerin kümülatif listesini taşır. `FreshBaseline` rollover'ında (`epoch = E_base`), Admin yalnızca güncel çalışma ağacından üretilen **ebeveynsiz (orphan) temiz baseline commit**'ini yeni `VCS_REK` ile paketler; yeni üyeler eski commit geçmişini görmez ve `epoch < E_base` manifest'lerini atlar.

### 3.3 `ciphertext_hash` Adreslemeli Kör Blob Doğrulaması ve Akışlı/Sayfalı Aktarım
Mevcut `chunks.rs` `MAX_CHUNK_BYTES = 1 MiB` (düz metin) + rastgele 192-bit nonce kullanır. İki kritik hata tasarım aşamasında kapatılmıştır:

1. **Rastgele Nonce `blob_id` Çakışmasını Önleme:**
   - İki meşru eş aynı içeriği aynı epoch'ta bağımsız şifrelediğinde aynı anahtarlı `blob_id` fakat **farklı `ciphertext_hash`** üretir.
   - Bu yüzden P2P blob deposu şifreli parçaları **`ciphertext_hash = BLAKE3(postcard(chunk.envelope))`** ile içerik-adresli saklar ve `(repo_id, blob_id)` indeksinde **birden fazla yetkili üye tarafından imzalanmış geçerli kopya geldiğinde ilk doğrulananı idempotent koruyup hata (`BlobConflict`) üretmez!**
   - Sahte veya yetkisiz bir gönderici ise zaten `SignedBlobBatch` hibrit PQC imza doğrulamasından geçemez (ve indirici istemci de her chunk'ı açarken CMT-4 AEAD + `VcsEpochKey::compute_blob_id` ile tam bütünlüğü doğrular).
2. **1 MiB Sınırını Aşan Şifreli Parçalar İçin Ayrılmış Akışlı/Sayfalı Çerçeveleme:**
   - Kontrol/metadata RPC'leri (`GetRepoSummary`, `FetchEpochs`, `PushEpoch`, `PushManifest`, `PushSocial`, `FetchEquivocations`): `MAX_CONTROL_RPC_BYTES = 1 MiB`.
   - **Blob Aktarımı (`PushBlobStream` / `FetchBlobs`):** Ayrı akışlı/sayfalı sınırlarla çalışır:
     - Tek parça zarf sınırı: `MAX_CHUNK_ENVELOPE_BYTES = 1 MiB + 64 KiB` (mevcut `MAX_CHUNK_BYTES = 1 MiB` + AEAD/CMT-4 + `postcard` payı rahatça sığar!).
     - Tek `PushBlobs` sayfası: `MAX_BLOBS_PER_PAGE = 8` ve `MAX_BLOB_RPC_BYTES = 12 MiB` (büyük paketler otomatik olarak `<= 8` parçalık imzalı sayfalara bölünerek gönderilir ve çekilir; her sayfa `SignedBlobBatch` ile tek imzada doğrulanır).
     - `FetchBlobs`: İstemci eksik `blob_id`'leri `MAX_BLOBS_PER_PAGE = 8`'lik sayfalarda çeker (`MAX_BLOB_RPC_BYTES = 12 MiB`).

### 3.4 İptal Koruması (`StaleEpoch`), Karantina ve Çözüm Akışı
- **Canlı Yazma (`PushManifest`, `PushSocial`, `PushBlobs`):** Düğüm `latest_epoch = E` biliyorsa `epoch < E` damgalı yeni push'ları **`StaleEpoch { latest_epoch: E }`** ile reddeder. Çıkarılmış (revoked) üye eski epoch'a geriye dönük yazamaz; aktif çevrimdışı üye ise önce `FetchEpochs` ile `E`'yi çekip yerel commit/mesajını `epoch = E` altında otomatik yeniden mühürler.
- **Tarihsel Zincir Çekimi:** `FetchManifests` / `FetchSocial` ile gelen tarihsel kayıtlar yalnızca `(author_pubkey_hash, device_id)` başına `seq = 1, 2, 3...` kesintisiz, `prev_hash` uyumlu, `epoch` monoton (`>= prev.epoch`) ve üye/cihaz o `epoch`'ta aktif `Admin | Member` ise kabul edilir.
- **Karantina ve Çözümü:** Aynı `(repo_id, author_pubkey_hash, device_id, seq)` için iki farklı geçerli imza tespit edildiğinde:
  1. `EquivocationProof` SQLite'a kaydedilir, gossip (`EquivocationObserved`) + `FetchEquivocations` ile eşlere yayılır.
  2. İlgili **cihaz (`device_id`)** (veya `EpochConflict` durumunda otomatik epoch yazmaları) karantinaya alınır; ilk görülen doğrulanmış kayıt korunur, sonraki yazmalar reddedilir.
  3. **Karantina Çözümü:** Repo `Admin`'i ele geçirilmiş cihazı/üyeyi yeni bir `EpochBundle` (`epoch + 1`) ile iptal edip (`revoke_member`) güvenli durumu yeniden kurar; iptal edilen cihaz `epoch + 1`'de yetkisiz kalır ve masaüstü arayüzü kullanıcıya bu aksiyonu doğrudan sunar.

### 3.5 Klon Güven Çapası (`epoch0_hash`), `ng-seed` Politikaları ve Çok-Yazarlı `.ngbak` v2
- **Klon Güven Çapası:** `PeerTicketPayload` (`ngp2p1:...`) `repo_id: Option<Uuid>` ve `epoch0_hash: Option<[u8; 32]>` taşır. `clone_repo` uzak eşten gelen `Epoch 0`'ın BLAKE3 özetini biletteki `epoch0_hash` ile zorunlu olarak eşleştirir.
- **`ng-seed` (Faz 4B):** Varsayılan politika **`Allowlist`** (`--allow-repo <uuid[:epoch0_hash]>`). `--policy open` yalnızca açık operatör bayrağıyla açılır ve `max_repos = 64`, `max_repo_bytes = 256 MiB`, `max_total_bytes = 2 GiB` sınırlarıyla korunur.
- **Çok-Yazarlı `.ngbak` v2 (Faz 4B):** Mevcut `ColdBackupArchive` v1 (`Server` modu) aynen okunup yazılmaya devam eder. P2P depolar için sürümlü `ColdBackupArchiveV2` (magic header + `version = 2`) tüm `EpochBundle`'ları, tüm cihazların en son doğrulanmış manifest'lerini, tüm cihazların imzalı sosyal olay akışlarını ve tekilleştirilmiş şifreli blob'ları tek çevrimdışı kurtarma dosyasında saklar; çevrimdışı `restore` hem `v1` hem `v2` arşivlerini doğrular.

---

## 4. Test ve Doğrulama İlkeleri
- Tüm otomatik P2P testleri `iroh` `RelayMode::Disabled` + yerel loopback `EndpointAddr`, `MemoryVault` ve `TempDir` ile **%100 çevrimdışı ve deterministik** çalışır.
- Her alt faz (`3.1`, `4A`, `4B`, `4C`) kendi başına `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings` ve `cargo test --workspace` kapılarından geçmeden bir sonrakine geçilmez.
- Büyük projeler (`> 256 MiB` pack, akışlı/kaldığı yerden devam eden aktarım, Git LFS, bellek/disk benchmark'ları) ve Pro/Managed Seed + `license.nglic` **Faz 5** kapsamındadır.
