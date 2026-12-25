# Netground Faz 4 — Merkeziyetsiz Kuantum Ötesi P2P Ağı (Aşama 1) ve Teşvik Kancaları (Aşama 2) Tasarım Belgesi

**Tarih:** 2026-12-25
**Durum:** Builder kontrolünden geçti — tüm mimari ve protokol ayrıntıları netleştirildi
**Kapsam:** Faz 4 — Aşama 1 (`ng-p2p` + `ng-seed` + `ng-core`/`ng-cli`/`ng-desktop` P2P modu) ve Aşama 2 için sıfır-şişkinlikli genişleme arayüzleri (`PinningPolicy` / `StorageReceipt` / `PinningGate`)
**Önceki Fazlar:** [2026-12-24-netground-design.md](./2026-12-24-netground-design.md) (Faz 1 Çekirdek/Kripto/Sunucu, Faz 2 MCP, Faz 3 Tauri 2 Masaüstü)

---

## 1. Amaç ve Neden

Netground'un Faz 1–3 sürümleri tüm veriyi uçtan uca hibrit PQC ile şifrelenmiş tutsa da, geliştiricilerin eşitleme yapabilmesi için hâlâ merkezi bir `ng-server` örneğini ayağa kaldırmasını gerektirir. Faz 4, **Radicle mantığında tam merkeziyetsiz P2P çalışma modunu** ekler:

- **Aşama 1 (Bu Tasarımın Uygulama Kapsamı):** Geliştiriciler hiçbir merkezi sunucu kurmadan kendi bilgisayarlarından doğrudan birbirlerine bağlanarak şifreli kod depolarını ve `"knk güncelledim"` sohbetlerini senkronize edebilir; isteyen ekipler kendi ucuz VPS'lerinde tek binary bir **kör tohum düğümü (`ng-seed`)** açarak repolarını 7/24 ayakta tutabilir.
- **Aşama 2 (İsteğe Bağlı Gelecek Katman — Yalnızca Temiz Arayüz Kancası):** Ağ gerçek kullanıma ulaştığında, dış düğümlerin repoları 7/24 barındırması karşılığında PQC imzalı ödeme/staking ile ödüllendirilebilmesi için çekirdekte hafif bir `PinningGate` ve `SignedStorageReceipt` arayüzü bırakılır; ancak Aşama 1'e **hiçbir blockchain, token veya ödeme bağımlılığı sokulmaz**.

### Hedefler
1. **Çift Katmanlı Kuantum Sonrası Güvenlik:** `iroh 1.7.0` (varsayılan `tls-ring-ml-kem` — QUIC/TLS 1.3 ML-KEM taşıma güvenliği + otomatik NAT hole-punching + relay yedeği) üzerinde mevcut `ng-crypto` uygulama katmanı hibrit PQC şifrelemesi (`X25519 + ML-KEM-768` X-Wing, `Ed25519 + ML-DSA-65`, CMT-4 `XChaCha20-Poly1305`).
2. **Sunucusuz Kurulum ve Çalışma:** `ng-desktop` ve `ng-cli`, `ng-server` çalışmıyorken bile yerel hibrit PQC kök kimlik oluşturup şifreli P2P depo başlatabilmeli, bilet (`PeerTicket`) paylaşımıyla eşler arasında kod ve sohbet eşitleyebilmelidir.
3. **Radicle Tarzı Çok-Yazarlı (Per-Author) Çakışmasız Senkronizasyon:** İki geliştirici çevrimdışı çalışırken aynı anda commit veya `"knk güncelledim"` mesajı attığında merkezi CAS sayaç çakışması yaşanmaz; her yazar kendi kriptografik olarak imzalanmış akışını ilerletir ve eşler arasında otomatik birleşir.
4. **Tek Binary Kör VPS Tohum Düğümü (`ng-seed`):** Depo anahtarlarına (`VCS_REK` / `SOCIAL_REK`) asla sahip olmayan, gelen her `EpochBundle`, `SignedManifest`, `SignedSocialEvent` ve `SignedBlobBatch`'in hibrit PQC imzasını yetkili üye anahtarlarına karşı doğrulayıp yalnızca yetkili şifreli blokları barındıran ve yayan hafif daemon.
5. **Anti-Equivocation (Çift-İmza / Bölünmüş Görünüm Tespiti ve Karantina):** Aynı `(repo_id, author_pubkey_hash, seq)` veya `(repo_id, epoch)` için iki farklı geçerli imza dağıtılırsa, alan düğüm bunu deterministik olarak tespit edip `EquivocationProof` üretir, eşlere yayar, ilgili yazarı karantinaya alır ve Zero-Trust uyarısı verir.
6. **Geriye Dönük Tam Uyumluluk (Depo Bazlı `RepoSyncMode`):** Mevcut `ng-server`, `HttpWsTransport`, `LocalStatePin` ve tüm Faz 1–3 testleri (183/183) hiç kırılmadan çalışmaya devam eder. Tek bir kullanıcı profili aynı anda hem **Sunucu (`Server`)** hem **P2P (`P2p`)** repolarını yan yana yönetebilir.

### Hedef Dışı (Non-Goals) & Anti-Hedefler (Anti-Goals)
- **Hedef dışı:** Aşama 1'de küresel açık DHT keşfiyle anonim repo arama (gizli ekip repoları yalnızca davet + `repo_id` + `epoch0_hash` + `PeerTicket` ile keşfedilir), blockchain/token/cüzdan/staking sözleşmesi, otomatik 3-yollu Git çatışma çözücüsü, mevcut `Server` modu reposunun geçmişini P2P'ye otomatik göç ettirme (kullanıcı isterse çalışma kopyasından yeni P2P repo başlatabilir), WebRTC tarayıcı istemcisi.
- **Anti-hedef:** Tohum düğümlerinin (`ng-seed`) düz metin repo/sohbet/kanal adı görmesi; kimlik doğrulamasız açık depolama spam'i veya blob zehirlenmesi; merkezi relay'e kriptografik güven duyulması; `ng-desktop`'a Node.js eklenmesi veya çevrimdışı WebView CSP'nin (`connect-src 'none'`) gevşetilmesi.

---

## 2. Değerlendirilen Mimari Yaklaşımlar

| Yaklaşım | Artıları | Eksileri | Karar |
| :--- | :--- | :--- | :--- |
| **A. `iroh 1.7` + `iroh-gossip 0.103` + Paralel Per-Author P2P Katmanı + `ng-seed`** | Saf Rust; QUIC + varsayılan **ML-KEM TLS 1.3 (`tls-ring-ml-kem`)**; dahili NAT hole-punching + relay yedeği (ev/ofis internetinde port açmadan çalışır); tek `Endpoint` + ALPN `Router` mimarisi çok temiz; mevcut `Server` moduna sıfır kırıcı değişiklik; Windows MSVC'de sorunsuz derlenir. | `iroh` relay altyapısı NAT delme başarısız olursa şifreli taşıyıcı rolü oynar (ancak kendi `iroh-relay` veya doğrudan LAN/VPS adresiyle tamamen bağımsız çalıştırılabilir; içerik zaten çift katmanlı PQC E2EE'dir). | **SEÇİLDİ (Önerilen)** |
| **B. `rust-libp2p` (Noise + Yamux + Gossipsub + AutoNAT/DCUtR + Kademlia)** | Geniş ekosistem, IPFS/Filecoin uyumu. | NAT geçişi (DCUtR + Circuit Relay v2) kurulumu ve hata ayıklaması ağır; Noise XX klasik X25519 kullanır; bağımlılık ve derleme süresi belirgin yüksek. | Elendi |
| **C. Mevcut `SyncTransport` / `LocalStatePin` Üzerinden Çoklu `ng-server` Federasyonu** | Mevcut HTTP/WS kodu yeniden kullanılır. | Ev/ofis bilgisayarları NAT arkasında birbirine bağlanamaz; tek global `seq` çevrimdışı çok-yazarlı çalışmada sürekli çatışır; gerçek Radicle P2P vizyonunu karşılamaz. | Elendi |

---

## 3. Teknik Mimari ve Protokol Tasarımı (Netleştirilmiş Builder Kararları)

### 3.1 Workspace Yapısı ve Depo Bazlı `RepoSyncMode`
- **`crates/ng-core` Güncellemeleri (Geriye Dönük Uyumlu):**
  - `RepoSyncMode` enum'ı (`Server` varsayılan | `P2p`): `LocalRepoState` ve `RepoRegistryEntry` içine `#[serde(default)] pub sync_mode: RepoSyncMode` olarak eklenir. Eski `.netground/repo.bin` ve `repos.json` dosyaları sorunsuz biçimde `RepoSyncMode::Server` olarak yüklenir. `RepoSyncMode`, repo oluşturulurken (`init`) veya klonlanırken (`clone`) sabitlenir.
  - `init_identity_local(vault, store)`: Hiçbir merkezi sunucuya bağlanmadan yerel hibrit PQC kök (`UserRootIdentity`) + cihaz (`DeviceIdentity`) kimliğini üretir ve `SecretVault` + `LocalStore`'a yazar.
  - Mevcut `SyncTransport`, `HttpWsTransport`, `LocalStatePin`, `ng-server` ve `ColdBackupArchive` v1 **hiç bozulmadan** `Server` modu için korunur.
- **`crates/ng-p2p` (Yeni Pure-Rust P2P Kütüphanesi):**
  - `store.rs` — SQLite + içerik-adresli disk deposu (`P2pRepoStore`): `EpochBundle` zinciri, per-author `SignedManifest` zincirleri, per-author `SignedSocialEvent` günlükleri, `SignedBlobBatch` doğrulamalı şifreli blob deposu, `PeerRegistry`, repo bazlı `EquivocationProof` tablosu ve kota takibi.
  - `protocol.rs` — ALPN `b"/netground/p2p/1"` üzerinde uzunluk önekli (`u32_be`) `postcard` çerçeveli RPC mesajları, `SignedBlobBatch`, `PeerTicket` (`ngp2p1:...`), `GossipAnnouncement` ve `EquivocationProof`.
  - `verify.rs` — **Kör doğrulama motoru (Blind Verifier):** `VCS_REK`/`SOCIAL_REK` olmadan yalnızca açık anahtarlar ve imzalarla `EpochBundle`, `SignedManifest`, `SignedSocialEvent` ve `SignedBlobBatch` doğrulama + `EquivocationProof` üretme + karantina kontrolü.
  - `node.rs` — `iroh::Endpoint` (`iroh 1.7.0`, testlerde `RelayMode::Disabled` loopback) + `iroh::protocol::Router` + `iroh_gossip::net::Gossip` yaşam döngüsü, gelen QUIC akış işleyicisi, anti-entropy eşitleme motoru (`sync_repo_with_peer`, `sync_repo_all_peers`), canlı gossip yayını ve `P2pEvent` bildirim kanalı.
  - `client.rs` — `P2pClient`: P2P repolar için uçtan uca yüksek seviye işlemler (`init_repo`, `clone_repo`, `push`, `fetch`, `pull`, `send_social_event`, `read_feed`, `invite_member`, `revoke_member`, `update_repo_policy`, `export_cold_backup`, `request_storage_receipt`).
  - `incentive_hook.rs` — Aşama 2 için sıfır-bağımlılıklı kancalar (`PinningPolicy`, `PinningGate`, `LocalPolicyGate`, `StorageProofChallenge`, `SignedStorageReceipt`).
- **`crates/ng-seed` (Yeni Tek-Binary Kör VPS Tohum Düğümü):**
  - Headless 7/24 P2P tohum düğümü: `ng-seed --data-dir <dir> --policy allowlist|open [--allow-repo <uuid[:epoch0_hash]>]... [--max-repo-mb 256] [--max-total-mb 2048]`.
  - Açılışta kendi `ngp2p1:...` `PeerTicket`'ını basar; tüm gelen yazma isteklerini kör doğrulamadan geçirir ve onaylı repoları diğer eşlere sunar.
- **`crates/ng-cli` Güncellemeleri:**
  - `ng identity init --p2p` (sunucusuz yerel hibrit PQC kimlik kurulumu).
  - `ng repo init --p2p ...` ve `ng clone --p2p <ticket> <dest>` (ticket içindeki `repo_id` + `epoch0_hash` güven çapasıyla).
  - `ng p2p status | ticket [--repo <id>] | peer add <ticket> | peer list | peer remove <node_id> | sync [path] | equivocations [path]`.
- **`apps/ng-desktop` Güncellemeleri:**
  - `DesktopBackend` her reponun `sync_mode`'una göre otomatik olarak `HttpWsTransport` (`Server`) veya `P2pClient` (`P2p`) yoluna yönlendirir.
  - Uygulama açılışında süreç-içi `P2pNode` başlatılır, kapanışta (`AppState::shutdown`) temizce kapatılır; `P2pEvent` olayları mevcut `netground://repo-signal` olay hattından arayüze aktarılır!
  - Kurulum ekranında **Merkeziyetsiz P2P Modu (Sunucusuz — Önerilen)** seçeneği (tek tıkla `ng-server` olmadan kimlik ve depo açma!) + sol rayda yeni **P2P Ağ & Seed Merkezi** görünümü (kendi `PeerTicket` kopyalama, repo davet bileti üretme, eş/VPS seed ekleme-silme, bağlı eş durumu, manuel eşitleme, equivocation karantina uyarısı).

---

### 3.2 Netleştirilmiş Protokol ve Güvenlik Kuralları

1. **Kör Düğümde Blob Doğrulaması (`SignedBlobBatch` — Mevcut Wire Format Kırılmaz):**
   - `EncryptedBlobChunk` (`blob_id` = `VcsEpochKey::compute_blob_id` anahtarlı BLAKE3 MAC, `envelope` = CMT-4 AEAD) ve `SignedManifest` wire formatı **değişmez**.
   - P2P'de `PushBlobs` çıplak gönderilmez; **`SignedBlobBatch`** içinde imzalanır:
     - Alanlar: `repo_id: Uuid`, `epoch: u64`, `author_pubkey_hash: [u8; 32]`, `timestamp_unix: i64`, `entries: Vec<SignedBlobEntry { blob_id: [u8; 32], ciphertext_hash: [u8; 32], ciphertext_len: u32 }>`, `signature: HybridSignature` (domain: `"netground-v1-p2p-blob-batch"`).
   - `ng-seed` ve tüm eşler `PushBlobs` geldiğinde:
     1. `epoch == latest_epoch` olduğunu ve `author_pubkey_hash`'in o epoch'ta `Role::Admin | Role::Member` olduğunu doğrular (`ReadOnly` ve çıkarılmış üyeler reddedilir).
     2. `SignedBlobBatch.signature` değerini üyenin `device_signing_vk` anahtarıyla doğrular.
     3. Her `EncryptedBlobChunk` için `ciphertext_bytes = postcard::to_stdvec(&chunk.envelope)` boyutunun `<= 4 MiB + 1 KiB` ve `BLAKE3(ciphertext_bytes) == entry.ciphertext_hash` olduğunu doğrular.
     4. `PinningGate::authorize_repo` kota/izin kontrolünü geçirir.
     5. `(repo_id, blob_id)` slotu zaten farklı bir `ciphertext_hash` ile doluysa **üzerine yazmayı reddeder** (blob zehirlenmesini engeller!).
2. **`EpochBundle` İmza Yetkisi ve Çoklu-Admin / Equivocation Kuralı:**
   - Mevcut `ng_crypto::verify_epoch_bundle` **aynen korunur**: `epoch == 0` kök `UserRootIdentity` ile, `epoch > 0` ise önceki epoch'taki herhangi bir `Role::Admin`'in kök veya kayıtlı `DeviceIdentity` imza anahtarıyla doğrulanır.
   - Aynı `(repo_id, epoch)` için iki farklı geçerli `EpochBundle` gelirse **`EquivocationProof::EpochConflict`** kaydedilir, ilk görülen korunur ve otomatik epoch-bağımlı yazmalar durdurularak kullanıcıya Zero-Trust uyarısı gösterilir.
3. **Eski Epoch'lu Geç Çevrimdışı Yazmalar (İptal Koruması vs. Çevrimdışı Ergonomi):**
   - **Canlı yazma kabulü (`PushManifest`, `PushSocial`, `PushBlobs`):** Bir düğüm `latest_epoch = E` biliyorsa, `epoch < E` damgalı yeni push isteklerini **`P2pError::StaleEpoch { latest_epoch: E }`** ile **reddeder**. Böylece çıkarılmış (revoked) bir üye eski epoch'a geriye dönük yeni `seq` ekleyemez!
   - **Meşru çevrimdışı üye için otomatik yeniden-mühürleme:** Üye çevrimdışıyken başka bir üye epoch'u `E`'ye döndürdüyse, çevrimdışı üyenin `p2p_push` / `p2p_send_social` akışı önce `FetchEpochs` ile `E`'yi çeker, yeni anahtarı açar ve yerel commit/mesajını `epoch = E` ile imzalayıp gönderir.
   - **İlk senkronizasyon / klonlama sırasında tarihsel zincir kabulü:** `FetchManifests` ve `FetchSocial` üzerinden çekilen tarihsel kayıtlar yalnızca şu koşulda kabul edilir: her yazar için `seq = 1, 2, 3...` **kesintisiz (contiguous)**, `prev_hash` tam eşleşiyor, `record.epoch >= prev_record.epoch` (monoton) ve yazar ilgili `record.epoch`'ta `Admin | Member`! `ng-seed`, tam zincir doğrulaması için tüm per-author manifest ve sosyal olay başlıklarını saklar.
4. **Çok-Yazarlı Kümülatif `pack_manifest` ve `FreshBaseline`:**
   - Her yazarın en son `SignedManifest.pack_manifest` listesi, yayınladığı ref'ler için gereken paketlerin **kümülatif** listesidir (Faz 1–3 ile birebir aynı).
   - `p2p_fetch` / `p2p_clone`, tüm yetkili (karantinada olmayan) yazarların en son manifest'lerini çözer, eksik `blob_id`'lerin tekilleştirilmiş birleşimini çeker ve yerel Git deposuna aktarır: tek aktif yazar veya fast-forward durumda yerel `main` ilerler; paralel dallanmada her yazarın dalı `refs/remotes/p2p/<short_author_hex>/<branch>` altında güvenle kaydedilir.
   - `CodeHistoryPolicy::FreshBaseline` rollover'ında (`epoch = E_base`), Admin `E_base` altında temiz baseline manifest yayınlar; `E_base` ile katılan yeni üyeler `epoch < E_base` manifest'lerini güvenle atlar ve diğer aktif üyeler bir sonraki push'ta `E_base` altında yeni baseline paketi yayınlar.
5. **Klon Güven Çapası (`epoch0_hash`) ve `ng-seed` Politikası:**
   - `PeerTicketPayload` şu alanları taşır: `version: u8 (1)`, `node_id: [u8; 32]`, `relay_url: Option<String>`, `direct_addrs: Vec<SocketAddr>`, `repo_id: Option<Uuid>`, `epoch0_hash: Option<[u8; 32]>`, `label: Option<String>`.
   - `p2p_clone` biletteki `epoch0_hash` ile uzak eşten gelen `Epoch 0`'ın BLAKE3 özetini **zorunlu olarak eşleştirir** — kötü niyetli eş veya tohum düğümü sahte bir repo enjekte edemez!
   - `ng-seed` varsayılan politikası **`Allowlist`** (`--allow-repo <repo_id>` veya `<repo_id>:<epoch0_hash>`). Açık mod (`--policy open`) yalnızca operatör açıkça isterse açılır ve sıkı repo sayısı (`max_repos = 64`), repo kotası (`max_repo_bytes = 256 MiB`) ve toplam kota (`max_total_bytes = 2 GiB`) ile korunur.
6. **`EquivocationProof` Karantinası ve Yayılımı:**
   - `EquivocationProof`: `EpochConflict { repo_id, epoch, first: EpochBundle, second: EpochBundle }`, `ManifestConflict { repo_id, author_pubkey_hash, seq, first: SignedManifest, second: SignedManifest }`, `SocialConflict { repo_id, author_pubkey_hash, seq, first: SignedSocialEvent, second: SignedSocialEvent }`.
   - Bir yazar için `ManifestConflict` veya `SocialConflict` tespit edildiğinde, düğüm bu kanıtı SQLite'a kaydeder, **o yazarı o repo için karantinaya alır** (yeni manifest/sosyal güncellemelerini reddeder, mevcut ilk-görülen doğrulanmış geçmişi korur), `GossipAnnouncement::EquivocationObserved` yayınlar ve `FetchEquivocations` RPC'si ile çevrimdışı eşlere de iletir.
7. **Soğuk Yedek (`.ngbak`) ve Snapshot Davranışı (P2P Modu):**
   - P2P repolarda `.ngbak` dışa aktarma, mevcut `ColdBackupArchive` v1 formatını kırılmadan kullanır (tüm `EpochBundle`'lar + yerel birleşik manifest/pack'ler + tüm yazarların doğrulanmış ve sıralanmış şifreli sosyal olayları). Sunucu snapshot'ları `Server` moduna özgüdür; P2P modunda Yedekleme Kasası bağlı seed replikasyon durumunu ve çevrimdışı `.ngbak` dışa/içe aktarmayı gösterir.

---

### 3.3 Ağ Protokolü (`/netground/p2p/1`) ve Gossip Çerçeveleri

- **Taşıma:** `iroh = "1.7.0"` (varsayılan `tls-ring-ml-kem` PQC QUIC taşıması) + `iroh-gossip = "0.103.0"`.
- **Opak Konu Kimliği:** `TopicId = BLAKE3("netground-v1-p2p-topic\0" || repo_id.as_bytes())`.
- **Sınırlar:** `MAX_RPC_REQUEST_BYTES = 1 MiB`, `MAX_RPC_RESPONSE_BYTES = 64 MiB`, `MAX_GOSSIP_MSG_BYTES = 16 KiB`, `MAX_BLOBS_PER_REQUEST = 64`, `RPC_TIMEOUT = 30s`, `MAX_CHUNKS_PER_BATCH = 64`.
- **RPC Mesajları (`P2pRequest` / `P2pResponse`):**
  - `GetRepoSummary { repo_id }` → `RepoSummary { repo_id, epoch0_hash, latest_epoch, manifest_heads, social_heads, equivocation_hashes }`
  - `FetchEpochs { repo_id, since_epoch }` → `Epochs { epochs: Vec<EpochBundle> }`
  - `PushEpoch { epoch: EpochBundle }` → `Ack { accepted, reason, stale_latest_epoch }`
  - `FetchManifests { repo_id, since_by_author: BTreeMap<[u8; 32], u64> }` → `Manifests { manifests: Vec<SignedManifest> }`
  - `PushManifest { manifest: SignedManifest }` → `Ack`
  - `FetchSocial { repo_id, since_by_author: BTreeMap<[u8; 32], u64> }` → `SocialEvents { events: Vec<SignedSocialEvent> }`
  - `PushSocial { event: SignedSocialEvent }` → `Ack`
  - `FetchBlobs { repo_id, blob_ids: Vec<[u8; 32]> }` → `Blobs { blobs: Vec<EncryptedBlobChunk> }`
  - `PushBlobs { batch: SignedBlobBatch, blobs: Vec<EncryptedBlobChunk> }` → `Ack`
  - `FetchEquivocations { repo_id }` → `Equivocations { proofs: Vec<EquivocationProof> }`
  - `RequestStorageReceipt { challenge: StorageProofChallenge }` → `StorageReceipt { receipt: SignedStorageReceipt }` *(Aşama 2 kancası)*
- **Gossip Bildirimleri (`GossipAnnouncement`):**
  - `NewEpoch { repo_id, epoch, epoch_hash }`
  - `NewManifestHead { repo_id, author_pubkey_hash, seq, state_hash }`
  - `NewSocialHead { repo_id, author_pubkey_hash, seq, event_hash }`
  - `EquivocationObserved { repo_id, proof_hash }`

---

### 3.4 Aşama 2 Genişleme Kancaları (`crates/ng-p2p/src/incentive_hook.rs`)

Aşama 1'e hiçbir ödeme, token veya blockchain bağımlılığı eklenmez; yalnızca gelecekte tak-çalıştır (pluggable) Aşama 2 teşvik/staking katmanı için şu 3 küçük soyutlama tanımlanır:
- `PinningPolicy`: `Allowlist { repos: BTreeMap<Uuid, Option<[u8; 32]>> }`, `OpenWithQuota { max_repos: usize, max_repo_bytes: u64, max_total_bytes: u64 }`.
- `PinningGate` trait'i (`Send + Sync`): `fn authorize_repo(&self, repo_id: Uuid, epoch0_hash: Option<[u8; 32]>, current_repo_bytes: u64, current_total_bytes: u64, current_repo_count: usize, incoming_bytes: u64) -> Result<(), P2pError>` — Aşama 1 varsayılanı: `LocalPolicyGate`.
- `StorageProofChallenge { repo_id, nonce: [u8; 32], sample_blob_ids: Vec<[u8; 32]> }` ve `SignedStorageReceipt`: Tohum düğümü, her `blob_id` için yerel diskteki şifreli zarf üzerinden `BLAKE3("netground-v1-storage-proof\0" || nonce || repo_id || blob_id || postcard(envelope))` özetini hesaplayıp düğüm anahtarıyla imzalar; istemci bu makbuzu doğrulayabilir.

---

## 4. Test ve Doğrulama Stratejisi
- Tüm P2P testleri `iroh::RelayMode::Disabled` + yerel loopback `EndpointAddr` ile **%100 çevrimdışı ve deterministik** çalışır (dış internet veya harici relay gerektirmez).
- **Gerçek çok-düğümlü E2E senaryoları:**
  1. Alice ↔ Bob doğrudan P2P (sıfır sunucu): çevrimdışı paralel commit + `"knk güncelledim"` sohbeti → otomatik eşitleme → sıfır çakışmalı birleşik akış + paralel ref tespiti.
  2. Alice → `ng-seed` (kör VPS düğümü) → Bob (Alice çevrimdışıyken Bob `ng-seed`'den klonlar ve çeker; `ng-seed` SQLite/blob deposunda tek bayt düz metin sızıntısı olmadığı doğrulanır).
  3. Güvenlik negatif testleri: imzasız/sahte `SignedBlobBatch`, `ReadOnly` üye yazması, çıkarılmış üyenin eski epoch'a geriye dönük yazması (`StaleEpoch`), blob zehirleme girişimi, yanlış `epoch0_hash` ile klonlama saldırısı, çift-imza (`EquivocationProof`) tespiti + karantina, kota aşımı (`PinningPolicy`).
  4. `StorageProofChallenge` → `SignedStorageReceipt` doğrulaması (doğru/eksik/bozuk blob kanıtı).
  5. `ng-desktop` P2P modu + 1:1 JS/Rust komut paritesi + CSP/XSS denetimi + `cargo build -p ng-desktop` & `cargo build -p ng-seed`.
