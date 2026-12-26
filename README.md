# Netground

Git projeleri için şifreli eşitleme, ekip sohbeti ve insan onaylı MCP araçları. Windows üzerinde Rust 1.95 veya üstü, Visual Studio C++ Build Tools, Windows SDK ve WebView2 gerekir.

## Yerel deneme

Proje kökünde PowerShell ile derleyin ve sunucuyu başlatın.

```powershell
cargo build --workspace --locked
.\target\debug\netground-server.exe
```

İkinci terminalde aynı klasörden çalıştırın. Kimlik oluşturmayı yalnızca yeni bir profilde bir kez yapın.

```powershell
$env:Path = "$(Resolve-Path .\target\debug);$env:Path"
ng identity init --server http://127.0.0.1:8443
ng repo init ornek --path "$env:TEMP\netground-ornek"
ng mcp --help
.\target\debug\ng-desktop.exe
```

Masaüstünde aynı sunucuyu seçin. MCP istemcisi terminalin PATH ayarını devralmıyorsa yapılandırmadaki komut alanına ng.exe dosyasının tam yolunu girin. Paylaşmadan önce değişiklikleri ve ajan izinlerini inceleyin. Kurtarma kitini ayrı bir yerde saklayın.

Sunucu başlangıç dizininde netground-server.db ve netground-blobs klasörünü kullanır. Dış erişim için HTTPS sağlayın. Yerel çalışma verilerini Git ile paylaşmayın.

## P2P çekirdeğini deneme

Faz 4A, Rust kütüphanesi olarak kullanılabilir. CLI komutları Faz 4B, masaüstü bağlantısı Faz 4C kapsamındadır. Aşağıdaki testler geçici dizin, bellek içi anahtar kasası ve aynı bilgisayarda çalışan bağımsız düğümler kullanır. Sunucu veya dış relay gerekmez.

```powershell
cargo test -p ng-p2p --locked --test e2e_p2p_collab
cargo test -p ng-p2p --locked --test p2p_sync_live
```

[İstemci örneğinde](crates/ng-p2p/tests/e2e_p2p_collab.rs) bir kullanıcı proje oluşturur, diğerini davet eder ve imzalı değişiklikleri paylaşır. [Ağ örneği](crates/ng-p2p/tests/p2p_sync_live.rs) sayfalı aktarımı ve canlı bildirimleri gösterir.

- Davet biletini doğrulanmış bir kanaldan iletin. İlk üyelik kaydının özeti biletten alınır. Bilet tek başına üyelik veya şifre çözme yetkisi vermez.
- `P2pClient::push` ve `send_social_event` eş adresi verilmediğinde yerel günlüğe yazar. Eş verildiğinde önce uzak kayıtları alır ve eksik kayıtları gönderir. Çevrimdışı Git commit’leri ilk çevrimiçi gönderimde güncel anahtarla mühürlenir.
- `fetch` değişiklikleri cihaz başına `refs/remotes/p2p/` altında tutar. `pull` açıkça seçilen dalı yalnızca güvenli ilerleme mümkünse uygular. Ayrışmış dalları elle birleştirin.
- `FreshBaseline` yeni bir kök commit oluşturur. Eski yerel çalışma dizini korunur. Önceki geçmişi yeniden paylaşmamak için yeni kök üzerinden çalışmaya devam edin.
- Sunucu kipinin yedek biçimi P2P günlüklerini kapsamaz. P2P için çok yazarlı yedekleme Faz 4B kapsamındadır.

## Geliştirme

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
```

Windows iş akışı doğrulamadan sonra üç çalıştırılabilir dosyayı derleme çıktısı olarak saklar. Otomatik yayın yapmaz. [Faz 4 planı](docs/superpowers/plans/2026-12-25-phase4-p2p-network.md) P2P kütüphanesi, CLI ve masaüstü entegrasyonlarını ayrı aşamalarda ele alır.

## Lisans

[Apache-2.0](LICENSE-APACHE) çekirdek kütüphaneleri ve CLI için geçerlidir. apps/ng-desktop ve crates/ng-server için [FSL-1.1-ALv2](LICENSE-FSL.md) geçerlidir ([şablon](https://github.com/getsentry/fsl.software/blob/main/FSL-1.1-ALv2.template.md)).
