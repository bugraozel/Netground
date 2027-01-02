# Netground

[English](README.md) · [Windows x64 ön sürümü ve doğrulama değerleri](https://github.com/bugraozel/Netground/releases/tag/v0.1.0-alpha.1) · [Proje sitesi](https://minidevworks.com/netground/)

Netground, Git projeleri için şifreli eşitleme, ekip sohbeti ve proje bazlı MCP izinleri sunar. Tam kontrol verdiğiniz istemciler seçili projede her işlem için ayrı onay almadan çalışabilir. Görev etiketleri yetki vermez.

**Alfa sürümü.** Bağımsız güvenlik incelemesi, ayrı ağlarda fiziksel cihaz testleri ve kullanıcı kabul testleri henüz tamamlanmadı. Deneme projesi kullanın ve ayrı bir yedek tutun.

Windows üzerinde geliştirme için Rust 1.95 veya üstü, Visual Studio C++ Build Tools, Windows SDK ve WebView2 gerekir.

## Windows x64 çevrimdışı kurulum paketi

WebView2 yüklü olmayan bilgisayarlar için aşağıdaki NSIS paketini kullanın. Paket kendi WebView2 sürümünü içerir. Hedef bilgisayarda yalnızca kurulum dosyasını çalıştırın.

Derleme bilgisayarında Tauri CLI 2 ile proje kökünden şu komutları çalıştırın.

```powershell
Set-Location apps/ng-desktop
./prepare-webview2.ps1
cargo tauri build --config tauri.offline.conf.json --bundles nsis
```

Hazırlık betiği Microsoft arşivini indirir ve SHA-256 değerini doğrular. Aynı arşivi önceden indirdiyseniz `./prepare-webview2.ps1 -Cabinet C:\paketler\webview2.cab` kullanabilirsiniz. Çıktı proje kökündeki `target/release/bundle/nsis` klasörüne yazılır. Deneme paketi için derleme komutuna `--debug` ekleyin ve `target/debug/bundle/nsis` klasörüne bakın.

Sabit WebView2 sürümünün güvenlik güncellemeleri uygulama paketiyle dağıtılır. Yeni paket hazırlarken [Microsoft WebView2 sürümünü](https://developer.microsoft.com/en-us/microsoft-edge/webview2/) kontrol edin. Sürüm değiştiğinde betikteki sürümü, indirme adresini ve doğrulanmış arşivin SHA-256 değerini birlikte güncelleyin.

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

## P2P ve Seed

P2P eşitlemesini masaüstünden veya `ng` ile kullanabilirsiniz. Sunuculu kurulum yerine P2P ile başlayacaksanız yeni bir profilde `ng identity init --p2p` çalıştırın, ardından `ng repo init --p2p ornek --path <proje>` ile depoyu oluşturun.

1. `ng p2p status --path <proje>` çıktısından `repo_id` ve `epoch0_hash` değerlerini alın.
2. Seed’i `ng-seed --data-dir <seed-verisi> --bind-port 9443 --allow-repo <repo_id>:<epoch0_hash>` ile başlatın. Seed varsayılan olarak izin listesi ve kota uygular.
3. Seed’in yazdırdığı bileti `ng p2p peer add <seed-bileti> --path <proje>` ile ekleyin. `ng push --path <proje>` yerel kaydı oluşturur, `ng p2p sync --path <proje>` kayıtları eşler.
4. Diğer geliştirici kendi profilinde `ng identity export-bundle --out <davet.json>` ile açık kimlik paketini çıkarır. `ng invite <davet.json> --role member --path <proje>` ile üyeliği ekleyip yeniden eşitleyin.
5. `ng p2p peer list --path <proje>` çıktısından Seed düğümünün kimliğini alın. `ng p2p ticket --peer <düğüm-kimliği> --path <proje>` ile klonlama bileti üretin. Davetli geliştirici `ng clone --p2p <bilet> <hedef>` ile klonlayabilir.

`ng backup export --path <proje> --out <dosya.ngbak>` P2P depolarında imzalı v2 arşivi oluşturur. `ng backup restore <dosya.ngbak> --to <hedef>` yerel kimlikle çevrimdışı geri yükler. Kurtarma kiti kullanmak için `--recovery <kit>` ekleyin. Sunucu kipindeki v1 arşivleri aynı geri yükleme komutunu ve kurtarma kitini kullanır.

Aşağıdaki testler geçici dizin, bellek içi anahtar kasası ve aynı bilgisayarda çalışan bağımsız düğümler kullanır.

```powershell
cargo test -p ng-p2p --locked --test e2e_p2p_collab
cargo test -p ng-p2p --locked --test p2p_sync_live
cargo test -p ng-seed --locked
cargo test -p ng-cli --locked --test e2e_p2p_cli
```

[İstemci örneğinde](crates/ng-p2p/tests/e2e_p2p_collab.rs) bir kullanıcı proje oluşturur, diğerini davet eder ve imzalı değişiklikleri paylaşır. [Ağ örneği](crates/ng-p2p/tests/p2p_sync_live.rs) sayfalı aktarımı ve canlı bildirimleri gösterir.

- Davet biletini doğrulanmış bir kanaldan iletin. İlk üyelik kaydının özeti biletten alınır. Bilet tek başına üyelik veya şifre çözme yetkisi vermez.
- `P2pClient::push` ve `send_social_event` eş adresi verilmediğinde yerel günlüğe yazar. Eş verildiğinde önce uzak kayıtları alır ve eksik kayıtları gönderir. Çevrimdışı Git commit’leri ilk çevrimiçi gönderimde güncel anahtarla mühürlenir.
- `fetch` değişiklikleri cihaz başına `refs/remotes/p2p/` altında tutar. `pull` açıkça seçilen dalı yalnızca güvenli ilerleme mümkünse uygular. Ayrışmış dalları elle birleştirin.
- `FreshBaseline` yeni bir kök commit oluşturur. Eski yerel çalışma dizini korunur. Önceki geçmişi yeniden paylaşmamak için yeni kök üzerinden çalışmaya devam edin.

## Geliştirme

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
```

Windows iş akışı doğrulamadan sonra üç çalıştırılabilir dosyayı derleme çıktısı olarak saklar. Otomatik yayın yapmaz. [Faz 4 planı](docs/superpowers/plans/2026-12-25-phase4-p2p-network.md) P2P kütüphanesi, CLI ve masaüstü entegrasyonlarını ayrı aşamalarda ele alır.

## Windows Kod İmzalama

Yerel ve kapalı beta denemeleri için `Mini Dev Works` adına self-signed (kendinden imzalı) bir test sertifikası üretip çalıştırılabilir dosyaları SHA-256 Authenticode ile imzalayabilirsiniz:

```powershell
# 1. Yerel test sertifikasını üret (yalnızca açık .cer dosyasını dışa aktarır, özel anahtar CurrentUser\My deposunda kalır)
./scripts/new-dev-signing-cert.ps1 -ExportCerPath ./target/debug/bundle/nsis/MiniDevWorks-TestCert.cer

# 2. Çevrimdışı test için ikili dosyaları imzala (çıktıdaki Thumbprint değerini kullanın)
./scripts/sign-windows.ps1 `
  -Files @('./target/debug/ng-desktop.exe', './target/debug/ng-seed.exe') `
  -Thumbprint '<THUMBPRINT>' `
  -NoTimestamp
```

- **Önemli:** Self-signed sertifikalar yalnızca yerel/kapalı beta testleri içindir. Dış Windows bilgisayarlarında SmartScreen uyarılarını kaldırmaz (test ekibi açık `.cer` dosyasını elle güvenilen köke eklemediği sürece güvenilir sayılmaz).
- Gerçek dağıtıma geçerken kod değişikliği gerekmez: ticari OV/EV sertifikası için `NG_SIGN_THUMBPRINT` veya `NG_SIGN_PFX_PATH` + `NG_SIGN_PFX_PASSWORD` (zaman damgası için `NG_SIGN_TIMESTAMP_URL=http://timestamp.digicert.com`), Microsoft Trusted Signing / bulut HSM aracı için `NG_SIGN_COMMAND` (`%1` dosya yer tutucusuyla) ortam değişkenlerini vermeniz yeterlidir.
- `.github/workflows/windows.yml`, `NG_SIGN_PFX_BASE64` ve `NG_SIGN_PFX_PASSWORD` secret'ları tanımlandığında release çıktılarını otomatik imzalayıp doğrular; tanımlı değilse adımı temiz şekilde atlar.
- `.pfx`, `.p12`, `.cer`, `.crt`, `.spc` ve `.pvk` dosyaları `.gitignore` ile korunur; sertifika veya özel anahtarları asla Git'e eklemeyin.

## Lisans

[Apache-2.0](LICENSE-APACHE) çekirdek kütüphaneleri ve CLI için geçerlidir. Masaüstü, sunucu ve Seed için [FSL-1.1-ALv2](LICENSE-FSL.md) geçerlidir.
