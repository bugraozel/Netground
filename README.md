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

## Geliştirme

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
```

Windows iş akışı doğrulamadan sonra üç çalıştırılabilir dosyayı derleme çıktısı olarak saklar. Otomatik yayın yapmaz. [Faz 4 planı](docs/superpowers/plans/2026-12-25-phase4-p2p-network.md) P2P kütüphanesi, CLI ve masaüstü entegrasyonlarını ayrı aşamalarda ele alır.

## Lisans

[Apache-2.0](LICENSE-APACHE) çekirdek kütüphaneleri ve CLI için geçerlidir. apps/ng-desktop ve crates/ng-server için [FSL-1.1-ALv2](LICENSE-FSL.md) geçerlidir ([şablon](https://github.com/getsentry/fsl.software/blob/main/FSL-1.1-ALv2.template.md)).
