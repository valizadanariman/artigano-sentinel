# Artigano Sentinel v1.0.1 — masaüstü tətbiqi yeniləməsi

v1.0.1 mövcud HTML/CSS/JS interfeysini brauzer əvəzinə ayrıca PyWebView pəncərəsində açır. v1.0.0 buraxılışı dəyişdirilmir.

## 1. Lokal quraşdırma və yoxlama

Python 3.10+ quraşdır. Windows-da Microsoft Edge WebView2 Runtime, Linux-da GTK 3 və WebKit2GTK 4.1 lazımdır; macOS sistem WebKit-indən istifadə edir. Linux-da PyGObject qurmaq üçün əvvəlcə distributivinizə uyğun GTK/WebKit inkişaf paketlərini quraşdırın. Debian/Ubuntu üçün:

```bash
sudo apt install build-essential libcairo2-dev libgirepository-2.0-dev libgtk-3-dev gir1.2-gtk-3.0 gir1.2-webkit2-4.1 pkg-config python3-dev
```

Layihənin əsas qovluğunda terminal aç:

```bash
python -m pip install -r requirements-build.txt
python -m unittest discover -s tests -v
python launcher.py
```

`python launcher.py` ayrıca tətbiq pəncərəsi açır. Brauzerdə açmaq üçün `python launcher.py --browser` istifadə et. Test rejimi üçün `python launcher.py --no-browser` var. Tətbiqdə **Load synthetic demo** seç: 216 sintetik hadisə və 33 uyğunluq gözlənilir. Pəncərəni bağla və ya **Settings → Shut down engine** seç.

Windows-da yerli EXE yaratmaq və yoxlamaq:

```powershell
python scripts/build.py
python scripts/smoke_binary.py
```

EXE tətbiq pəncərəsi kimi açılır; konsol pəncərəsi göstərilmir. Windows-da WebView2 Runtime tapılmasa, xəta pəncərəsi görünəcək. `release` qovluğundakı EXE-ni yoxla; real log əvəzinə sintetik demo istifadə et.

## 2. GitHub Desktop ilə yeniləmə

1. `artigano-sentinel` lokal repository-sini GitHub Desktop-da aç.
2. Changes bölməsində dəyişiklikləri nəzərdən keçir. `.db`, `.sqlite3`, `.env`, şəxsi məlumat və real log fayllarını əlavə etmə.
3. Commit mesajı: `feat: open Sentinel in a native desktop window`
4. **Commit to main**, sonra **Push origin** seç.
5. GitHub repository-də **Actions → CI** bölməsində Linux, Windows, macOS və brauzer testlərinin hamısının uğurla bitməsini gözlə.

## 3. v1.0.1 buraxılışı

`main` CI yaşıl olduqdan sonra GitHub Desktop-da **Repository → Create Tag** ilə `v1.0.1` tag-i yarat və origin-ə push et. v1.0.0 tag-ini dəyişmə və silmə. **Actions → Release portable builds** beş platforma hədəfində build və paket testləri aparır; hamısı keçdikdən sonra workflow asset-ləri və SHA256SUMS faylını avtomatik buraxır.

Gözlənilən asset-lər:

- `ArtiganoSentinel-1.0.1-windows-x64.exe`
- `ArtiganoSentinel-1.0.1-linux-x64.tar.gz`
- `ArtiganoSentinel-1.0.1-linux-arm64.tar.gz`
- `ArtiganoSentinel-1.0.1-macos-x64.zip` — `ArtiganoSentinel.app` bundle
- `ArtiganoSentinel-1.0.1-macos-arm64.zip` — `ArtiganoSentinel.app` bundle
- `SHA256SUMS.txt`

## 4. Platform məhdudiyyətləri

Windows buraxılışı imzalanmayıb və WebView2 Runtime tələb edir. macOS tətbiqi imzalanmayıb/notarizasiya edilməyib. Linux paketi GTK 3 və WebKit2GTK 4.1 sistem kitabxanalarına bağlıdır; Ubuntu-da qurulan binary köhnə distributivlərdə və musl əsaslı sistemlərdə işləməyə bilər. Sistem təhlükəsizlik qorumasını söndürmə. Binary bloklanarsa, layihəni mənbədən işə sal.
