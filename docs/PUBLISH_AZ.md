# Artigano Sentinel v1.0.0 — GitHub yayımlama təlimatı

## 1. Lokal yoxlama

ZIP-i çıxart, `artigano-sentinel` qovluğunu VS Code-da aç. Python 3.10+, Git və müasir brauzer quraşdır. Windows-da `python` əvəzinə `py -3` işlədə bilərsən.

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python launcher.py
```

Overview → Load synthetic demo: təmiz bazada 216 hadisə və 33 detection. Events-də `Failed password` axtar, Detections-də qeyd əlavə et, Incident yarat, Reports-dan JSON/HTML ixrac et. Settings → Shut down engine ilə bağla.

## 2. GitHub Desktop ilə repository

1. https://desktop.github.com/ və https://git-scm.com/downloads quraşdır. GitHub Desktop-da hesabına daxil ol.
2. VS Code terminalında `git init -b main` yaz. GitHub Desktop → File → Add Local Repository → `artigano-sentinel` qovluğunu seç.
3. Changes bölməsində `.github`, README, LICENSE, `sentinel`, `samples`, `docs`, `tests`, `scripts` və `assets` olduğunu yoxla. Real log, `.db`, `.sqlite3`, `.env` və şəxsi məlumat paylaşma. `.gitignore` onları istisna etməyə kömək edir, amma commit-dən əvvəl hər şeyi yoxla.
4. Summary: `feat: initial public release of Artigano Sentinel`
5. Description: `Introduce a local SOC workspace with event ingestion, detection rules, incident triage, reports and cross-platform build workflows.`
6. Commit to main → Publish repository. Name: `artigano-sentinel`. Description: `Offline-first SOC investigation workspace with log analysis, detection engineering and incident management.` Public etmək üçün Keep this code private işarəsini çıxart. Publish repository düyməsini bas.

## 3. GitHub About

Repo ana səhifəsində About yanında dişli işarəsi. Description daxil et. Topics: `artigano`, `cybersecurity`, `soc`, `siem`, `log-analysis`, `sigma`, `mitre-attack`, `digital-forensics`, `incident-response`, `python`, `open-source`, `cross-platform`.

README, lisenziya və preview avtomatik görünür. Bu proqram backend tələb edir: GitHub Pages statik hostinqi ilə tam işləməz. Lokal launcher istifadə olunur.

## 4. CI

Actions → CI → son run. Engine matrix və browser job hamısı yaşıl olmalıdır. Browser test bu mühitdə localhost siyasəti səbəbindən tamamlanmayıb; GitHub-da yoxla. Xəta olarsa job logunu aç və səbəbi düzəlt. Tag yaratmağa tələsmə.

## 5. İlk release

CI uğurla bitdikdən sonra terminalda:

```bash
git tag -a v1.0.0 -m "Artigano Sentinel v1.0.0"
git push origin v1.0.0
```

Actions → Release portable builds. Beş runner-da test, PyInstaller kompilyasiyası və paket smoke testləri işə düşür. Hamısı keçərsə, `publish` job-u `gh release create` ilə avtomatik release yaradacaq. Repozitoriyada Actions icazəli olmalıdır. `publish` job-u `contents: write` istifadə edir. Əl ilə eyni tag üçün release yaratma, yoxsa avtomatik create toqquşa bilər. Uğursuz run-u Actions-dan yenidən işə sal.

Gözlənilən asset-lər:

- `ArtiganoSentinel-1.0.0-windows-x64.exe`
- `ArtiganoSentinel-1.0.0-linux-x64.tar.gz`
- `ArtiganoSentinel-1.0.0-linux-arm64.tar.gz`
- `ArtiganoSentinel-1.0.0-macos-x64.zip`
- `ArtiganoSentinel-1.0.0-macos-arm64.zip`
- `SHA256SUMS.txt`
- GitHub-un avtomatik source code arxivləri.

Real binary fayllar yalnız Actions uğurla tamamlanandan sonra yaranır. Heç bir hazır EXE bu mənbə paketində yoxdur. Linux binary bütün distrolarda işləməyə bilər; macOS və Windows binary imzalanmayıb. OS təhlükəsizlik qorumasını söndürmə; lazım olduqda mənbədən işə sal.

## 6. Lokal EXE build (Windows)

```powershell
python -m pip install -r requirements-build.txt
python scripts/build.py
python scripts/smoke_binary.py
```

`release` qovluğunda cari platforma asset-i yaranacaq. Başqa OS üçün həmin OS-də build et; cross-compile deyil.

## 7. Sonrakı versiya

`sentinel/__init__.py`, `scripts/build.py`, UI versiya yazıları, README, CHANGELOG və release notes fayllarını yeni versiyaya uyğunlaşdır. Commit → Push origin → CI → yeni tag (`v1.0.1` və s.). Artıq yayımlanmış tag-ı dəyişmə.
