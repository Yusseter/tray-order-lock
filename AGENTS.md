# Repository Instructions

Windows 11 bildirim alanı (tray) taşma bölümündeki ikon sırasını koruyan ve elle yapılan sıralamayı öğrenen bir Windhawk modu.

## Project Layout

- `tray-order-lock.wh.cpp`: Modun tek kaynak dosyası; Windhawk readme ve ayar blokları dosyanın başında.
- `tests/`: Mod kaynağından fonksiyonları çıkarıp sahte registry ve taskbar durumuyla derleyen Python testleri.
- `scripts/`: Test çalıştırıcı ve aktif modu panoya kopyalayan VS Code görevi.
- `research/`: Eski analiz ve deney modları; yalnızca geçmiş ve tekrarlanabilirlik için tutulur.
- `docs/research.md`: Araştırma ve doğrulama geçmişi.

## Commands

```powershell
pwsh scripts/run-tests.ps1
& 'C:\Program Files\Windhawk\Compiler\bin\clang++.exe' '@C:\Program Files\Windhawk\Compiler\compile_flags.txt' -fsyntax-only tray-order-lock.wh.cpp
npx --yes markdownlint-cli2 "**/*.md"
```

Testler Python 3 ile `PATH` üzerinde `g++` veya `clang++` ister.

## Rules

- Mod davranışını sentetik elle testlerle değil, günlük kullanım ve modun loglarıyla doğrula. Loglar `%LOCALAPPDATA%\TrayOrderLock\Logs` altındadır ve modun **Write diagnostic log files** ayarı açıkken yazılır; aktif log dosyasını `FileShare` `ReadWrite|Delete` ile aç.
- Bildirilen bir sıra kaymasında yalnızca adı geçen uygulamayı değil, aynı kimlik değişikliği türünü (paket sürümü, `IconGuid`, UID, ikon görseli) yaşayabilecek bütün uygulamaları ele al.
- Windhawk arayüzünü kullanma. Modu Windhawk'ta derlemek ve Explorer'ı yeniden başlatmak kullanıcıya aittir.
- Mod kaynağında bir fonksiyonun yerini veya adını değiştirirken testlerin `section(...)` sınırlarını ve stub'larını da güncelle; testler fonksiyonları kaynak metninden keserek alır.
- Davranış değiştiren her değişiklikte `kPersistentDevelopmentLogBuild` değerini güncelle; yüklenen build'i log başlığından ayırt etmek için kullanılır.

## Git And Releases

- Bu repoda `main`'e push izni var.
- Üretim sürümleri `vX.Y.Z` etiketini kullanır; `research/` araçlarının etiketleri araç adıyla başlar.
