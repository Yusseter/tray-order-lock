# Repository Instructions

Windows 11 bildirim alanı (tray) taşma bölümündeki ikon sırasını koruyan ve elle yapılan sıralamayı öğrenen bir Windhawk modu.

## Project Layout

- `tray-order-lock.wh.cpp`: Modun tek kaynak dosyası; Windhawk readme ve ayar blokları dosyanın başında.
- `tests/`: Mod kaynağından çıkarılan fonksiyonları veya kaynağın tamamını sahte registry ve taskbar durumuyla derleyen Python testleri.
- `scripts/`: Test çalıştırıcı ve aktif modu panoya kopyalayan VS Code görevi.
- `research/`: Eski analiz ve deney modları; yalnızca geçmiş ve tekrarlanabilirlik için tutulur.
- `docs/research.md`: Araştırma ve doğrulama geçmişi.

## Commands

```powershell
pwsh scripts/run-tests.ps1
& 'C:\Program Files\Windhawk\Compiler\bin\clang++.exe' '@C:\Program Files\Windhawk\Compiler\compile_flags.txt' -fsyntax-only tray-order-lock.wh.cpp
npx --yes markdownlint-cli2 "**/*.md"
& (Get-ChildItem "$env:USERPROFILE\.vscode\extensions\ms-vscode.cpptools-*\LLVM\bin\clang-format.exe" | Select-Object -Last 1) -i tray-order-lock.wh.cpp
```

Testler Python 3 ile `PATH` üzerinde `g++` veya `clang++` ister. Son komut kaynağı VS Code C/C++ eklentisindeki clang-format ile biçimlendirir.

## Rules

- Mod davranışını sentetik elle testlerle değil, günlük kullanım ve modun loglarıyla doğrula. Loglar `C:\ProgramData\Windhawk\Engine\ModsWritable\mod-storage\local@tray-order-lock\Logs` altındadır (0.4.0'dan önceki loglar `%LOCALAPPDATA%\TrayOrderLock\Logs` altında kaldı) ve modun **Write diagnostic log files** ayarı açıkken yazılır; aktif log dosyasını `FileShare` `ReadWrite|Delete` ile aç.
- Claude masaüstü uygulamasından çalışan araçların HKCU'ya yazdıkları, uygulamanın özel kayıt defteri kopyasına gider; gerçek kayıt defteri değişmez. Bu kopyadaki `Control Panel\NotifyIconSettings` artık eskimiş durumda. Bu anahtarı araçlardan WMI `StdRegProv` ile oku (HKCU için `hDefKey` `2147483649`). HKCU'ya yazan işleri kullanıcının kendi PowerShell penceresinde çalıştıracağı bir scriptle yap.
- Bildirilen bir sıra kaymasında yalnızca adı geçen uygulamayı değil, aynı kimlik değişikliği türünü (paket sürümü, `IconGuid`, UID, ikon görseli) yaşayabilecek bütün uygulamaları ele al.
- Windhawk arayüzünü kullanma. Modu Windhawk'ta derlemek ve derlemeden sonra Explorer'ı yeniden başlatmak kullanıcıya aittir. Bir işin gerektirdiği diğer Explorer yeniden başlatmalarını, kullanıcıya bırakmadan kendin yap.
- `tray-order-lock.wh.cpp` dosyasını değiştirdikten sonra kökteki `.clang-format` ile biçimlendir. Bu dosya Windhawk mod reposunun Chromium tabanlı stilidir; include sırası, yorumlar ve string'ler biçimlendirmede korunur. `research/` altındaki eski modları biçimlendirme.
- Mod kaynağında bir fonksiyonun yerini veya adını değiştirirken testlerin `section(...)` sınırlarını ve stub'larını da güncelle; testlerin çoğu fonksiyonları kaynak metninden keserek alır. Birden çok fonksiyonun birlikte çalıştığı bir davranış için kaynağın tamamını derleyen `tests/taskbar_session_test.py` dosyasını kullan.
- Davranış değiştiren her değişiklikte `kPersistentDevelopmentLogBuild` değerini güncelle; yüklenen build'i log başlığından ayırt etmek için kullanılır.

## Git And Releases

- Bu repoda `main`'e push izni var.
- Repoda başka geliştirici yok; push edilmiş bir commit'i veya yayımlanmış bir sürümü düzeltmek için geçmişi yeniden yazıp `--force-with-lease` ile, tag'leri `-f` ile push etmek serbest.
