# Katkı

English: [CONTRIBUTING.md](CONTRIBUTING.md). Güvenlik açıkları: herkese açık issue değil, [SECURITY.md](SECURITY.md).

## Issue ve değişiklik isteği (PR)
1. **Önce issue aç:** hata ya da fikir için (ne oldu, adımlar, işletim sistemi, PowerShell/Python/git sürümleri). Küçük, açık düzeltmeler doğrudan PR olabilir.
2. **Dal:** fork'la, sonra `git switch -c <ad>/<kisa-konu>`; `main`'e doğrudan commit yok.
3. **Değiştir:** en küçük eksiksiz değişiklik. Tarama kuralı `src/patterns.json`'a girer; böylece `push_scan.ps1` (Windows) ve `push_scan.py` (Linux/macOS) aynı kalır. Her yeni kural ya da atlatma düzeltmesi için uydurma veriyle bir test ekle.
4. **Test:** tüm testler geçmeli.
   - Windows: `powershell -NoProfile -ExecutionPolicy Bypass -File tests\run_tests.ps1` (`OK: all tests passed` ile biter).
   - Linux/macOS: `python3 -I tests/test_hook.py` ve `sh tests/test_install.sh` (`test_hook.py` içindeki karar testleri `pwsh` ister).
   - CI bunları Ubuntu, macOS ve Windows'ta çalıştırır; PR üçünde de yeşil olmalı.
5. **PR:** ne değişti, neden, test çıktısının son satırını yaz.

## Depo sahibinin açık onayını isteyenler
`install.*`, `uninstall.*`, `src/` ve `.githooks/` kullanıcının makinesinde çalışır; global git ayarını ve `~/.claude/settings.json`'ı değiştirir. Bunlara depo sahibinin açık onayı olmadan ağ erişimi, dosya silme, kurulum klasörü dışına yazma ya da gizli bilgi okuma eklenmez. Kanca hata durumunda engellemeli kalır (fail-closed): hata push'u reddeder.

## Depoya girmeyecekler
API anahtarı, token, şifre, kişisel veri, kendi `blocklist.txt`'n (depoda yalnız uydurma `blocklist.example.txt` durur). Test verisi uydurma olmalı. pre-commit kancası gitleaks çalıştırır; `--no-verify` ile atlama.

## Kurulum
Windows: Windows PowerShell 5.1, Git for Windows, `py` ile Python 3.9+. Linux/macOS: `sh`, git, `python3` 3.9+. gitleaks pre-commit kapısını her klonda bir kez aç (`.githooks/pre-commit` başındaki açıklamaya bak); gitleaks `PATH`'te olmalı.

## Kod stili
Çevredeki koda uy: düz PowerShell 5.1 / Python 3 standart kütüphane / POSIX sh, yeni bağımlılık yok, kısa yorum yalnız "neden" için. Commit mesajı İngilizce ya da Türkçe olabilir.
