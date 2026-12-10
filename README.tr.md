# DecoyGuard

**Infostealer zararlılarını yemle yakala.** DecoyGuard, stealer'ların aradığı yerlere sahte tarayıcı şifreleri, oturum çerezleri, kripto cüzdanları, bulut anahtarları ve Discord token'ları yerleştirir. Bir süreç bu yemlerden birine dokunduğu anda hangi sürecin, ne kadar tehlikeli göründüğünü içeren bir uyarı alırsınız; isterseniz DecoyGuard o süreci dondurur veya sonlandırır.

*English: [README.md](README.md)*

```
 gerçek kullanıcı verisi  ───────────────────  asla dokunulmaz

 sahte "Login Data" (gerçek Chrome şeması, çözülemeyen blob'lar)
 sahte "Cookies", wallet.dat, passwords.txt, .aws/credentials.bak, ...
          │  bir stealer birini açar
          ▼
 izleyici ─► süreci tanı ─► davranışı puanla ─► kanıt günlüğü ─► uyarı ─► (dondur | öldür)
 (audit/poll) (exe, ebeveyn,   (ne/nasıl/kim/       (hash zincirli)   (konsol,
               imza, sha256)    ne kadar/ne hızlı)                     webhook)
```

Meşru hiçbir program "Profile 98" şifre veritabanını ya da `seed-phrase-backup.txt` dosyasını açmaz; bu yüzden sinyal güçlü, yanlış alarm azdır. Tespit imzalara dayanmaz: yeni, paketlenmiş ya da özel yazılmış stealer'lar da bilinenler gibi tuzağa düşer.

## Farkı ne?

| Özellik | Ne yapar |
|---|---|
| **Tek vuruş değil, davranış puanlaması** | Tek bir yeme dokunmak sinyaldir, *örüntü* ise karardır. Puan; yem kategorisi, erişim türü, imza durumu, konum (Temp/AppData/Downloads), betik çalıştırıcılar ve **korelasyon** (aynı süreç tarayıcı + cüzdan + token'a dokunur, 5 sn'de 3+ yemi tarar) üzerinden hesaplanır. |
| **Canary izi + sızıntı avı** | Her yem, kuruluma özel gizli anahtardan türetilen benzersiz bir canary kimliği taşır. `decoyguard grep <dosya>` bunu stealer loglarında, paste'lerde, C2 yakalamalarında düz metin, UTF-16 veya base64 (3 hizalamanın hepsi) olarak bulur; yem dosyalarının birebir kopyalarını da tanır. Hangi yemin ve hangi neslin sızdığını söyler. |
| **Gerçekçi yem** | Chrome/Edge/Brave `Login Data` + `Cookies` ve Firefox `logins.json`/`key4.db`/`cookies.sqlite` gerçek şemayı kullanır; stealer ayrıştırıcıları sorunsuz açar. Tarayıcı yemleri, *gerçekten kurulu* bir tarayıcının yanında sahte bir `Profile 98` klasöründe durur; tarayıcının kendisi onları görmez. Yemlerin tarihi geriye çekilir, sonraki her okuma belli olur. |
| **Kurcalamaya dayanıklı kanıt günlüğü** | Her kayıt bir öncekinin hash'ini içerir. `decoyguard verify-log` değiştirilen, silinen veya yeri değişen kaydı gösterir. Uç hash, webhook uyarılarına eklenir (cihaz dışı sabitleme). |
| **Rotasyon** | `decoyguard rotate` tüm yemleri yeni içerik ve yeni canary ile yeniden üretir; stealer'lar sabit yemi parmak izi olarak tanıyamaz. Eski canary'ler aranabilir kalır. |
| **Bedava fidye yazılımı tuzağı** | Yemin değiştirilmesi/silinmesi okumadan daha yüksek puan alır. |
| **Kendini koruma** | Audit modunda 2 dakikada bir File System denetiminin ve yemlerdeki SACL'lerin hâlâ açık olduğunu doğrular; biri kapatırsa `tamper` uyarısı verir. |
| **Tasarım gereği güvenli** | Var olan dosyanın üzerine asla yazmaz, yalnızca kendi oluşturduklarını siler, çekirdek sürücüsü yok, bağımlılık yok (sadece Python standart kütüphanesi). Aktif yanıt sistem dosyalarına, güvenilir yayıncı imzalı dosyalara, kendisine ve ebeveynine dokunmaz; işlem yapmadan hemen önce PID→exe eşleşmesini yeniden doğrular. |

## Hızlı başlangıç

Python ≥ 3.9 gerekir. Üçüncü parti paket yok.

```powershell
pip install .                      # veya:  $env:PYTHONPATH="src"; py -m decoyguard ...
decoyguard demo                    # kum havuzunda ~20 sn'lik kendi kendine yeten demo

decoyguard plant                   # yemleri oluştur (var olan hiçbir şeyin üzerine yazmaz)
decoyguard status
```

Windows'ta süreç tespiti için (önerilir) - **yönetici** PowerShell:

```powershell
decoyguard arm                     # File System denetimini + yemlere SACL'leri aç
decoyguard watch                   # sadece uyarı (varsayılan)
decoyguard watch --respond suspend # saldırgan süreci adli analiz için dondur (devam: decoyguard resume <pid>)
decoyguard watch --respond kill    # süreci ve çocuklarını sonlandır
decoyguard watch --webhook https://hooks.slack.com/services/...   # Slack/Discord/JSON
```

Diğer komutlar: `rotate`, `unplant`, `grep YOL...`, `verify-log`, `allow DESEN`, `config`, `doctor`.
Durum dosyaları `%LOCALAPPDATA%\DecoyGuard` altındadır (`DECOYGUARD_HOME` ile değiştirilebilir).

## Arka uçlar

| | `audit` (Windows, yönetici) | `poll` (her OS, yetkisiz) |
|---|---|---|
| Okuma tespiti | Güvenilir - SACL ile çekirdek olayı 4663 | En iyi çaba - son erişim zamanına bağlı |
| Değiştirme / silme | Evet | Evet |
| Hangi süreç? | **Evet** (pid, exe, kullanıcı) | Hayır |
| Aktif yanıt | Evet | Hayır (hedef bilinmiyor) |
| AV / indeksleyici gürültüsü | Süreç belli → izin listesi veya düşük puan | Kimliksiz okuma olarak görünür |

`auto` (varsayılan), yönetici + armed kurulumda `audit`, aksi halde `poll` seçer. Makinenizin neyi desteklediğini `decoyguard doctor` gösterir.

## Puanlama

| Sinyal | Puan |
|---|---|
| Yem kategorisi: cüzdan 45, tarayıcı 40, bulut anahtarı 35, mesajlaşma 35, belge 25 | + |
| Yem değiştirildi / silindi | +10 / +15 |
| İmzasız / geçersiz imza | +20 |
| AppData, Temp, Downloads, Public, ProgramData'dan çalışıyor | +15 |
| Betik / LOLBin (powershell, wscript, mshta, python, ...) | +10 |
| Güvenilir yayıncı tarafından geçerli imzalı | −20 |
| Aynı süreç 60 sn'de N yem kategorisine dokundu | her ek kategori için +15 (en çok 45) |
| 5 sn'de ≥3 farklı yem | +25 |
| İzin listesindeki exe yolu (varsayılan: Defender, Search indeksleyici) | yok sayılır |

`≥30` → *şüpheli* (uyarı), `≥60` → *zararlı* (uyarı + açıksa yanıt). Eşikler `config.json` içindedir. İzin listesi **tam yola** göre çalışır; `%TEMP%` içindeki `MsMpEng.exe` adlı zararlı bundan fayda sağlamaz.

## Durum ve dürüst sınırlar

* Doğrulananlar: yem üretimi, güvenli yerleştirme/kaldırma, puanlama, kanıt zinciri, sızıntı avı, poll arka ucu (gerçek atime tabanlı okuma tespiti dahil), süreç tanıma + öldürme yolu ve 4663 ayrıştırma. Birim testleri CI'da Windows ve Linux'ta çalışır.
* **Yönetici yetkili Windows 11'de canlı doğrulandı:** `arm` (denetim politikası + tüm yemlere SACL), Security günlüğü okuma döngüsü ve süreç tanıma. Bir PowerShell oturumundan üç yemin okunması, `audit` arka ucuyla tam pid, exe, imza, komut satırı ve ebeveyn süreç bilgisiyle `şüpheli` → `zararlı` yükselmesi üretti (puan 35 → 40 → 75). Canlıda yalnızca uyarı modu denendi; `--respond suspend|kill` kum havuzu demosunda test edildi, canlı bir audit olayına karşı henüz denenmedi.
* Yemi hiç açmayan stealer (fileless, sadece canlı tarayıcı belleğini hedefleyen veya bu yolları tanıyan) dosya yemiyle yakalanmaz; DecoyGuard EDR/AV'nin yerine değil, tamamlayıcısıdır.
* Yem blob'ları çözülemez; DPAPI/AES-GCM çözümünü doğrulayan stealer kayıtları okuduktan *sonra* atar - tespit yine tetiklenir ama çalınan veri boş görünür.
* Kanıt günlüğünün *sonunu* kesmek yerel olarak anlaşılamaz; cihaz dışı çıpa olarak webhook kullanın.
* Linux/macOS: şimdilik yalnızca `poll`. inotify/fanotify ve Endpoint Security arka uçları sıradaki adımlar - PR'lar açık.

## Geliştirme

```powershell
$env:PYTHONPATH="src"; py -m unittest discover -s tests -v
```

## Sorumlu kullanım

DecoyGuard, sahibi veya yöneticisi olduğunuz makineler için savunma aracıdır. Dosyaları yalnızca mevcut kullanıcının profiline koyar, veri toplamaz ve göndermez (isteğe bağlı webhook, *sizin* verdiğiniz adrese uyarı üstverisini yollar), `--respond` açmadıkça hiçbir sürece müdahale etmez.

MIT lisanslı.
