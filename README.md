# K2401 `gocsdk_8800` Bluetooth HFP Ayrıştırma & HD Ses (SBC Bitpool 53) Yaması

[🇹🇷 Türkçe](README.md) | [🇬🇧 English](README_EN.md)

**CM215 anakartlı Allwinner A133 (`sun50iw10p1` / `ceres-b3`) / Nuoweida K2401 (`K2401/K2401P/K2401M`, Android 10, `armeabi-v7a`)** araç multimedya ünitelerinde kullanılan `gocsdk_8800` (`BLINK_8800` / Realtek RTL8822CS, derleme: `Jul 22 2026 15:41:34`) Bluetooth servis ikilisi için **11 noktalı ARM Thumb-2 makine kodu yaması**, yeniden üretilebilir Python patch script'i ve adım adım ADB kurulum rehberi.

> [!NOTE]
> **Test Edilen Cihaz:** CM215 anakart / Allwinner A133 işlemcili **K2401** ünitesi (Türkiye'de **Cadence tek DIN multimedya** olarak satılan cihaz).
> **AI Destekli Geliştirme:** Bu projedeki tersine mühendislik analizi, 11 noktalı makine kodu yaması, Python patch script'i ve dokümantasyon **yapay zeka (AI) destekli** olarak oluşturulmuş ve gerçek cihaz üzerinde test edilip doğrulanmıştır.

---

## Sorunlar ve Çözülenler

Orijinal `gocsdk_8800` ikilisinde aşağıdaki 4 kronik sorun bulunuyordu:

1. **A2DP – HFP Yapay Bağımlılığı:** Telefon Bluetooth ile bağlandığında teyp, müzik (A2DP) çalabilmek için görüşme profilinin (**Aramalar / HFP**) açık olmasını zorunlu kılıyor; telefonla HFP kanalı kilitlenince ses mono/16 kHz görüşme modunda sıkışabiliyordu.
2. **Aramalar Kapatıldığında Tam Sessizlik:** Kullanıcı telefonun Bluetooth ayarlarından **"Aramalar (HFP)"** seçeneğini kapatıp yalnızca **"Medya Sesi (A2DP)"** aktif bıraktığında:
   - `sbc_func` gelen A2DP ses paketlerini çöpe atıyordu (`free_a2dp_data`).
   - `sbc_process_decode` `hfpConnect(0)` kontrolü nedeniyle SBC ses çözümlemeyi durduruyordu.
3. **Zorla Bağlantı Koparma, Çökme ve Eşleşme Silme:** HFP kapatıldığında veya telefon HFP isteğini reddettiğinde (`0x31` / `<20ms`):
   - `disconnect_lastaddr_handle` aktif Bluetooth/A2DP bağlantısını kesiyordu.
   - `handle_hfp_connectInd` hızlı ret durumunda `ExitProcess` ile BT servisini çökertiyor, `unpairBt` ile eşleşmeyi siliyor ve `hfp_connect_auto` ile agresif yeniden bağlanma döngüsüne giriyordu.
4. **Düşük Ses Kalitesi (`SBC BITPOOL 32` Kilidi):** Teyp kendisini maksimum `Bitpool 32` (~229 kbps) ile sınırlandırıyordu. Bu durum tizlerin kırpılmasına ve teneke tınısına yol açıyordu.

**Bu yama ile:**
- **A2DP Stereo Müzik**, HFP (Aramalar) profilinden tamamen bağımsız çalışır. Telefonda "Aramalar"ı kapatsanız bile müzik kesilmez, bağlantı kopmaz ve eşleşme silinmez.
- **SBC Bitpool sınırı `32`'den `53`'e (~328 kbps HD SBC)** yükseltilir; `44.1 kHz / 16-bit / Stereo` CD kalitesinde tam spektrum aktarımı sağlanır.

---

## Uyumluluk

* **Hazır Yamalı İkili (`bin/gocsdk_8800_patched`):** `Jul 22 2026` derlemesi tabanlıdır; `gocsdk_8800` Bluetooth servisini kullanan **K2401 (`CM215` / Allwinner A133 / Android 10 `armeabi-v7a`)** cihazlarda doğrudan çalışır.
* **Diğer Derlemeler (2023 / 2025 vb.):** Cihazınızdaki `gocsdk_8800` farklı tarihli bir derleme ise, önce orijinal dosyanızı `/data/local/tmp` altına yedekleyip [Releases](../../releases) sayfasındaki hazır `gocsdk_8800_patched` dosyasını yükleyebilir **ya da** cihazınızdan çektiğiniz kendi dosyanızı evrensel `patch_gocsdk_8800.py` script'i ile (`--dry-run` / `--verify`) yerinde yamalayabilirsiniz.
* *(Release dosyalarının tam SHA-256 doğrulama özetleri GitHub tarafından [Releases](../../releases) sayfasında dosya adlarının yanında otomatik olarak gösterilir.)*

---

## 11 Noktalı ARM Thumb-2 Yama Tablosu

Tüm yamalar dosya boyutunu değiştirmeden doğrudan yerinden (in-place) ARM Thumb-2 makine kodları üzerinde uygulanır:

| # | Dosya Ofseti | Fonksiyon | Orijinal Baytlar (Komut) | Yamalanmış Baytlar (Komut) | İşlevi |
| :-: | :--- | :--- | :--- | :--- | :--- |
| **1** | `0x6eca4` | `sbc_func` | `08 b1` (`cbz r0, #0x6ecaa`) | `00 bf` (`nop`) | HFP kapalıyken gelen A2DP paketlerinin `free_a2dp_data` ile çöpe atılmasını engeller. |
| **2** | `0x6ef3e` | `sbc_process_decode` | `d6 d0` (`beq #0x6eeee`) | `00 bf` (`nop`) | `hfpConnect == 0` iken SBC ses çözümleme engelini kaldırır. |
| **3** | `0x647cc` | `disconnect_lastaddr_handle` | `43 f0 36 ff` (`bl #0xa863c`) | `00 bf 00 bf` (`nop; nop`) | HFP kapatıldığında aktif BT / A2DP bağlantısının koparılmasını engeller. |
| **4** | `0x6fa56` | `handleAvConnectCfm` | `f5 f7 f5 f9` (`bl #0x64e44`) | `00 bf 00 bf` (`nop; nop`) | A2DP bağlandıktan 3 sn sonraki zorla HFP başlatma isteğini (`hfp_connect_delay`) iptal eder. |
| **5** | `0x6fbbe` | `handleAvConnectInd` | `f5 f7 41 f9` (`bl #0x64e44`) | `00 bf 00 bf` (`nop; nop`) | Gelen A2DP bağlantısında 3 sn sonraki zorla HFP başlatma isteğini iptal eder. |
| **6** | `0x692e2` | `handle_hfp_connectInd` | `7b d3` (`blo #0x693dc`) | `7b e0` (`b #0x693dc`) | Telefon HFP'yi `<20ms` içinde reddettiğinde `ExitProcess` ile BT çökmesini engeller. |
| **7** | `0x694e8` | `handle_hfp_connectInd` | `fa f7 26 fe` (`bl #0x64138`) | `00 bf 00 bf` (`nop; nop`) | Telefon HFP'yi reddettiğinde (`0x31`) eşleşmenin silinmesini (`unpairBt`) engeller. |
| **8** | `0x694f0` | `handle_hfp_connectInd` | `fb f7 08 fd` (`bl #0x64f04`) | `00 bf 00 bf` (`nop; nop`) | HFP reddinde 3/9/27 sn otomatik yeniden deneme döngüsünü (`hfp_connect_auto`) durdurur. |
| **9** | `0x6e75e` | `sbc_setup` | `20 23` (`movs r3, #0x20`) | `35 23` (`movs r3, #0x35`) | SBC `max_bitpool` üst sınırını `32`'den **`53`'e (328 kbps HD)** yükseltir. |
| **10** | `0x6e772` | `sbc_get_caps` | `20 25` (`movs r5, #0x20`) | `35 25` (`movs r5, #0x35`) | Varsayılan SBC yetenek bildirimini `32`'den **`53`'e** yükseltir. |
| **11** | `0x6eb7a` | `sbc_init` | `20 27` (`movs r7, #0x20`) | `35 27` (`movs r7, #0x35`) | Başlangıç el sıkışmasında `CUR SBC BITPOOL` değerini `(2-32)` yerine **`(2-53)`** yapar. |

---

## Kullanım Seçenekleri

### Seçenek A: Hazır Yamalanmış İkiliyi Kullanma
Repo içindeki hazır doğrulanmış dosyayı (`bin/gocsdk_8800_patched`) kullanabilirsiniz.

Doğrulamak için:
```bash
python patch_gocsdk_8800.py --verify bin/gocsdk_8800_patched
```

### Seçenek B: Kendi Cihazınızdan Çektiğiniz Dosyayı Kendiniz Yamalama (Evrensel XREF Patcher)
Cihazınızdaki mevcut `gocsdk_8800` dosyasını (2023, 2025, 2026 veya benzeri derlemeler dahil) çekip evrensel Python script'i ile doğrudan kendi cihazınızın sürümüne özel olarak yamalayabilirsiniz:

```bash
adb pull /system/bin/gocsdk_8800 ./gocsdk_8800

# İsteğe bağlı ön kontrol (dosyayı yazmadan tüm noktaları tarar)
python patch_gocsdk_8800.py --dry-run ./gocsdk_8800

# Yamayı uygula ve sonucu doğrula
python patch_gocsdk_8800.py ./gocsdk_8800 ./gocsdk_8800_patched
python patch_gocsdk_8800.py --verify ./gocsdk_8800_patched
```

### Python Scripti Herkeste Aynı mı Çalışır?
* **Evrensel XREF + İmza Tarama:** `patch_gocsdk_8800.py` artık sabit dosya adreslerine (ofsetlere) bağlı değildir. ELF `.text` bölümünü ayrıştırır, Thumb-2 PC-göreceli string XREF'lerini (`sbc_func`, `hfpConnect(%d)`, `disconnect_lastaddr_handle`, `handleAvConnectCfm`, `handleAvConnectInd`, `unpairBt`, `CUR SBC BITPOOL`), çağrı grafiğini ve makine kodu imzalarını otomatik çözerek yama noktalarını dinamik olarak bulur.
* **Doğrulanmış Sürümler:** Script gerçek donanım ikilileri olan **`Dec 19 2023` (GCC)**, **`Jul 7 2025` (Clang)** ve **`Jul 22 2026` (GCC)** derlemelerinin tamamında test edilmiş; `Jul 22 2026` üzerinde resmi yamalı ikiliyi birebir yeniden üretirken, uyumsuz ikililerde (ör. `gocsdk_xr829`) otomatik olarak durmuştur (**fail-closed**).
* **Alternatif:** Kendi dosyasını yamalamak istemeyenler, önce orijinal dosyalarını `/data/local/tmp` altına yedekleyip [Releases](../../releases) sayfasındaki hazır `gocsdk_8800_patched` (`Jul 22 2026` tabanlı) dosyasını da doğrudan yükleyebilirler.

---

## Adım Adım ADB Kurulum Rehberi (35 MB `/system` Alan Açma Dahil)

### Neden `adb remount` ve `No space left on device` Hatası Alınır?
1. **`adb remount is not allowed in user version`:** Android 10 `user` derlemelerinde standart `adb remount` komutu engellidir.
2. **0 Bayt Boş Alan (`No space left on device` / `Read-only file system`):** Android 10 **System-as-Root (SAR)** yapısında `/system` ayrı bir bölüm değil `/` (kök) dosya sistemidir. Üretici imajı fabrikadan tam sınırında (**0 bayt boşlukla**) kestiği için doğrudan dosya yazmaya veya aynı dizine `.bak` almaya izin vermez.

Aşağıdaki adımlar hem kök bölümü yazılabilir hale getirir hem de `resize2fs` ile **~35 MB kalıcı boş alan** açarak kurulumu güvenle tamamlar:

### 1. Teybe ADB ile Bağlanın
> [!TIP]
> K2401 cihazlarda ağ üzerinden ADB portu (`5555`) genellikle fabrikasyon olarak açık bırakılmıştır. Tek yapmanız gereken teybin **Ayarlar → Geliştirici Seçenekleri** menüsünden **USB Hata Ayıklama** seçeneğini açmak, teybi bilgisayarınızla **aynı Wi-Fi ağına** (veya telefonun hotspot ağına) bağlamak ve teybin aldığı IP adresini aşağıdaki `<TEYP_IP>` yerine yazmaktır.

```bash
adb connect <TEYP_IP>:5555
adb devices
```

### 2. Root Yetkisi Alın ve Kök Bölümü Yazılabilir Yapın
```bash
adb root
adb shell "mount -o rw,remount /"
```
> Eğer `adb root` desteklenmiyorsa ve cihazda `su` varsa, aşağıdaki `adb shell "..."` komutlarını `adb shell "su -c '...'"` biçiminde çalıştırın.

### 3. `/system` Bölümüne ~35 MB Kalıcı Boş Alan Açın
```bash
adb shell "resize2fs /dev/block/by-name/system"
adb shell "df -h /"
```
> Bu işlem kullanıcı verilerinize veya teyp ayarlarınıza zarar vermeden dosya sistemini flaş bölümünün gerçek sınırına genişleterek ~35 MB kalıcı boş alan açar.

### 4. Orijinal Dosyayı Güvenli Bölgeye (`/data/local/tmp`) Yedekleyin
```bash
adb shell "cp /system/bin/gocsdk_8800 /data/local/tmp/gocsdk_8800.backup"
```

### 5. Yamalanmış Dosyayı Yükleyin, İzinleri ve SELinux Etiketini Ayarlayın
```bash
adb push bin/gocsdk_8800_patched /data/local/tmp/gocsdk_8800
adb shell "cp /data/local/tmp/gocsdk_8800 /system/bin/gocsdk_8800"
adb shell "chmod 0755 /system/bin/gocsdk_8800 && chown root:shell /system/bin/gocsdk_8800 && chcon u:object_r:system_file:s0 /system/bin/gocsdk_8800"
```

### 6. Dosyayı Doğrulayıp Cihazı Yeniden Başlatın
Dosyanın boyut ve izinlerini (`-rwxr-xr-x`) doğrulayın:
```bash
adb shell "ls -l /system/bin/gocsdk_8800"
```
Ardından cihazı yeniden başlatın:
```bash
adb reboot
```

---

## Kurulum Sonrası Doğrulama (Logcat & Test)

### 1. Logcat ile Bitpool 53 Doğrulaması
> [!NOTE]
> Üreticinin `gocsdk_8800` kaynak kodunda `0x13f45c` adresindeki format string'i kelimenin tam anlamıyla `bitpoop(%d-->%d)` şeklindedir (yazım hatası üreticiye aittir). Bu yüzden log filtresinde `bitpo` kullanmanız gerekir.

- **Windows (PowerShell / CMD):**
  ```powershell
  adb logcat -s nwdbt | findstr /I "bitpo"
  ```
- **Linux / macOS:**
  ```bash
  adb logcat -s nwdbt | grep -i "bitpo"
  ```

Telefonunuzu bağlayıp müzik başlattığınızda şu satırları görmelisiniz:
```text
D nwdbt : sbc_init CUR SBC BITPOOL (2-53)
D nwdbt : sbc_remote_caps bitpoop(2-->53) freq(44100) channels(2) bits(16)
```

### 2. Aramalar (HFP) Kapalıyken Müzik Testi
1. Telefonunuzda **Ayarlar → Bluetooth → Teyp Adı (Dişli Çark)** menüsünü açın.
2. **"Aramalar" (HFP)** anahtarını kapatın; yalnızca **"Ses / Medya Sesi" (A2DP)** açık kalsın.
3. Teypte **BT Müzik** uygulamasından şarkı çalın.
4. Müziğin kesilmeden, eşleşme silinmeden ve bağlantı kopmadan stereo olarak çalmaya devam ettiğini doğrulayın.

### Sık Sorulan Teknik Detaylar
- **Logda neden `A2dpIn 177493 byte/s` yazıyor? Düşük kalite mi?**
  Hayır. Bu değer sıkıştırılmış Bluetooth bitrate'i değil, SBC çözüldükten sonra ses motoruna akan **ham 44.1 kHz 16-bit Stereo PCM** akış hızıdır: `44100 × 2 bayt × 2 kanal = 176.400 bayt/sn` ($\approx 1.41\text{ Mbps}$).
- **Logda neden `E nwdbt : blink_socket_pcm_open error: rate 44100 channel 2 bit 16` yazıyor?**
  İkili kod içinde bu satır gerçek bir hata değil, üreticinin sabit olarak `"%s error: rate %d channel %d bit %d"` biçiminde bıraktığı zararsız bir debug çıktısıdır.

---

## Bilinen Sorunlar

* **Zlink Arka Plan Android Auto İsteği:** Zlink uygulaması kapalı olsa bile telefona arka planda Android Auto bağlantı isteği göndermeye devam eder, ancak otomatik bağlanmaz.
* **Çok Nadir BT Müzik Sesi Gelmemesi:** Çok nadir durumlarda (yaklaşık 2 ayda 2 kez gözlemlendi) Bluetooth bağlı görünmesine rağmen müzik sesi gelmeyebilir; bağlantıyı kesip yeniden bağlamak veya BT Müzik uygulamasını tekrar açmak sorunu çözer.

---

## Geri Alma (Rollback)

Herhangi bir sorun yaşarsanız yedeklediğiniz orijinal dosyaya tek komutla dönebilirsiniz:

```bash
adb root
adb shell "mount -o rw,remount / && cp /data/local/tmp/gocsdk_8800.backup /system/bin/gocsdk_8800 && chmod 0755 /system/bin/gocsdk_8800 && chown root:shell /system/bin/gocsdk_8800 && chcon u:object_r:system_file:s0 /system/bin/gocsdk_8800"
adb reboot
```

---

## Lisans ve Sorumluluk Reddi

- Bu depodaki Python patch script'i (`patch_gocsdk_8800.py`) ve dokümantasyon **MIT Lisansı** altındadır.
- `gocsdk_8800` ikili dosyasının telif hakları ilgili donanım/yazılım üreticisine aittir; yama yalnızca birlikte çalışabilirlik (interoperability) ve hata giderme amacıyla paylaşılmaktadır.
- `/system` bölümü üzerinde yapılan değişiklikler tamamen kullanıcının kendi sorumluluğundadır. İşlem öncesi mutlaka yedek alınız ve checksum kontrolü yapınız.
