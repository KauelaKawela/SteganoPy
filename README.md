# 🔊 SteganoPy

<div align="center">

**Profesyonel Audio Steganography Toolkit**

*Ses dosyalarının içine gizli veri, mesaj ve dosya saklayın*

[![Python](https://img.shields.io/badge/Python-3.8+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-3.0-000000?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com)
[![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

</div>

---

## 📖 Nedir?

**SteganoPy**, ses dosyalarının içine dışarıdan kesinlikle fark edilemeyecek biçimde veri gizlemenizi sağlayan gelişmiş bir açık kaynaklı steganografi aracıdır. Gizlenen veriler insan kulağıyla fark edilemez; işlenen ses dosyası normal şekilde herhangi bir oynatıcıda çalınabilir.

Metin, resim, belge veya aynı anda **birden fazla dosyanın (ZIP bundle) şifrelenerek** sese gömülmesini sağlar. Güçlü şifreleme algoritmaları ve steganaliz algılama özellikleriyle komple bir paket sunar.

### Desteklenen Gizleme Teknikleri

| Teknik | Kapasite | Ses Kalitesi | Steganaliz Yakalanma Riski |
|--------|----------|-------------|--------------|
| **LSB** (Least Significant Bit) | 🟢 Yüksek (~661 KB/dk) | İyi-Mükemmel | Yüksek |
| **Phase Coding** (Faz Kodlama) | 🟡 Orta | Mükemmel | Düşük |
| **Echo Hiding** (Yankı Gizleme) | 🔴 Düşük | Mükemmel | Orta |
| **Spread Spectrum** (Yayılı Spektrum) | 🔴 Düşük | Mükemmel | En Düşük |

### Öne Çıkan Özellikler

- 🔒 **Gelişmiş Kriptografi** — AES-256-GCM, ChaCha20-Poly1305, Blowfish ve daha fazlası.
- 📦 **Çoklu Dosya Gizleme (Bundle)** — Birden çok dosyayı şifreli ZIP halinde gömebilir.
- 🔄 **Otomatik Format Dönüştürücü** — MP3, FLAC, M4A, OGG yüklerseniz bile arka planda otomatik işlenir.
- 🔬 **Steganaliz Desteği (Detect)** — Bir seste veri gizlenmiş mi diye test edip Chi-Square raporlaması yapar.
- 🖥️ **CLI + Web UI** — İster script/sunucu üstünde komut satırından, isterseniz koyu temalı web arayüzünden çalışın.
- ✅ **Bütünlük Doğrulaması** — SHA-256 ile çıkarılan dosyanın bozulup bozulmadığı kontrol edilir.

---

## 🚀 Kurulum

Sisteminizde farklı ses formatlarını (`.mp3`, `.flac`) kullanabilmek için **FFmpeg** kurulu olmalıdır.

```bash
# Repoyu klonlayın
git clone https://github.com/KauelaKawela/SteganoPy.git
cd SteganoPy

# Sanal ortam (Önerilen) oluşturun ve aktif edin
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate

# Bağımlılıkları yükleyin
pip install -r requirements.txt
```

---

## 🌐 Web Arayüzü Kullanımı

Tarayıcı kısıtlamalarına ve IRC port engellerine takılmamak için **8666** portu üzerinden yayın yapar.

```bash
python run_web.py
```

Tarayıcınızda [http://localhost:8666](http://localhost:8666) adresini açarak:
- **Encode:** Görsel arayüzle `.mp3` yükleyip mesaj veya dosya (çoklu dosya) şifreleyebilirsiniz.
- **Decode:** Şifreli sesi sisteme geri vererek gizli verileri kurtarabilirsiniz.
- **Detect:** Şüpheli sesleri Ki-Kare testiyle inceleyip steganaliz çıkarabilirsiniz.

---

## 💻 Komut Satırı (CLI) Kullanımı

Sunucu ve otomasyon işlemleri için zenginleştirilmiş CLI motoru bulunur. 

### Temel Komutlar

```bash
python run_cli.py techniques        # Mevcut 4 tekniği ve detaylarını listele
python run_cli.py ciphers           # Desteklenen kriptografi algoritmalarını listele
python run_cli.py info -a ses.mp3   # Ses dosyası ve format bilgileri
python run_cli.py analyze -a ses.wav # Dosya başına sığacak veri kapasitesi analizi
```

### Veri Gizleme Yöntemleri (Encode)

```bash
# Sese şifreli basit metin gizleme (AES-GCM ile)
python run_cli.py encode -a sarki.wav -m "Gizli plan" -o cikti.wav -p "parola123"

# Sese PDF / özel bir Dosya gizleme (ChaCha20 şifresi ve Phase Coding ile)
python run_cli.py encode -a ses.mp3 -f rapor.pdf -o cikti.wav -t phase -p "parola123" -c chacha20

# BİRDEN FAZLA dosyayı tek seferde (Bundle olarak) gizleme
python run_cli.py bundle -a sarki.m4a -f resim.jpg -f hesaplar.xlsx -o gizli.wav -p "parola"

# Siber Güvenlik Standardı: Spread Spectrum (DSSS) kullanarak gizleme
python run_cli.py encode -a ses.flac -m "Görünmez veri" -o cikti.wav -t spread -p "parola"
```

### Gizli Veriyi Çıkarma (Decode / Detect)

```bash
# Şifreli veriyi çöz ve çıkar
python run_cli.py decode -a cikti.wav -p "parola123"

# Çıkarılan dosyaları klasöre kaydet
python run_cli.py decode -a cikti.wav -p "parola123" -o ./gizli_klasor/

# Bu seste bir gizli mesaj var mı taraması yap (Steganaliz)
python run_cli.py detect -a supheli_ses.wav
```

---

## 🏗️ Proje Yapısı

```text
SteganoPy/
├── run_cli.py              # Terminal (CLI) Başlatıcısı
├── run_web.py              # Flask Web API Başlatıcısı
├── requirements.txt        # Python Bağımlılıkları
├── steganopy/
│   ├── core/               # Ana Kriptografi & Steganografi Motoru
│   │   ├── engine.py       # Birleşik Master Engine
│   │   ├── lsb.py          # LSB Modülü
│   │   ├── phase_coding.py # Faz Modifikasyon Modülü
│   │   ├── echo_hiding.py  # Yankı Modifikasyon Modülü
│   │   ├── spread_spectrum.py # Yayılı Spektrum Modülü
│   │   ├── crypto.py       # AES/ChaCha/Blowfish Şifreleme Modülü
│   │   └── utils.py        # Steganaliz & Format Auto-Convert Aracı
│   ├── cli/                # Rich CLI kütüphanesi
│   └── web/                # HTML/JS/CSS Web Arayüzü
```

---

## 🔧 Teknik Detaylar S.S.S.

- **Farklı ses formatları kullanabilir miyim?** 
  Evet. Ancak steganografi işlemi "Kayıpsız (Lossless)" PCM sinyalleri üzerine inşaa edilmek zorunda olduğu için SteganoPy arka planda yüklediğiniz `.mp3` veya `.flac` dosyasını steganografik açıdan daha güvenli olan `.wav` formatına işler. Kodlanan çıktı `.wav` formatındadır. 
- **Zil sesi gibi kısa bir dosyaya film atabilir miyim?**
  Hayır. Fizik yasaları gereği, büyük dosyaları gizlemek için steganografi yapacağınız orijinal sesin taşıyabileceği bit limiti geniş olmalıdır. Daha fazla veri için ya daha **uzun sureli** müzikler kullanmalı ya da `-b 4` (LSB Deep) tekniğini kullanmalısınız.
- **Şifreleri unutursam verim silinir mi?**
  Şifresiz bir veriyi (örneğin sadece checksum veya hash) SteganoPy ayıklayıp tanır ama PBKDF2 (200.000 iterasyonlu) anahtarları bilmeden gizli bayt'ları geriye çeviremezsiniz.

---

## 📜 Lisans

MIT License — Özgürce kullanabilir, kopyalayabilir, değiştirebilir ve kendi projelerinizde kaynak belirterek dağıtabilirsiniz.
