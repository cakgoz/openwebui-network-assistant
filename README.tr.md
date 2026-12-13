# Open WebUI Ağ Asistanı (yalnız okuma)

Yerel yapay zekanıza ağınızı Türkçe sorun. Model switch ve güvenlik duvarlarınıza SSH ile
bağlanır, **yalnızca okuma komutları** çalıştırır ve cihazın gerçekten söylediğine göre cevap verir.

- Juniper Junos, Palo Alto PAN-OS, Cisco, Arista: `show ...`
- Huawei VRP: `display ...`

## Güvenlik

1. **Her cihazda yalnız okuyabilen bir hesap kullanın.** Asıl koruma budur.
   (Junos `class read-only`, Huawei seviye 1, Palo Alto `superreader`, Cisco `privilege 1`.)
2. **Araçtaki izin listesi.** SSH oturumu açılmadan önce her komut denetlenir:
   tam kelime `show`/`display` ile başlamalı, `|` sonrasında yalnız zararsız süzgeçler
   (`match`, `include`, `count` gibi) olabilir, dosyaya yazan süzgeçler (`| save`, `| redirect`)
   ve `; & $ < >` gibi karakterler reddedilir. Reddedilen komut cihaza hiç gönderilmez.

Ayrıca çıktıdaki şifre, community, cipher gibi değerler `<redacted>` ile gizlenir; isteğe bağlı
kullanıcı listesi ve her komutu kaydeden denetim günlüğü vardır.

## Kurulum

Open WebUI'de **Çalışma Alanı → Araçlar → +** ile `network_assistant_tool.py` içeriğini yapıştırın,
ayarlardan (Valves) `devices`, `username` ve `password` ya da `key_file` girin. Ayrıntılar için
[README.md](README.md).

Lisans: MIT
