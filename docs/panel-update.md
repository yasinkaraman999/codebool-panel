# Panelin kendini güncellemesi

Üst çubuktaki sürüm numarası sürüm notlarını açar. Yeni sürüm çıkınca numaranın yerine hareketli **Yeni sürüm** düğmesi
gelir; pencerede notlar ve **Şimdi yükle** vardır. Kurulum kendiliğinden başlamaz. Yalnız süper yönetici görür.

## Nasıl çalışır

1. `cloudpanel-panel-check.timer` günde dört kez (ve "Şimdi denetle") `release.json` ile imzasını indirir, imzayı
   `release-signers` ile doğrular ve sonucu `/var/lib/katman-panel/available.json` dosyasına yazar. API yalnız bu dosyayı okur.
2. "Şimdi yükle" ayrı bir systemd işi başlatır (`cloudpanel-update-runner panel`, adımlar `ops/panel_update.py`).
   Panel yeniden başlarken iş sürer; pencere bağlantı gelince devam eder.
3. Adımlar: ön kontrol, imza, indirme, yedek, kurulum (`ops/deploy-control-api.sh`), panelin açılması, son kontrol.
4. Kurulum betiği durursa, panel açılmazsa, nginx ya da önceden çalışan bir site bozulursa **önceki sürüm geri kurulur**.
   Veritabanının yapısı değişmişse kurulum başında alınan yedek geri konur; bozuk olan `cloudpanel_control_failed` adıyla
   bir sonraki geri dönüşe kadar saklanır. İmza ya da indirme hatasında sunucuda hiçbir şey değişmez.
5. Sürüm notunda `"reboot": true` varsa pencere önceden uyarır, kurulumdan sonra "yeniden başlatma gerekli" işareti
   çıkar. Sunucu kendiliğinden yeniden başlatılmaz.

Önceki sürümün kopyası `/var/lib/katman-panel/installed.tar.gz`; her başarılı kurulumun sonunda yazılır.

## Kaynak adresi

Varsayılan: GitHub Releases (`codebool-panel`). Başka yere taşımak için `/etc/cloudpanel-control/update-source` dosyasına
`https://…/` yazılır (o adreste `release.json`, `release.json.sig` ve paket bulunmalı). Güven adresten değil imzadan gelir.

Sürüm çıkarma yayıncının işidir; paketler yalnız onun anahtarıyla imzalanır.
