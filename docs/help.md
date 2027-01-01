# Soru işareti yardımları

Kod: `services/control-api/static/views/help.js` (`window.KatmanHelp`). `app.js`'den önce yüklenir.

- Metinler `TOPICS` içinde: `title`, isteğe bağlı `flow` (oklu şema), `text`, `steps`, `warn`. Hepsi `N_()` ile yazılır, İngilizcesi `i18n/en.js`'te.
- Üst çubuktaki `?` (`@page`) açık sayfaya, abonelik sekmesine ya da alan adı aracına göre konu seçer: `page.<sayfa>`, `sub.<sekme>`, `dom.<araç>`; ortak olanlar `PAGES`, `SUB`, `DOM` eşlemelerinde.
- Form alanı: etiketi `FIELDS` listesine ekleyin; `uiField` simgeyi kendisi koyar. Tek bir yerde gerekiyorsa `uiField(..., ..., ..., 'konu')`.
- Başka yer: `KatmanHelp.button('konu')`.

Test: `tests/test_help_static.py`.
