/* Katman · Sunucu › Docker sayfası (docker-admin.js). Müşterinin uygulamaları
 * aboneliğin Docker sekmesindedir (docker-apps.js). */
window.KatmanPages.register('docker', { key: 'docker', label: N_('Docker'), render: function (element) { return window.KatmanDockerAdmin.render(element); } });
