import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1] / 'services' / 'control-api'


class UpdatesPageStaticTest(unittest.TestCase):
    def setUp(self):
        self.js = (ROOT / 'static/views/updates.js').read_text(encoding='utf-8')

    def test_page_registers_and_calls_the_api(self):
        for needle in ("register('updates'", "'/system/updates'", '/system/updates/refresh', "'POST'",
                       'Paket listesini yenile', 'Tüm paketler güncel', 'fresh=1', 'is-busy',
                       'Güncellemeler sunucuda ayrı bir işlem olarak çalışır',
                       'görünen sonuç eski olabilir', 'Otomatik güncellemeler kapalı',
                       'Docker imajları', 'Bekleyen paketler', 'Güvenlik durumu', 'Bileşenler'):
            self.assertIn(needle, self.js)

    def test_no_unescaped_patterns(self):
        for banned in ('style="', 'window.prompt', 'innerHTML +=', 'eval(', 'document.write'):
            self.assertNotIn(banned, self.js)
        # every server-provided field that is interpolated goes through esc()
        for field in ('c.label', 'c.installed', 'c.candidate', 'p.name', 'p.origin', 'p.installed',
                      'c.detail', 'c.status', 'im.repository', 'os.pretty_name', 'note.stderr_tail'):
            for line in self.js.splitlines():
                if field in line and "'" in line and ('<' in line or '>' in line):
                    self.assertIn('esc(', line, line)

    def test_actions_card_has_the_four_buttons_with_explanations(self):
        for needle in ('İşlemler', 'İşletim sistemini güncelle', 'Güvenlik güncellemelerini uygula',
                       "CloudPanel\\'i güncelle", 'Sunucuyu yeniden başlat',
                       'data-su-apply="', 'data-su-reboot', 'data-su-reboot-cancel', 'İptal et',
                       'Siteler birkaç saniye kesintiye uğrayabilir', 'Sunucu ~1-2 dk erişilemez',
                       'apt dist-upgrade'):
            self.assertIn(needle, self.js)
        for kind in ('os', 'security', 'cloudpanel', 'reboot'):
            self.assertRegex(self.js, r'\b' + kind + r': \{\s*title:')
        # the reboot button is highlighted (primary + attention card) when a reboot is needed
        self.assertIn("rebootNeeded() ? 'primary' : 'quiet'", self.js)
        self.assertIn('su-attn', self.js)

    def test_every_action_needs_the_hostname_typed_before_the_request(self):
        for needle in ('Onaylamak için sunucu adını yazın', "input.value.trim() !== host",
                       "'/system/updates/apply', 'POST', { action: kind, confirm: input.value.trim() }",
                       "'/system/updates/reboot', 'POST', { confirm: input.value.trim() }",
                       "'/system/updates/reboot', 'POST', { cancel: true }", 'uiOpenModal', 'uiFormError'):
            self.assertIn(needle, self.js)
        # the request is only sent after the comparison
        apply_body = self.js.split('function openApply', 1)[1].split('function openReboot', 1)[0]
        self.assertLess(apply_body.index('input.value.trim() !== host'), apply_body.index("api('/system/updates/apply'"))
        reboot_body = self.js.split('function openReboot', 1)[1].split('function startCountdown', 1)[0]
        self.assertLess(reboot_body.index('input.value.trim() !== host'), reboot_body.index("api('/system/updates/reboot'"))
        # buttons are disabled without a hostname / while a job runs
        self.assertIn('opsLocked() || !d.hostname', self.js)
        self.assertIn('if (!meta || !host || opsLocked()) return;', self.js)

    def test_progress_panel_polls_tolerates_downtime_and_resumes(self):
        for needle in ("'/system/updates/jobs/' + encodeURIComponent(id)", "'/system/updates/jobs/latest'",
                       'POLL_MS = 2000', 'Math.pow(1.6, state.pollFails)', 'POLL_MAX_MS',
                       'Panel geçici olarak yanıt vermiyor, işlem sunucuda sürüyor…',
                       'data-su-log', 'su-log', 'scrollTop = pre.scrollHeight', 'resumeLatest',
                       "d.job.state === 'running'", 'load(false).then(resumeLatest)',
                       'Sunucu yeniden başlatılıyor…', 'sawDown', 'waitBack', 'cancelReboot',
                       'stopPoll(); stopRebootTimer();'):
            self.assertIn(needle, self.js)
        # a failed poll never stops polling
        catch = self.js.split('}).catch(function () {\n          if (state.destroyed) return;', 1)[1].split('}, delay);', 1)[0]
        self.assertIn('pollJob(id)', catch)
        self.assertNotIn('stopPoll()', catch)
        for label in ('Bekliyor', 'Sürüyor', 'Tamam', 'Başarısız', 'Atlandı'):
            self.assertIn(label, self.js)

    def test_result_summary_shows_the_agreed_fields(self):
        for needle in ('Güncellenen paket', 'WAF modülü', 'Yeniden derlendi', 'Yeniden başlatılan servisler',
                       'Yeniden başlatma', 'Yerel HTTPS yanıtı', 'sum.sites', 'sum.upgraded_count',
                       'sum.waf_rebuilt', 'sum.services_restarted', 'sum.reboot_required', 'sum.attention'):
            self.assertIn(needle, self.js)

    def test_job_and_host_data_is_always_escaped(self):
        for field in ('st.name', 'st.detail', 'st.state', 'meta.title', 'job.action', 'state.log', 'a.title',
                      'a.desc', 'a.impact', 'sum.nginx_before', 'sum.nginx_after',
                      'sum.services_restarted.join', 'hostName()', 'meta.detail'):
            for line in self.js.splitlines():
                if field in line and '<' in line and "'" in line and 'function ' not in line:
                    self.assertIn('esc(', line, line)
        self.assertNotIn('.innerHTML = ' + 'state.log', self.js)
        self.assertNotIn('innerHTML +=', self.js)

    def test_menu_and_placeholder(self):
        app = (ROOT / 'static/app.js').read_text(encoding='utf-8')
        self.assertIn("{key:'updates',label:'Güvenlik ve Güncellemeler',roles:['superadmin']}", app)
        self.assertNotIn("updates:{title:'Güncellemeler'", app)
        server = app.split("{id:'server'", 1)[1]
        self.assertLess(server.index("key:'health'"), server.index("key:'updates'"))

    def test_css_block_is_prefixed(self):
        css = (ROOT / 'static/views.css').read_text(encoding='utf-8')
        block = css.split('/* === updates', 1)[1].split('/* === end updates === */', 1)[0]
        for selector in [line.split('{', 1)[0] for line in block.splitlines() if '{' in line]:
            for part in selector.split(','):
                self.assertIn('su-', part, part)


if __name__ == '__main__':
    unittest.main()
