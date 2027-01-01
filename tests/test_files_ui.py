"""Static contract for the standalone file-manager view.

There is no DOM harness in this tree (same limitation as the other UI tests), so
the source is asserted as text. `node --check` runs the real parser when Node is
available. The security-relevant invariant is that no server string can reach
`innerHTML`; every text node goes through `textContent`/`createTextNode`.
"""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

VIEW = Path(__file__).parents[1] / 'services' / 'control-api' / 'static' / 'views' / 'files.js'


@pytest.fixture(scope='module')
def js():
    return VIEW.read_text()


def test_view_is_present_and_syntax_valid(js):
    assert VIEW.is_file() and len(js) > 5000
    node = shutil.which('node')
    if not node:
        pytest.skip('node is not installed; parser check skipped')
    result = subprocess.run([node, '--check', str(VIEW)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_registers_for_domain_tabs_and_global_views(js):
    assert "window.KatmanDomainTabs.register(TAB" in js
    assert "window.KatmanViews.files = mount" in js
    assert "window.KatmanFilesView = { mount: mount" in js


def test_uses_only_the_documented_file_routes(js):
    for suffix in ('', '/content', '/download', '/upload', '/mkdir', '/rename',
                   '/delete', '/archive', '/chmod', '/touch', '/dirsize',
                   '/copy', '/move', '/search', '/trash', '/extract'):
        assert "'" + suffix + "'" in js or "'/' + action" in js, suffix
    assert "'/domains/' + encodeURIComponent(domainId) + '/files' + suffix" in js


def test_never_writes_server_data_through_inner_html(js):
    assert 'innerHTML' not in js
    assert 'outerHTML' not in js
    assert 'insertAdjacentHTML' not in js
    assert 'document.write' not in js
    assert 'eval(' not in js
    assert 'new Function' not in js
    assert 'textContent' in js
    assert 'createTextNode' in js
    assert 'createElementNS' in js  # icons are DOM-built, never markup strings


def test_no_inline_event_attributes(js):
    assert not re.search(r'\son(?:click|change|submit|load|error|input|drop|drag[a-z]+|key[a-z]+)\s*=\s*["\']', js)
    assert 'addEventListener' in js


def test_csrf_header_is_sent_for_mutations(js):
    assert "cookieValue('control_csrf')" in js
    assert "'X-CSRF-Token'" in js
    assert "credentials: 'same-origin'" in js
    assert "xhr.withCredentials = true" in js


def test_upload_overlay_floating_progress_and_caps(js):
    assert "'dragenter'" in js and "'dragover'" in js and "'drop'" in js
    assert 'Bırakın, yüklensin' in js
    assert 'fm-dropover' in js and 'fm-uploads' in js
    assert 'xhr.upload.onprogress' in js
    assert 'new FormData()' in js
    assert "form.append('file', file, file.name)" in js
    assert 'max_upload_file' in js
    assert 'multiple: true' in js
    assert 'webkitdirectory' in js and 'webkitGetAsEntry' in js
    # the big permanent drop box is gone
    assert 'files-drop' not in js


def test_pathbar_search_footer_and_disk_line(js):
    assert 'fm-pathbar' in js and "'aria-label': TEXT.pathLabel" in js
    assert "event.key === 'Enter'" in js and "event.key === 'Escape'" in js
    assert "TEXT.root" in js and "'Kök'" in js
    assert "Alt dizinleri dahil et" in js and "Dosya ara" in js
    assert "path: this.path" in js  # recursive search is scoped to the folder
    assert 'Toplam' in js and 'dizin' in js
    assert "role: 'progressbar'" in js and 'aria-valuenow' in js
    assert "TEXT.disk + ': '" in js
    assert 'PAGE_SIZES = [50, 100, 200]' in js
    assert 'formatMode' in js and 'formatSize' in js


def test_notices_live_in_an_info_popover(js):
    assert 'yalnız dosyaları değiştirme yetkisi olanlar açabilir' in js
    assert 'Yüklenemeyen türler' in js                     # only when the server names some
    assert 'fm-pop' in js and 'toggleInfo' in js


def test_read_only_banner_covers_plan_and_container(js):
    assert 'Salt okunur' in js
    assert 'readOnlyPlan' in js and 'readOnlyContainer' in js
    assert "'fm-droppable', !inactive" in js
    assert 'disabled: ro || this.busy' in js


def test_inline_editor_is_monospace_and_saves_without_asking_again(js):
    assert 'files-editor' in js
    assert 'confirmSave' not in js
    assert "method: 'PUT'" in js
    assert 'mtime: Number(data.mtime)' in js
    assert 'TEXT.conflict' in js
    assert 'spellcheck' in js
    assert 'BINARY_EXT' in js  # binary files download instead of opening


def test_delete_goes_to_trash_with_one_confirmation(js):
    assert 'Çöp kutusuna taşınacak' in js
    assert 'trash: true' in js
    assert "recursive: rows[i].type === 'dir'" in js
    assert 'confirm: rows[i].name' in js


def test_chmod_is_superadmin_only_in_the_view(js):
    assert "this.ctx.role === 'superadmin'" in js
    assert 'MODES' in js and "'0755'" not in js
    assert 'parseInt(select.value, 8)' in js


def test_archive_downloads_a_blob(js):
    assert "method: 'POST'" in js
    assert 'response.blob()' in js
    assert 'URL.createObjectURL(blob)' in js
    assert 'download: name' in js
    assert 'URL.revokeObjectURL(url)' in js


def test_clipboard_copy_cut_paste_with_conflict_choice(js):
    for text in ('Kopyala', 'Kes', 'Yapıştır', 'Panoyu temizle', 'Üzerine yaz', 'Atla'):
        assert text in js, text
    assert "clip.mode === 'cut' ? 'move' : 'copy'" in js
    assert 'keep_both' in js and 'overwrite: overwrite' in js
    assert 'detail.name' in js
    assert 'pasteOtherArea' in js


def test_toolbar_menus_use_the_central_menu_and_view_toggle(js):
    assert 'window.KatmanMenu' in js and 'KatmanMenu.open(anchor, items)' in js
    for text in ('Dosya yükle', 'Klasör yükle', 'Yeni klasör', 'Yeni boş dosya',
                 'Arşivden çıkar', 'Sıkıştır', 'Çöp kutusu'):
        assert text in js, text
    assert 'Liste görünümü' in js and 'Izgara görünümü' in js
    assert "'fm-view'" in js
    assert "'km-trigger" in js


def test_table_columns_sorting_and_folder_size(js):
    for text in ('Dosya adı', 'İzin', 'Boyut', 'Değiştirme zamanı', 'İşlem', 'Hesapla'):
        assert text in js, text
    assert "aria-sort" in js and 'toggleSort' in js
    assert "'/dirsize'" in js
    assert "d.getFullYear() + '-'" in js  # YYYY-MM-DD HH:MM:SS


def test_keyboard_shortcuts_ignore_form_fields(js):
    assert "tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT'" in js
    assert "lower === 'a'" in js and "key === 'Delete'" in js
    assert "key === 'Backspace'" in js and "key === 'Enter'" in js
    assert "lower === 'c' || lower === 'x'" in js and "lower === 'v'" in js


def test_keyboard_and_dialog_accessibility(js):
    assert "role: 'dialog'" in js
    assert "'aria-modal': 'true'" in js
    assert "event.key === 'Escape'" in js
    assert "role: 'status'" in js
    assert "role: 'alert'" in js


def test_turkish_copy_is_complete(js):
    for phrase in ('Dosya yöneticisi', 'Yeni klasör', 'Dosya yükle', 'Yeniden adlandır',
                   'İzinler', 'Salt okunur', 'Yükleme tamamlandı.', 'Dosya kaydedildi.'):
        assert phrase in js, phrase


def test_download_link_is_encoded_and_not_built_from_html(js):
    assert "endpoint(this.domainId, '/download'" in js
    assert 'encodeURIComponent' in js
    assert 'download: row.name' in js


def test_chunked_upload_has_hash_progress_resume_and_overwrite(js):
    assert "'/upload/init'" in js
    assert "'/chunk'" in js and "'/complete'" in js
    assert 'function sha256()' in js and 'sha256File' in js
    assert 'crypto.subtle' not in js  # whole-file digest would buffer large files
    assert 'sessionStorage' in js
    assert 'readSession' in js and 'writeSession' in js
    assert 'chunk_size' in js and 'received' in js
    assert 'TEXT.chunkFailed' in js
    assert "overwrite ? 'true' : ''" in js


def run_node(script):
    node = shutil.which('node')
    if not node:
        pytest.skip('node is not installed')
    result = subprocess.run([node, '-e', script], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def test_upload_into_a_folder_targets_that_folder(js):
    """The target was `config/` for a file dropped into config, which the API refuses."""
    line = re.search(r'^  function joinPath\(.*$', js, re.M).group(0)
    out = run_node(line + "console.log(JSON.stringify([joinPath('config',''),joinPath('','a'),"
                          "joinPath('config','a'),joinPath('','')]))")
    assert out == '["config","a","config/a",""]'


def test_a_result_message_survives_the_reload_after_it(js):
    code = js[js.index('  FilesView.prototype.setStatus = '):js.index('  /* -- data ---')] \
        + js[js.index('  FilesView.prototype.refresh = '):js.index('  FilesView.prototype.resetSearch')]
    out = run_node("""
      const window = {setTimeout: () => 0, clearTimeout() {}}; function FilesView() { this.status = {textContent: ''}; }
      """ + code + """
      FilesView.prototype.load = async function () { this.setStatus('bekle', true); await 0; this.setStatus(''); };
      (async () => { const v = new FilesView(), seen = [];
        v.setStatus('kaydedildi'); await v.refresh(); seen.push(v.status.textContent);
        v.setStatus('bekle', true); await v.refresh(); seen.push(v.status.textContent);
        console.log(JSON.stringify(seen)); })();""")
    assert out == '["kaydedildi",""]'


def test_docker_folder_is_the_root_of_its_own_view(js):
    code = js[js.index("  function inside(path"):js.index('  FilesView.prototype.load = ')] \
        + js[js.index('  FilesView.prototype.navigate = '):js.index('  };', js.index('  FilesView.prototype.navigate = ')) + 5]
    line = re.search(r'^  function joinPath\(.*$', js, re.M).group(0)
    out = run_node('function FilesView() {}' + line + code + '''
      const v = new FilesView(), went = []; v.load = p => went.push(p); v.area = 'storage';
      v.folder = 'docker/app'; v.navigate('/data/x'); v.navigate('/');
      const seen = [v.shown('docker/app'), v.shown('docker/app/data'), v.shown('docker/app-2')];
      v.folder = ''; v.navigate('/docker');
      console.log(JSON.stringify([went, seen, v.shown('a')]));''')
    assert out == '[["docker/app/data/x","docker/app","docker"],["","data","docker/app-2"],"a"]'


def test_upload_hash_is_real_sha256_however_the_data_is_split(js):
    source = js[js.index('  function sha256() {'):js.index('  async function sha256File')]
    run_node(source + """
      const crypto = require('crypto');
      for (const size of [0, 1, 55, 56, 63, 64, 65, 119, 120, 1000, 300000]) {
        for (const step of [1, 7, 64, 100, 4096, 300000]) {
          if (size / step > 20000) continue;
          const data = crypto.randomBytes(size), hash = sha256();
          for (let at = 0; at < size; at += step) hash.update(new Uint8Array(data.subarray(at, at + step)));
          if (hash.digest() !== crypto.createHash('sha256').update(data).digest('hex')) throw Error(size + '/' + step);
        }
      }""")


def test_trash_view_has_restore_and_typed_purge(js):
    assert "'/trash'" in js
    assert 'renderTrash' in js
    assert 'openPurgeTrash' in js
    assert 'submit.disabled = typed.value !== item.id' in js
    assert "method: 'DELETE'" in js
    assert 'TEXT.restore' in js and 'TEXT.purgeWarning' in js


def test_extract_dialog_posts_archive_options(js):
    assert "'/extract'" in js
    assert 'openExtract' in js
    assert 'overwrite: overwrite.checked' in js
    assert 'delete_archive: removeArchive.checked' in js
    assert 'TEXT.extractOverwrite' in js


def test_view_css_block_is_prefixed_and_marked():
    css = (VIEW.parents[1] / 'views.css').read_text()
    start = css.index('/* === fm:')
    end = css.index('/* === end fm === */')
    block = css[start:end]
    assert '.fm-pathbar' in block and '.fm-uploads' in block and '.fm-dropover' in block
    for selector in re.findall(r'(?m)^([.@:\[][^{]*)\{', block):
        assert selector.lstrip().startswith(('.fm', '@media', 'html[data-theme="dark"] .fm')), selector
