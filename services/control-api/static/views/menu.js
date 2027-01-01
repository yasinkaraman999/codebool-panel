/* Codebool · merkezi satır menüsü (⋮).
 *
 * Panelin her yerindeki satır/kart işlem menüsü bu tek bileşenden gelir;
 * sayfalar kendi menüsünü çizmez. DOM API ile kurulur (innerHTML yok),
 * body'ye tek bir örnek eklenir ve viewport'a sabitlenir; böylece tablo
 * kapsayıcısının overflow'u menüyü kesmez.
 *
 *   KatmanMenu.trigger(label)            → tetik butonunun HTML'i (string)
 *   KatmanMenu.bind(root, sel, itemsFn)  → sel ile eşleşen butonlara bağlar;
 *                                          itemsFn(btn) öğe dizisi döner
 *   KatmanMenu.open(btn, items)          → elle açma
 *   KatmanMenu.close()
 *
 * Öğe: {label, hint?, danger?, disabled?, onSelect()} veya {separator:true}
 * ya da {heading:'Başlık'}.
 */
(function () {
  'use strict';

  var menu = null, anchor = null;

  function esc(value) {
    return String(value === null || value === undefined ? '' : value)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function trigger(label, extraAttrs) {
    return '<button type="button" class="km-trigger" aria-haspopup="menu" aria-expanded="false" aria-label="' +
      esc(label || t('İşlemler')) + '" title="' + esc(t('İşlemler')) + '"' + (extraAttrs || '') + '>' +
      '<span class="km-dots" aria-hidden="true"><i></i><i></i><i></i></span></button>';
  }

  function items() { return menu ? Array.prototype.slice.call(menu.querySelectorAll('.km-item:not([disabled])')) : []; }

  function close(focusBack) {
    if (!menu) return;
    menu.remove(); menu = null;
    document.removeEventListener('pointerdown', onOutside, true);
    document.removeEventListener('keydown', onKey, true);
    document.removeEventListener('scroll', onScroll, true);
    window.removeEventListener('resize', onScroll);
    var b = anchor; anchor = null;
    if (b) {
      b.setAttribute('aria-expanded', 'false');
      b.classList.remove('km-open');
      if (focusBack && document.contains(b)) b.focus();
    }
  }

  function onOutside(e) {
    if (menu && !menu.contains(e.target) && !(anchor && anchor.contains(e.target))) close(false);
  }

  function onScroll(e) {
    if (menu && e && e.target && menu.contains(e.target)) return;
    close(false);
  }

  function onKey(e) {
    if (!menu) return;
    if (e.key === 'Escape') { e.preventDefault(); close(true); return; }
    if (e.key === 'Tab') { close(false); return; }
    var list = items(); if (!list.length) return;
    var i = list.indexOf(document.activeElement);
    if (e.key === 'ArrowDown') { e.preventDefault(); list[(i + 1) % list.length].focus(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); list[(i - 1 + list.length) % list.length].focus(); }
    else if (e.key === 'Home') { e.preventDefault(); list[0].focus(); }
    else if (e.key === 'End') { e.preventDefault(); list[list.length - 1].focus(); }
  }

  function place(btn) {
    var r = btn.getBoundingClientRect();
    var w = menu.offsetWidth, h = menu.offsetHeight, gap = 6;
    var left = Math.max(8, Math.min(window.innerWidth - w - 8, r.right - w));
    var below = r.bottom + gap + h <= window.innerHeight - 8;
    var top = below ? r.bottom + gap : Math.max(8, r.top - gap - h);
    menu.style.left = Math.round(left) + 'px';
    menu.style.top = Math.round(top) + 'px';
    menu.classList.toggle('km-up', !below);
  }

  function open(btn, list) {
    var same = anchor === btn;
    close(false);
    if (same) return;
    list = (list || []).filter(Boolean);
    if (!list.length) return;
    menu = document.createElement('div');
    menu.className = 'km-menu';
    menu.setAttribute('role', 'menu');
    var label = btn.getAttribute('aria-label');
    if (label) menu.setAttribute('aria-label', label);
    list.forEach(function (it) {
      if (it.separator) { var hr = document.createElement('div'); hr.className = 'km-sep'; hr.setAttribute('role', 'separator'); menu.appendChild(hr); return; }
      if (it.heading) { var h = document.createElement('div'); h.className = 'km-head'; h.textContent = it.heading; menu.appendChild(h); return; }
      var b = document.createElement('button');
      b.type = 'button';
      b.className = 'km-item' + (it.danger ? ' km-danger' : '');
      b.setAttribute('role', 'menuitem');
      if (it.disabled) { b.disabled = true; if (it.disabledReason) b.title = it.disabledReason; }
      var text = document.createElement('span'); text.className = 'km-label'; text.textContent = it.label; b.appendChild(text);
      if (it.hint) { var s = document.createElement('span'); s.className = 'km-hint'; s.textContent = it.hint; b.appendChild(s); }
      b.addEventListener('click', function (e) {
        e.preventDefault(); e.stopPropagation();
        close(false);
        if (typeof it.onSelect === 'function') it.onSelect();
      });
      menu.appendChild(b);
    });
    document.body.appendChild(menu);
    anchor = btn;
    btn.setAttribute('aria-expanded', 'true');
    btn.classList.add('km-open');
    place(btn);
    document.addEventListener('pointerdown', onOutside, true);
    document.addEventListener('keydown', onKey, true);
    document.addEventListener('scroll', onScroll, true);
    window.addEventListener('resize', onScroll);
    var first = items()[0]; if (first) first.focus({ preventScroll: true });
  }

  function bind(root, selector, itemsFn) {
    (root || document).querySelectorAll(selector).forEach(function (btn) {
      btn.onclick = function (e) { e.preventDefault(); e.stopPropagation(); open(btn, itemsFn(btn)); };
    });
  }

  window.KatmanMenu = { trigger: trigger, open: open, close: close, bind: bind };
})();
