(function () {
  'use strict';

  var payloadEl = document.getElementById('payload');
  var gate = document.getElementById('gate');
  var form = document.getElementById('gateForm');
  var pwInput = document.getElementById('gatePw1');
  var btn = document.getElementById('gateBtn');
  var errBox = document.getElementById('gateErr');

  var meta = null;
  var busy = false;

  function b64ToBytes(s) {
    var bin = atob(s);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function showError(msg) {
    if (errBox) errBox.textContent = msg;
  }

  function setBusy(on) {
    busy = !!on;
    if (!btn) return;
    btn.disabled = busy;
    btn.textContent = busy ? 'بفتح…' : 'افتح الموقع';
  }

  // ركّب الموقع المفكوك: الإعدادات، ثم الصفحة، ثم كود الموقع نفسه
  function mount(site) {
    var cfg = document.createElement('script');
    cfg.id = 'site-config';
    cfg.textContent = site.config;
    document.head.appendChild(cfg);

    document.body.insertAdjacentHTML('beforeend', site.html);

    var app = document.createElement('script');
    app.textContent = site.app;
    document.body.appendChild(app);

    if (gate && gate.parentNode) gate.parentNode.removeChild(gate);
    document.body.classList.remove('gate-locked');
    window.scrollTo(0, 0);
  }

  function openSite(password) {
    setBusy(true);
    showError('');

    var enc = new TextEncoder();
    var subtle = window.crypto && window.crypto.subtle;

    subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey'])
      .then(function (base) {
        return subtle.deriveKey(
          { name: 'PBKDF2', salt: b64ToBytes(meta.salt), iterations: meta.iter, hash: 'SHA-256' },
          base,
          { name: 'AES-GCM', length: 256 },
          false,
          ['decrypt']
        );
      })
      .then(function (key) {
        return subtle.decrypt({ name: 'AES-GCM', iv: b64ToBytes(meta.iv) }, key, b64ToBytes(meta.ct));
      })
      .then(function (plain) {
        var site = JSON.parse(new TextDecoder().decode(plain));
        mount(site);
      })
      .catch(function () {
        setBusy(false);
        showError('كلمة السر غلط. جرّب تاني.');
        if (pwInput) {
          pwInput.value = '';
          try { pwInput.focus(); } catch (e) {}
        }
      });
  }

  try {
    meta = JSON.parse(payloadEl.textContent);
  } catch (e) {
    meta = null;
  }

  if (!meta || !window.crypto || !window.crypto.subtle || !window.TextDecoder) {
    showError('المتصفح ده مش بيدعم فتح الموقع. جرّب متصفح أحدث، أو افتحه من لينك https.');
    if (btn) btn.disabled = true;
    return;
  }

  if (form) {
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      if (busy) return;
      var value = pwInput ? pwInput.value : '';
      if (!value) {
        showError('اكتب كلمة السر الأول.');
        return;
      }
      openSite(value);
    });
  }

  if (pwInput) {
    try { pwInput.focus(); } catch (e) {}
  }
})();
