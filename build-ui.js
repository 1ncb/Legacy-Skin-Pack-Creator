// Build-DLC UI for the skin-pack editor page. Expects the editor's scripts (#core, #ui)
// to already be loaded (parsePck, writePck, parseLoc, writeLoc, getProp, setProp, download, ...).
(function () {
'use strict';

const $ = (id) => document.getElementById(id);
const msg = (t, err) => { const e = $('msg'); e.textContent = t; e.className = err ? 'err' : ''; };

// ---------------------------------------------------------------- version state (localStorage)
function loadState() {
  try { return JSON.parse(localStorage.getItem('skinpack_state') || '{}') || {}; }
  catch (e) { return {}; }
}
function saveState(s) {
  try { localStorage.setItem('skinpack_state', JSON.stringify(s)); } catch (e) { /* private mode */ }
}
function bumpVersion(label) {
  const s = loadState();
  const slots = s.slots || (s.slots = {});
  const entry = slots[label] || (slots[label] = {});
  const n = (entry.builds || 0) + 1;
  const version = String(1 + Math.floor(n / 100)).padStart(2, '0') + '.' + String(n % 100).padStart(2, '0');
  return { version, n };
}

// ---------------------------------------------------------------- worker (built from the core scripts)
// Single-file build: the core scripts are inline <script> tags, so the worker source comes
// straight from their textContent (keeps the page fully offline, even from file://).
// Multi-file build (GitHub Pages): the same sources live in external files and are fetched
// instead; on file:// pages fetch() is blocked, so onBuild falls back to the main thread.
let worker = null;
async function getWorker() {
  if (worker) return worker;
  const ids = ['builder-keys', 'builder-crypto', 'builder-pfs', 'builder-pkg', 'builder-worker'];
  let parts = ids.map(id => {
    const el = document.getElementById(id);
    return el && el.textContent ? el.textContent : null;
  });
  if (parts.some(p => !p)) {
    const files = ['keys.js', 'crypto.js', 'pfs.js', 'pkg.js', 'worker.js'];
    parts = await Promise.all(files.map(f => fetch(f).then(r => {
      if (!r.ok) throw new Error('fetch failed: ' + f);
      return r.text();
    })));
  }
  const blob = new Blob([parts.join('\n;\n')], { type: 'application/javascript' });
  worker = new Worker(URL.createObjectURL(blob));
  return worker;
}

// ---------------------------------------------------------------- UI
function ensureBuildBox() {
  if ($('buildBox')) return;
  const box = document.createElement('div');
  box.className = 'box';
  box.id = 'buildBox';
  box.innerHTML = `
  <h2 style="font-size:16px;margin:0 0 8px">Build DLC (.pkg) for PS4</h2>
  <div id="buildInfo" class="small"></div>
  <label>DLC title shown on the PS4 (max 127 bytes)</label>
  <input id="dlcTitle" type="text" maxlength="127">
  <label>Version (updates of the same pack ID must bump this)</label>
  <input id="dlcVersion" type="text" placeholder="01.00">
  <label>DLC icon (optional 512x512 PNG, else a plain placeholder)</label>
  <label class="btn" style="margin:0">Choose icon PNG<input id="dlcIcon" type="file" accept="image/png" style="display:none"></label>
  <div id="iconPreviewBox"><img id="dlcIconPreview" alt="icon preview"><span id="dlcIconNote" class="small"></span></div>
  <label style="display:flex;gap:8px;align-items:center;margin:8px 0 0"><input id="dlcCover" type="checkbox" checked>
  <span>Ship in-game cover (DLCImages PNG + patched PS4ProductCodes.bin - CUSA00265 only)</span></label>
  <details style="margin:8px 0">
    <summary class="small">Advanced (title ID / content ID prefix)</summary>
    <label>Title ID</label>
    <input id="dlcTitleId" type="text" value="CUSA00265">
    <label>Content ID prefix (19 chars, region/game specific)</label>
    <input id="dlcPrefix" type="text" value="EP4433-CUSA00265_00">
  </details>
  <div class="row" style="margin-top:10px">
    <button id="buildBtn" class="main">Build .pkg</button>
  </div>
  <div id="buildLog" class="small" style="white-space:pre-wrap;margin:8px 0 0;color:var(--mute)"></div>
  <div id="buildResult" style="margin-top:8px"></div>
  <p class="small" style="margin:8px 0 0">The build runs entirely on this device (no network).
  A different pack ID installs as a new DLC next to existing ones; the same pack ID updates them.
  Avoid pack IDs below 9000 - they may clash with official packs ("Randomise IDs" picks a safe one).</p>`;
  // insert before the editor skins box' parent (after the editor element)
  const editor = $('editor');
  editor.parentNode.insertBefore(box, editor.nextSibling);
  $('buildBtn').onclick = onBuild;
  $('dlcIcon').onchange = onIconPicked;
  $('dlcVersion').oninput = () => { /* manual override marker */ };
}

function currentPackId() {
  // mirror the save handler: the field is the source of truth when editable
  const v = $('packId').value.trim();
  return /^\d+$/.test(v) && v.length <= 14 ? v : null;
}

// ---------------------------------------------------------------- in-game cover support
// The game looks covers up as Orbis/DLCImages/<imgCode>_360x360.png with imgCode taken from
// the pack's PS4ProductCodes.bin record (matched by the numeric pack ID). Custom packs have
// no record, so we append one per pack built on this device and ship the patched table plus
// the cover PNG inside the DLC PKG (the add-on union layer overrides the game's app0 copy).
// The embedded table is from CUSA00265, so the feature is gated to that game - other title
// IDs keep their own table untouched.
function coverSupportedGame() {
  return $('dlcPrefix').value.trim() === 'EP4433-CUSA00265_00'
    && $('dlcTitleId').value.trim().toUpperCase() === 'CUSA00265';
}
function coverWanted() { return $('dlcCover').checked && coverSupportedGame(); }

async function makeCoverPng(iconBytes) {
  // the game's own covers are 360x360 PNGs; contain-fit the picked icon the same way
  const url = URL.createObjectURL(new Blob([iconBytes], { type: 'image/png' }));
  try {
    const img = await new Promise((res, rej) => {
      const i = new Image(); i.onload = () => res(i); i.onerror = () => rej(new Error('decode failed')); i.src = url;
    });
    const c = document.createElement('canvas'); c.width = 360; c.height = 360;
    const ctx = c.getContext('2d');
    const scale = Math.min(360 / img.width, 360 / img.height);
    const w = Math.max(1, Math.round(img.width * scale)), h = Math.max(1, Math.round(img.height * scale));
    ctx.drawImage(img, (360 - w) / 2, (360 - h) / 2, w, h);
    const blob = await new Promise(res => c.toBlob(res, 'image/png'));
    return new Uint8Array(await blob.arrayBuffer());
  } finally { URL.revokeObjectURL(url); }
}

function collectPackRecords(currentPid, title) {
  // one record per pack ever built on this device (so several custom-pack PKGs keep their
  // covers even though each PKG overrides the shared PS4ProductCodes.bin), current pack last
  const s = loadState();
  const recs = [], seen = new Set([String(currentPid)]);
  for (const label of Object.keys(s.slots || {})) {
    const e = s.slots[label] || {};
    const pid = e.packid != null ? String(e.packid) : (label.slice(0, 2) === 'CS' ? label.slice(2).replace(/^0+(?=\d)/, '') : null);
    if (!pid || !/^\d+$/.test(pid) || seen.has(pid) || Number(pid) > 4294967295) continue;
    seen.add(pid);
    recs.push({ packId: pid, name: e.name || ('Custom Skin Pack ' + pid) });
  }
  recs.push({ packId: String(currentPid), name: title });
  return recs;
}

function serializeCurrentPck() {
  // exactly what the Save button does, minus the download
  if (!outer) throw new Error('No skin pack loaded.');
  if (!$('packId').disabled && !/^\d+$/.test($('packId').value.trim())) throw new Error('Pack ID must be a whole number.');
  const fixed = inner.files.filter(isSkin).filter(fixAnim).length;
  if (outer) {
    const sk = outer.files.find(f => f.name === 'Skins.pck');
    sk.data = writePck(inner);
    if (loc) {
      const nm = $('packName').value.trim();
      if (nm && (isNew || nm !== locName0)) {
        locSetName(loc, nm);
        const lf = outer.files.find(f => f.name === 'localisation.loc');
        lf.data = writeLoc(loc);
      }
    }
    for (const f of outer.files) {
      if (getProp(f, 'PACKID') != null && !$('packId').disabled) setProp(f, 'PACKID', $('packId').value.trim());
    }
    return { bytes: writePck(outer), fixed };
  }
  return { bytes: writePck(inner), fixed };
}

async function onBuild() {
  const log = (t) => { $('buildLog').textContent += t + '\n'; };
  $('buildLog').textContent = '';
  $('buildResult').textContent = '';
  try {
    ensureWorkerDeps();
    const packId = currentPackId();
    if (packId == null) {
      msg('This pck has no usable numeric PACKID. Open it in the editor (or press "Randomise IDs") first.', true);
      return;
    }
    const prefix = $('dlcPrefix').value.trim();
    const titleId = $('dlcTitleId').value.trim().toUpperCase();
    if (prefix.length !== 19) { msg('The content ID prefix must be 19 characters, like EP4433-CUSA00265_00.', true); return; }
    const label = 'CS' + packId.padStart(14, '0');
    const contentId = prefix + '-' + label;
    if (contentId.length !== 36) { msg('Internal error: content ID length != 36.', true); return; }
    const title = $('dlcTitle').value.trim() || fname.replace(/\.pck$/i, '');
    if (new TextEncoder().encode(title).length > 127) { msg('The DLC title is longer than 127 bytes.', true); return; }

    // version: manual entry wins, else auto-bump per label (spec section 7)
    let version = $('dlcVersion').value.trim();
    const bumped = bumpVersion(label);
    if (!version) version = bumped.version;
    if (!/^\d{2}\.\d{2}$/.test(version)) { msg('Version must look like 01.00.', true); return; }

    // icon (already picked + normalized in onIconPicked)
    const iconBytes = currentIconBytes();
    if (iconBytes) log('Icon: 512x512 PNG, ' + iconBytes.length + ' bytes');

    // in-game cover (checkbox; only offered for the game the embedded table belongs to)
    let coverPng = null, productCodesBin = null;
    if (coverWanted() && iconBytes) {
      if (Number(packId) > 4294967295) {
        log('Pack ID is too large for a product-codes record - skipping the in-game cover.');
      } else {
        const recs = collectPackRecords(packId, title);
        coverPng = await makeCoverPng(iconBytes);
        productCodesBin = PkgBuild.patchProductCodesBin(recs);
        log('In-game cover: DLCImages/CS' + Number(packId) + '_360x360.png + PS4ProductCodes.bin ('
          + productCodesBin.length + ' B, ' + recs.length + ' custom record' + (recs.length === 1 ? '' : 's') + ')');
      }
    }

    const { bytes } = serializeCurrentPck();
    log('Pack: ' + title + ' | pack ID ' + packId + ' | content ID ' + contentId + ' | version ' + version);
    log('Building (all on-device)...');

    const t0 = Date.now();
    const handleMsg = (d) => {
      if (d.log) { log(d.log); return; }
      if (!d.done) {
        log('BUILD FAILED: ' + d.error);
        msg('Build failed - see the log above.', true);
        return;
      }
      const dt = ((Date.now() - t0) / 1000).toFixed(1);
      const pkg = new Uint8Array(d.pkg);
      const outName = 'SkinPack-pack' + packId + '-v' + version + '.pkg';
      download(pkg, outName);
      log('Built ' + pkg.length + ' bytes in ' + dt + ' s. Saved as ' + outName + ' - check your Downloads folder.');
      log('Install it on the PS4 with the package installer (jailbroken console, GoldHEN-style).');
      // record the build so the next build of the same pack auto-bumps
      const s = loadState();
      s.slots = s.slots || {};
      s.slots[label] = { builds: bumped.n, version, packid: packId, name: title };
      saveState(s);
      const link = document.createElement('a');
      link.textContent = 'Download ' + outName + ' again';
      link.href = URL.createObjectURL(new Blob([pkg], { type: 'application/octet-stream' }));
      link.download = outName;
      link.style.display = 'inline-block';
      link.style.marginTop = '6px';
      $('buildResult').textContent = '';
      $('buildResult').appendChild(link);
      msg('Done: ' + outName);
    };
    let w = null;
    try { w = await getWorker(); } catch (e) { w = null; }
    if (w) {
      w.onmessage = (e) => handleMsg(e.data);
    const payload = {
      pckBytes: bytes.buffer, contentId, folderLabel: label, title, titleId, version,
      iconPng: iconBytes ? iconBytes.buffer : null,
      coverPng: coverPng ? coverPng.buffer : null,
      productCodesBin: productCodesBin ? productCodesBin.buffer : null,
      keys: window.LIBORBIS_KEYS || LIBORBIS_KEYS,
    };
      w.postMessage(payload, [bytes.buffer].concat(iconBytes ? [iconBytes.buffer] : [])
        .concat(coverPng ? [coverPng.buffer] : [])
        .concat(productCodesBin ? [productCodesBin.buffer] : []));
    } else {
      // main-thread fallback (e.g. Blob-URL workers blocked on file:// pages)
      log('(running on the main thread - the page may pause briefly)');
      window.PkgBuild.buildSkinPackDlc({
        pckBytes: bytes, contentId, folderLabel: label, title, titleId, version,
        iconPng: iconBytes, coverPng, productCodesBin, keys: LIBORBIS_KEYS, log,
      }).then((r) => {
        handleMsg({ done: true, pkg: r.pkg.buffer.slice(0, r.totalSize), size: r.totalSize });
      }).catch((err) => handleMsg({ done: false, error: String((err && err.stack) || err) }));
    }
  } catch (err) {
    msg('Build failed: ' + (err && err.message ? err.message : err), true);
  }
}

// the core scripts are inline <script> tags; expose them for the worker blob
function ensureWorkerDeps() { /* nothing to do - scripts are inline in the page */ }

// icon preview + normalization: the PS4 expects a plain 512x512 PNG; anything else is
// re-encoded via canvas (contain-fit, transparent background) so icon0 always shows up.
let iconBytesPicked = null, iconPreviewUrl = null;
function setIconPreview(bytes, note) {
  if (iconPreviewUrl) URL.revokeObjectURL(iconPreviewUrl);
  iconPreviewUrl = URL.createObjectURL(new Blob([bytes], { type: 'image/png' }));
  $('dlcIconPreview').src = iconPreviewUrl;
  $('dlcIconNote').textContent = note;
  $('iconPreviewBox').style.display = 'flex';
}
async function onIconPicked() {
  const f = $('dlcIcon').files[0];
  if (!f) return;
  try {
    const data = await readFile(f);
    const s = pngSize(data);
    if (!s) { msg('The icon must be a PNG file.', true); return; }
    if (s[0] === 512 && s[1] === 512) {
      iconBytesPicked = data;
      setIconPreview(data, '512x512 as-is (' + data.length + ' bytes)');
      msg('Icon looks good: 512x512 PNG.');
    } else {
      const url = URL.createObjectURL(new Blob([data], { type: 'image/png' }));
      try {
        const img = await new Promise((res, rej) => { const i = new Image(); i.onload = () => res(i); i.onerror = () => rej(new Error('decode failed')); i.src = url; });
        const c = document.createElement('canvas'); c.width = 512; c.height = 512;
        const ctx = c.getContext('2d');
        const scale = Math.min(512 / img.width, 512 / img.height);
        const w = Math.max(1, Math.round(img.width * scale)), h = Math.max(1, Math.round(img.height * scale));
        ctx.drawImage(img, (512 - w) / 2, (512 - h) / 2, w, h);
        const blob = await new Promise(res => c.toBlob(res, 'image/png'));
        const out = new Uint8Array(await blob.arrayBuffer());
        iconBytesPicked = out;
        setIconPreview(out, s[0] + 'x' + s[1] + ' -> normalized to 512x512 PNG (' + out.length + ' bytes)');
        msg('Icon was ' + s[0] + 'x' + s[1] + ' - re-encoded to a plain 512x512 PNG for the PS4.');
      } finally { URL.revokeObjectURL(url); }
    }
  } catch (err) { msg('Icon error: ' + err.message, true); }
}

// use the picked/normalized icon bytes in the build
function currentIconBytes() { return iconBytesPicked; }

// hook into the editor: show the build box whenever a pack is loaded
const origShowLoaded = showLoaded;
showLoaded = function () {
  origShowLoaded.apply(this, arguments);
  ensureBuildBox();
  const pid = currentPackId();
  $('buildInfo').textContent = fname + ' -> DLC content ID ' +
    ($('dlcPrefix').value.trim() || 'EP4433-CUSA00265_00') + '-' + (pid ? 'CS' + pid.padStart(14, '0') : '(no numeric pack ID)');
  if (pid) {
    const s = loadState();
    const e = s.slots && s.slots['CS' + pid.padStart(14, '0')];
    if (e) {
      $('dlcVersion').value = '';
      $('dlcVersion').placeholder = 'next: ' + String(1 + Math.floor((e.builds + 1) / 100)).padStart(2, '0') + '.' +
        String((e.builds + 1) % 100).padStart(2, '0') + ' (last built ' + e.version + ')';
    } else {
      $('dlcVersion').placeholder = '01.01 (first build of this pack on this device)';
    }
  }
  const nm = $('packName').value.trim();
  if (nm) $('dlcTitle').value = nm;
};

// test hook for automated checks (not used by the UI)
window.__testBuild = async function (pckBytes, opts) {
  opts = opts || {};
  return await window.PkgBuild.buildSkinPackDlc(Object.assign({
    pckBytes, contentId: opts.contentId || 'EP4433-CUSA00265_00-CS00000000291626',
    folderLabel: opts.folderLabel || 'CS00000000291626',
    title: opts.title || 'Test Skin Pack', titleId: 'CUSA00265', version: '01.00',
    iconPng: opts.iconPng || null, cDate: opts.cDate || null, keys: LIBORBIS_KEYS,
  }, opts.extra || {}));
};
})();
