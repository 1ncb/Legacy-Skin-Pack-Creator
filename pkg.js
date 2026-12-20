// ============================================================================
// pkg.js - PKG container builder. JS port of LibOrbisPkg PKG/PkgBuilder.cs, PkgWriter.cs,
// Pkg.cs, Entry.cs, Rif/LicenseDat.cs, Rif/LicenseInfo.cs + the SFO writer from
// build_pack.py / SFO/ParamSfo.cs (LGPL-3.0).
// ============================================================================
(function (global) {
'use strict';
const C = global.PkgCrypto;
const P = global.PkgPfs;

// ---------------------------------------------------------------- SFO (port of build_pack.py make_sfo)
function sfoSerialize(entries) {
  // entries: [{name, type:'int'|'str', value, maxLen}] - serialized sorted by name
  const sorted = entries.slice().sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  let keytab = [], dattab = [], index = [];
  for (const e of sorted) {
    const ko = keytab.length, do0 = dattab.length;
    for (let i = 0; i < e.name.length; i++) keytab.push(e.name.charCodeAt(i));
    keytab.push(0);
    let raw, fmt, ln;
    if (e.type === 'int') {
      raw = [e.value & 0xff, (e.value >>> 8) & 0xff, (e.value >>> 16) & 0xff, (e.value >>> 24) & 0xff];
      fmt = 0x0404; ln = 4;
      dattab.push(...raw);
    } else {
      const bytes = Array.from(new TextEncoder().encode(e.value)).concat([0]);
      if (bytes.length > e.maxLen) throw new Error(e.name + ' too long (' + bytes.length + ' > ' + e.maxLen + ')');
      fmt = 0x0204; ln = bytes.length;
      for (let i = 0; i < e.maxLen; i++) dattab.push(i < bytes.length ? bytes[i] : 0);
    }
    const idv = new DataView(new ArrayBuffer(16));
    idv.setUint16(0, ko, true); idv.setUint16(2, fmt, true);
    idv.setInt32(4, ln, true); idv.setInt32(8, e.maxLen, true); idv.setInt32(12, do0, true);
    index.push(...new Uint8Array(idv.buffer));
  }
  while (keytab.length % 4) keytab.push(0);
  const kt = 20 + index.length;
  const dt = kt + keytab.length;
  const head = [0x00, 0x50, 0x53, 0x46];
  const hd = new DataView(new ArrayBuffer(16));
  hd.setUint32(0, 0x101, true); hd.setUint32(4, kt, true); hd.setUint32(8, dt, true);
  hd.setUint32(12, sorted.length, true);
  return new Uint8Array([...head, ...new Uint8Array(hd.buffer), ...index, ...new Uint8Array(keytab), ...new Uint8Array(dattab)]);
}
function sfoFileSize(entries) { return sfoSerialize(entries).length; }
function intToHexString(v) { return '0x' + (v >>> 0).toString(16).padStart(8, '0'); } // C# "0x{0:x8}"

// ---------------------------------------------------------------- byte helpers
function asciiBytes(s) { const a = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) a[i] = s.charCodeAt(i) & 0x7f; return a; }
function concatBytes(parts) {
  let total = 0; for (const p of parts) total += p.length;
  const out = new Uint8Array(total); let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
function be32(v) { return new Uint8Array([(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff]); }
function xorEq(a, b) { for (let i = 0; i < a.length; i++) a[i] ^= b[i]; return a; }
function align(v, a) { const r = v % a; return r ? v + a - r : v; }

// ---------------------------------------------------------------- entry ids (Enums.cs)
const EntryId = {
  DIGESTS: 0x00000001, ENTRY_KEYS: 0x00000010, IMAGE_KEY: 0x00000020,
  GENERAL_DIGESTS: 0x00000080, METAS: 0x00000100, ENTRY_NAMES: 0x00000200,
  LICENSE_DAT: 0x00000400, LICENSE_INFO: 0x00000401, PSRESERVED_DAT: 0x00000409,
  PARAM_SFO: 0x00001000, ICON0_PNG: 0x00001200,
};

function buildLicenseDat(contentId, contentType, entitlementKey16, rifDebugKey, debugRifKeyset, log) {
  const buf = new Uint8Array(0x400);
  const dv = new DataView(buf.buffer);
  dv.setInt32(0, 0x52494600);                 // "RIF\0" (big-endian write of 0x52494600)
  dv.setInt16(4, 1);                          // Version = 1
  dv.setInt16(6, -1);                         // Unknown = -1
  dv.setBigUint64(8, 0n);                     // PsnAccountId
  dv.setBigInt64(16, BigInt(1364222275));     // StartTime
  dv.setBigInt64(24, 0x7FFFFFFFFFFFFFFFn);    // EndTime
  buf.set(asciiBytes(contentId), 32);         // ContentId (36) + 12 zero pad -> 80
  dv.setInt16(80, 0x200);                     // LicenseType = Debug_0
  dv.setInt16(82, 0xF);                       // DrmType = PS4
  dv.setInt16(84, contentType);               // ContentType = 0x1B (AC)
  dv.setInt16(86, 0);                         // SkuFlag (GD -> 3, AC -> 0)
  dv.setInt32(88, 0);                         // Flags
  dv.setInt32(92, 0);                         // Unk_5C
  dv.setInt32(96, 0);                         // Unk_60
  dv.setInt32(100, 1);                        // Unk_64
  dv.setInt32(104, 0);                        // Unk_Flag  -> position 108 (0x6C)
  // s.Position += 468 -> 108 + 468 = 576 (0x240)
  const discKeyOff = 576;
  const secretIvOff = discKeyOff + 32;        // 0x260
  const secretOff = secretIvOff + 16;         // 0x270
  const sigOff = secretOff + 144;             // 0x300
  // SecretIv = SHA256(contentId padded to 48)[0:16]; Secret = zeros (+ entitlement at 0x70 of secret)
  const cid48 = new Uint8Array(48);
  cid48.set(asciiBytes(contentId), 0);
  const tmp = C.sha256(cid48);
  const secretIv = tmp.slice(0, 16);
  buf.set(secretIv, secretIvOff);
  // LicenseDat ctor: the second half of SHA256(contentId) seeds the secret
  buf.set(tmp.slice(16, 32), secretOff);
  if (entitlementKey16) buf.set(entitlementKey16, secretOff + 0x70);
  // encrypt secret in place with the debug RIF key
  const secret = buf.subarray(secretOff, secretOff + 144);
  C.aesCbcEncryptInPlace(rifDebugKey, secretIv, secret);
  // signature over first 0x300 bytes
  const hash = C.sha256(buf.slice(0, 0x300));
  buf.set(C.rsa2048SignSha256(hash, debugRifKeyset), sigOff);
  return buf;
}

function buildLicenseInfo(contentId, contentType, entitlementKey16) {
  const buf = new Uint8Array(0x200);
  const dv = new DataView(buf.buffer);
  buf.set(asciiBytes(contentId), 0);          // 36 + 12 pad -> 48
  buf.set(entitlementKey16 || new Uint8Array(16), 48);
  dv.setInt32(64, contentType === 0x1C ? 1 : 0);  // Unknown_40 (AL -> 1)
  dv.setInt32(68, contentType);                   // ContentType BE
  dv.setInt32(72, 0);                             // Unknown_48
  dv.setInt32(76, 1);                             // Unknown_4C
  return buf;
}

// ---------------------------------------------------------------- placeholder icon (build_pack.py)
function placeholderPng(w, h) {
  w = w || 512; h = h || 512;
  function chunk(t, b) {
    const len = new Uint8Array([(b.length >>> 24) & 0xff, (b.length >>> 16) & 0xff, (b.length >>> 8) & 0xff, b.length & 0xff]);
    const crcTable = (placeholderPng._c || (placeholderPng._c = makeCrcTable()));
    let crc = 0xffffffff;
    const all = new Uint8Array(4 + b.length);
    all.set(t, 0); all.set(b, 4);
    for (const byte of all) {
      crc = crcTable[(crc ^ byte) & 0xff] ^ (crc >>> 8);
    }
    crc = (crc ^ 0xffffffff) >>> 0;
    return concatBytes([len, t, b, new Uint8Array([(crc >>> 24) & 0xff, (crc >>> 16) & 0xff, (crc >>> 8) & 0xff, crc & 0xff])]);
  }
  function makeCrcTable() {
    const t = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
      t[n] = c >>> 0;
    }
    return t;
  }
  function zlibDeflateRaw(data) {
    // stored (uncompressed) deflate blocks - simple and valid
    const maxBlock = 65535;
    const nBlocks = Math.ceil(data.length / maxBlock) || 1;
    const out = new Uint8Array(data.length + nBlocks * 5 + 6);
    let o = 0;
    out[o++] = 0x78; out[o++] = 0x01;   // zlib header
    for (let i = 0; i < nBlocks; i++) {
      const start = i * maxBlock;
      const end = Math.min(start + maxBlock, data.length);
      const n = end - start;
      const last = i === nBlocks - 1 ? 1 : 0;
      out[o++] = last;
      out[o++] = n & 0xff; out[o++] = (n >> 8) & 0xff;
      out[o++] = (~n) & 0xff; out[o++] = ((~n) >> 8) & 0xff;
      out.set(data.subarray(start, end), o); o += n;
    }
    const crc = crc32Raw(data);
    out[o++] = (crc >>> 24) & 0xff; out[o++] = (crc >>> 16) & 0xff; out[o++] = (crc >>> 8) & 0xff; out[o++] = crc & 0xff;
    const adler = adler32(data);
    out[o++] = (adler >>> 24) & 0xff; out[o++] = (adler >>> 16) & 0xff; out[o++] = (adler >>> 8) & 0xff; out[o++] = adler & 0xff;
    return out.subarray(0, o);
  }
  function crc32Raw(data) {
    const t = makeCrcTable();
    let crc = 0xffffffff;
    for (const b of data) crc = t[(crc ^ b) & 0xff] ^ (crc >>> 8);
    return (crc ^ 0xffffffff) >>> 0;
  }
  function adler32(data) {
    let a = 1, b = 0;
    for (const byte of data) { a = (a + byte) % 65521; b = (b + a) % 65521; }
    return ((b << 16) | a) >>> 0;
  }
  const rows = new Uint8Array(h * (1 + w * 3));
  let p = 0;
  for (let y = 0; y < h; y++) {
    rows[p++] = 0; // filter none
    for (let x = 0; x < w; x++) {
      const edge = x < 24 || y < 24 || x >= w - 24 || y >= h - 24;
      if (edge) { rows[p++] = 40; rows[p++] = 90; rows[p++] = 40; }
      else { rows[p++] = 95 + Math.floor(y * 60 / h); rows[p++] = 170; rows[p++] = 95; }
    }
  }
  const ihdr = new Uint8Array(13);
  const dv = new DataView(ihdr.buffer);
  dv.setUint32(0, w); dv.setUint32(4, h);
  ihdr[8] = 8; ihdr[9] = 2; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
  return concatBytes([
    new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk(new Uint8Array([0x49, 0x48, 0x44, 0x52]), ihdr),                     // IHDR
    chunk(new Uint8Array([0x49, 0x44, 0x41, 0x54]), zlibDeflateRaw(rows)),     // IDAT
    chunk(new Uint8Array([0x49, 0x45, 0x4e, 0x44]), new Uint8Array(0)),        // IEND
  ]);
}

// ---------------------------------------------------------------- GP4-free pkg builder
const PASSCODE_DEFAULT = '00000000000000000000000000000000';
const CONTENT_FLAGS = 0x08000000 | 0x02000000;   // Unk_x8000000 | GD_AC
const DRM_TYPE_PS4 = 0xF;
const CONTENT_TYPE_AC = 0x1B;

// buildSkinPackDlc(options) -> {pkg: Uint8Array, header info, log}
// options: {
//   pckBytes, contentId (36), title, titleId, version, iconPng (Uint8Array|null),
//   passcode?, volumeTs? ("2026-01-01 00:00:00"), cDate? ("20261220" pin | null = today UTC),
//   folderLabel? (the 16-char CS label; used for the folder name),
//   keys (LIBORBIS_KEYS-like), log
// }
async function buildSkinPackDlc(o) {
  const log = o.log || (() => {});
  const passcode = o.passcode || PASSCODE_DEFAULT;
  const contentId = o.contentId;
  if (contentId.length !== 36) throw new Error('content ID must be 36 characters');
  const K = o.keys;
  const label = o.folderLabel || contentId.slice(20);   // 16-char label
  const folder = 'Custom Skin Pack ' + label.slice(label.length - 8);

  // ---- FS tree (mirrors BuildFSTree over the known-good GP4)
  const root = new P.FsDir(null);
  const orbis = new P.FsDir('Orbis'); root.dirs.push(orbis); orbis.parent = root;
  const dlc = new P.FsDir('DLC'); orbis.dirs.push(dlc); dlc.parent = orbis;
  const packDir = new P.FsDir(folder); dlc.dirs.push(packDir); packDir.parent = dlc;
  const sceSys = new P.FsDir('sce_sys'); root.dirs.push(sceSys); sceSys.parent = root;

  // param.sfo: build with placeholder PUBTOOLINFO/PUBTOOLVER, then overwrite like PkgBuilder
  let sfoEntries = [
    { name: 'ATTRIBUTE', type: 'int', value: 0, maxLen: 4 },
    { name: 'CATEGORY', type: 'str', value: 'ac', maxLen: 4 },
    { name: 'CONTENT_ID', type: 'str', value: contentId, maxLen: 48 },
    { name: 'FORMAT', type: 'str', value: 'obs', maxLen: 4 },
    { name: 'PUBTOOLINFO', type: 'str', value: 'c_date=20230915,img0_l0_size=1,img0_l1_size=0,img0_sc_ksize=512,img0_pc_ksize=512', maxLen: 512 },
    { name: 'PUBTOOLVER', type: 'int', value: 0x03870000, maxLen: 4 },
    { name: 'TITLE', type: 'str', value: o.title, maxLen: 128 },
    { name: 'TITLE_ID', type: 'str', value: o.titleId, maxLen: 12 },
    { name: 'VERSION', type: 'str', value: o.version, maxLen: 8 },
  ];

  const pckFile = new P.FsFile('SkinsCustom.pck', o.pckBytes.length, o.pckBytes.length, false, null);
  pckFile.data = o.pckBytes; packDir.files.push(pckFile); pckFile.parent = packDir;
  // spec: optional 512x512 icon, else a generated placeholder; allowNoIcon omits the
  // icon entirely (matches a GP4 without icon0.png, used for reference testing)
  const hasIcon = !!o.iconPng || !o.allowNoIcon;
  const iconBytes = o.iconPng || placeholderPng();
  if (hasIcon) {
    const iconFile = new P.FsFile('icon0.png', iconBytes.length, iconBytes.length, false, null);
    iconFile.data = iconBytes; sceSys.files.push(iconFile); iconFile.parent = sceSys;
  }
  const sfoFile = new P.FsFile('param.sfo', sfoFileSize(sfoEntries), sfoFileSize(sfoEntries), false, null);
  sfoFile.entries = sfoEntries; sceSys.files.push(sfoFile); sfoFile.parent = sceSys;

  // ---- EKPFS + inner PFS
  const ekpfs = C.computeKeys(contentId, passcode, 1);
  log('Preparing inner PFS...');
  const fileTime = unixSeconds(o.volumeTs || '2026-01-01 00:00:00');
  const innerBuilder = new P.PfsBuilder({
    root, blockSize: 0x10000, minBlocks: 0, encrypt: false, sign: false, fileTime,
  }, s => log(' [innerpfs] ' + s));
  const innerSize = innerBuilder.calculatePfsSize();
  const innerBuf = new Uint8Array(innerSize);
  innerBuilder.writeImage(innerBuf, s => log(' [innerpfs] ' + s));

  // ---- outer PFS wrapping the inner image as a PFSC-compressed pfs_image.dat
  log('Preparing outer PFS...');
  const pfsc = P.makePfscWriter(innerSize);
  const outerRoot = new P.FsDir(null);
  const outerFile = new P.FsFile('pfs_image.dat', pfsc.headerSize + innerSize, innerSize, true,
    (buf, pos) => {
      pfsc.writeHeader(buf, pos);
      buf.set(innerBuf, pos + pfsc.headerSize);
    });
  outerRoot.files.push(outerFile); outerFile.parent = outerRoot;
  const seed = new Uint8Array(16);
  const outerBuilder = new P.PfsBuilder({
    root: outerRoot, blockSize: 0x10000, encrypt: true, sign: true, ekpfs, seed, fileTime,
    debugPreEncrypt: o.debug,
  }, s => log(' [outerpfs] ' + s));
  const pfsSize = outerBuilder.calculatePfsSize();
  const outerBuf = new Uint8Array(pfsSize);
  outerBuilder.writeImage(outerBuf, s => log(' [outerpfs] ' + s));

  // ---- PKG header + body
  log('Preparing PKG header and body...');
  const contentFlags = CONTENT_FLAGS;
  const header = {
    flags: 0x01,                    // PKGFlags.Unknown
    unk_0x08: 0, unk_0x0C: 0xF,
    entry_count: 6, sc_entry_count: 6, entry_count_2: 6,
    entry_table_offset: 0x2A80, main_ent_data_size: 0xD00,
    body_offset: 0x2000n, body_size: 0x7E000n,
    drm_type: DRM_TYPE_PS4, content_type: CONTENT_TYPE_AC, content_flags: contentFlags,
    promote_size: 0, version_date: 0x20161020, version_hash: 0x1738551,
    unk_0x88: 0, unk_0x8C: 0, unk_0x90: 0, unk_0x94: 0,
    iro_tag: 0, ekc_version: 1,
    unk_0x400: 1, pfs_image_count: 1,
    pfs_flags: 0x80000000000003CCn,
    pfs_image_offset: 0x80000n, pfs_image_size: BigInt(pfsSize),
    mount_image_offset: 0n, mount_image_size: 0n,
    package_size: BigInt(0x80000 + pfsSize),
    pfs_signed_size: 0x10000, pfs_cache_size: 0xD0000,
    pfs_split_size_nth_0: 0n, pfs_split_size_nth_1: 0n,
  };

  // entries (fixed order, like PkgBuilder.BuildPkg)
  const entries = [];
  const entryKeysData = buildEntryKeys(contentId, passcode, K);
  entries.push({ id: EntryId.ENTRY_KEYS, name: null, data: entryKeysData });
  const imageKeyPlain = C.rsa2048EncryptKey(C.hexToBytes(K.fakeKeyset.modulus), ekpfs);
  entries.push({ id: EntryId.IMAGE_KEY, name: null, data: imageKeyPlain });
  const generalDigests = new Uint8Array(0x180);
  entries.push({ id: EntryId.GENERAL_DIGESTS, name: null, data: generalDigests });
  const metasEntry = { id: EntryId.METAS, name: null, metas: [] };
  entries.push(metasEntry);
  const digestsEntry = { id: EntryId.DIGESTS, name: null, data: null };  // size set after list complete
  entries.push(digestsEntry);
  const nameTable = { list: [''], offsets: { '': 0 }, length: 1,
    getOffset(name) {
      if (name == null || name === '') return 0;
      if (!(name in this.offsets)) {
        this.list.push(name);
        this.offsets[name] = this.length;
        this.length += name.length + 1;
      }
      return this.offsets[name];
    } };
  const nameable = [];
  const licenseDat = buildLicenseDat(contentId, CONTENT_TYPE_AC, new Uint8Array(16),
    C.hexToBytes(K.rifDebugKey),
    { modulus: C.hexToBytes(K.debugRifKeyset.modulus), privateexponent: C.hexToBytes(K.debugRifKeyset.privateexponent) });
  const licenseInfo = buildLicenseInfo(contentId, CONTENT_TYPE_AC, new Uint8Array(16));
  nameable.push({ id: EntryId.LICENSE_DAT, name: null, data: licenseDat });
  nameable.push({ id: EntryId.LICENSE_INFO, name: null, data: licenseInfo });
  nameable.push({ id: EntryId.PARAM_SFO, name: 'param.sfo', getSfo: () => sfoEntries });
  nameable.push({ id: EntryId.PSRESERVED_DAT, name: null, data: new Uint8Array(0x2000) });
  if (hasIcon) nameable.push({ id: EntryId.ICON0_PNG, name: 'icon0.png', data: iconBytes });

  // NOTE: entries list order in the C# code is:
  // [ENTRY_KEYS, IMAGE_KEY, GENERAL_DIGESTS, METAS, DIGESTS, ENTRY_NAMES,
  //  LICENSE_DAT, LICENSE_INFO, PARAM_SFO, PSRESERVED_DAT, (sce_sys files...)]
  const entryNames = { id: EntryId.ENTRY_NAMES, name: null, table: nameTable };
  entries.push(entryNames);
  entries.push(...nameable);

  // PUBTOOLINFO/PUBTOOLVER overwrite (PkgBuilder.cs:325-344)
  const cDate = o.cDate || utcDateStamp();
  const sizeInfo = ',img0_l0_size=' + Number((header.package_size + 0xFFFFFn) / 1048576n) +
    ',img0_l1_size=0' + ',img0_sc_ksize=512' + ',img0_pc_ksize=832';
  setSfoValue(sfoEntries, 'PUBTOOLINFO', { type: 'str', value: 'c_date=' + cDate + sizeInfo, maxLen: 0x200 });
  setSfoValue(sfoEntries, 'PUBTOOLVER', { type: 'int', value: 0x02890000, maxLen: 4 });
  sfoFile.size = sfoFileSize(sfoEntries);

  digestsEntry.data = new Uint8Array(entries.length * 32);

  // 1st pass on names (alphabetical) - C# does this explicitly before the meta loop
  for (const e of entries.slice().sort((a, b) => ((a.name || '') < (b.name || '') ? -1 : (a.name || '') > (b.name || '') ? 1 : 0))) {
    nameTable.getOffset(e.name);
  }

  // 2nd pass: metas with sizes/offsets
  const flagMap = {
    [EntryId.DIGESTS]: 0x40000000, [EntryId.ENTRY_KEYS]: 0x60000000,
    [EntryId.IMAGE_KEY]: 0xE0000000, [EntryId.GENERAL_DIGESTS]: 0x60000000,
    [EntryId.METAS]: 0x60000000, [EntryId.ENTRY_NAMES]: 0x40000000,
    [EntryId.LICENSE_DAT]: 0x80000000, [EntryId.LICENSE_INFO]: 0x80000000,
  };
  const keyMap = { [EntryId.IMAGE_KEY]: 3 << 12, [EntryId.LICENSE_DAT]: 3 << 12, [EntryId.LICENSE_INFO]: 2 << 12 };
  let dataOffset = Number(header.body_offset);
  for (const entry of entries) {
    const e = {
      id: entry.id,
      nameTableOffset: nameTable.getOffset(entry.name),
      dataOffset: dataOffset,
      dataSize: entryLengthOf(entry, sfoEntries),
      flags1: flagMap[entry.id] || 0,
      flags2: keyMap[entry.id] || 0,
    };
    metasEntry.metas.push(e);
    entry.meta = e;
    if (entry === metasEntry) e.dataSize = entries.length * 32;
    dataOffset = align(dataOffset + e.dataSize, 16);
  }
  const bodySize = dataOffset - Number(header.body_offset);
  metasEntry.metas.sort((a, b) => a.id - b.id);
  header.entry_count = entries.length;
  header.entry_count_2 = entries.length;
  header.body_size = BigInt(align(Number(header.body_offset) + bodySize, 0x80000)) - header.body_offset;
  const mainEntries = entries.filter(e => [EntryId.ENTRY_KEYS, EntryId.IMAGE_KEY, EntryId.GENERAL_DIGESTS, EntryId.METAS, EntryId.DIGESTS].includes(e.id));
  header.main_ent_data_size = mainEntries.reduce((n, e) => n + entryLengthOf(e, sfoEntries, entries.length), 0);
  header.pfs_image_offset = header.body_offset + header.body_size;
  header.package_size = header.body_size + header.body_offset + header.pfs_image_size;
  header.mount_image_size = header.package_size;

  const totalSize = Number(header.body_offset + header.body_size + header.pfs_image_size);
  const pkg = new Uint8Array(totalSize);
  const dv = new DataView(pkg.buffer);

  // write PFS image
  log(' [outerpfs] Writing data... (already built)');
  pkg.set(outerBuf, Number(header.pfs_image_offset));

  // PFS digests
  header.pfs_signed_digest = C.sha256(pkg.subarray(Number(header.pfs_image_offset), Number(header.pfs_image_offset) + 0x10000));
  header.pfs_image_digest = C.sha256(pkg.subarray(Number(header.pfs_image_offset), Number(header.pfs_image_offset) + Number(header.pfs_image_size)));

  // general digests
  log('Calculating general digests...');
  let hdrBytes = serializeHeader(header, contentId);
  const headerDigest = C.sha256(concatBytes([hdrBytes.slice(0, 0x40), hdrBytes.slice(0x400, 0x480)]));
  const majorParamDigest = C.sha256(asciiBytes(majorParamString(sfoEntries)));
  setGeneralDigest(generalDigests, 0x4, header.pfs_image_digest);          // GameDigest
  setGeneralDigest(generalDigests, 0x2, computeContentDigest(header, contentId, majorParamDigest)); // ContentDigest
  setGeneralDigest(generalDigests, 0x8, headerDigest);                     // HeaderDigest
  setGeneralDigest(generalDigests, 0x20, majorParamDigest);                // MajorParamDigest
  const finalSfo = sfoSerialize(sfoEntries);
  setGeneralDigest(generalDigests, 0x40, C.sha256(finalSfo));              // ParamDigest

  // write body
  log('Writing body...');
  for (const entry of entries) {
    const meta = entry.meta;
    const pos = meta.dataOffset;
    if (meta.flags1 & 0x80000000) {
      // encrypted entry: iv_key = SHA256(metaBytes || ComputeKeys(contentId, passcode, keyIndex))
      const keyIndex = (meta.flags2 & 0xF000) >> 12;
      const ivKey = C.sha256(concatBytes([metaEntryBytes(meta), C.computeKeys(contentId, passcode, keyIndex)]));
      let plain;
      if (entry.id === EntryId.PARAM_SFO) plain = sfoSerialize(sfoEntries);
      else plain = entry.data;
      plain = new Uint8Array(plain);   // copy - encrypt in place
      C.aesCbcEncryptInPlace(ivKey.slice(16, 32), ivKey.slice(0, 16), plain);
      pkg.set(plain, pos);
    } else {
      if (entry.id === EntryId.ENTRY_NAMES) {
        // writes nameList bytes (may differ from Length by the trailing NUL semantics)
        let p = pos;
        for (const nm of nameTable.list) {
          const b = asciiBytes(nm);
          pkg.set(b, p); p += b.length;
          pkg[p] = 0; p += 1;
        }
      } else if (entry.id === EntryId.METAS) {
        let p = pos;
        for (const m of metasEntry.metas) { pkg.set(metaEntryBytes(m), p); p += 32; }
      } else if (entry.id === EntryId.PARAM_SFO) {
        pkg.set(sfoSerialize(sfoEntries), pos);
      } else {
        pkg.set(entry.data, pos);
      }
    }
  }

  // body digests
  log('Calculating body digests...');
  const digestsOffset = metasEntry.metas.find(m => m.id === EntryId.DIGESTS).dataOffset;
  for (let i = 1; i < metasEntry.metas.length; i++) {
    const m = metasEntry.metas[i];
    const hash = C.sha256(pkg.subarray(m.dataOffset, m.dataOffset + m.dataSize));
    digestsEntry.data.set(hash, 32 * i);
    pkg.set(hash, digestsOffset + 32 * i);
  }
  header.body_digest = C.sha256(pkg.subarray(Number(header.body_offset), Number(header.body_offset) + Number(header.body_size)));
  header.digest_table_hash = C.sha256(digestsEntry.data);
  const sc1Parts = [EntryId.ENTRY_KEYS, EntryId.IMAGE_KEY, EntryId.GENERAL_DIGESTS, EntryId.METAS, EntryId.DIGESTS]
    .map(id => { const m = metasEntry.metas.find(x => x.id === id);
      return pkg.subarray(m.dataOffset, m.dataOffset + m.dataSize); });
  header.sc_entries1_hash = C.sha256(sc1Parts);
  if (header.main_ent_data_size !== sc1Parts.reduce((n, p) => n + p.length, 0))
    throw new Error('main_ent_data_size did not match SC entries 1 size');
  const sc2Parts = [EntryId.ENTRY_KEYS, EntryId.IMAGE_KEY, EntryId.GENERAL_DIGESTS, EntryId.METAS]
    .map(id => { const m = metasEntry.metas.find(x => x.id === id);
      const size = id === EntryId.METAS ? header.sc_entry_count * 0x20 : m.dataSize;
      return pkg.subarray(m.dataOffset, m.dataOffset + size); });
  header.sc_entries2_hash = C.sha256(sc2Parts);

  // header + final signature
  log('Writing header...');
  hdrBytes = serializeHeader(header, contentId);
  pkg.set(hdrBytes, 0);
  header.headerDigest = C.sha256(pkg.slice(0, 0xFE0));
  pkg.set(header.headerDigest, 0xFE0);
  const headerSha = C.sha256(pkg.slice(0, 0x1000));
  pkg.set(C.rsa2048EncryptKey(C.hexToBytes(K.pkgPublicKeys[3]), headerSha), 0x1000);
  log('OK, ' + totalSize + ' bytes');
  return { pkg, header, metas: metasEntry.metas, sfo: finalSfo, totalSize, innerBuf, outerBuf, innerSize, pfsSize, licenseDat, licenseInfo, generalDigests, outerPre: outerBuilder.preEncryptSnapshot };
}

// ---------------------------------------------------------------- helpers
function unixSeconds(ts) {
  // "2026-01-01 00:00:00" interpreted as UTC (matches ToUniversalTime on a UTC machine)
  const m = /^(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})$/.exec(ts);
  if (!m) throw new Error('bad volume_ts');
  return Math.floor(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) / 1000);
}
function utcDateStamp() {
  const d = new Date();
  return d.getUTCFullYear() + String(d.getUTCMonth() + 1).padStart(2, '0') + String(d.getUTCDate()).padStart(2, '0');
}
function setSfoValue(entries, name, spec) {
  const idx = entries.findIndex(e => e.name === name);
  if (idx >= 0) entries[idx] = Object.assign({ name }, spec);
  else entries.push(Object.assign({ name }, spec));
}
function entryLengthOf(entry, sfoEntries, entryCount) {
  if (entry.id === EntryId.PARAM_SFO) return sfoFileSize(sfoEntries);
  if (entry.id === EntryId.ENTRY_NAMES) return entry.table.length;
  if (entry.id === EntryId.METAS) return entryCount * 32;   // MetasEntry.Length
  return entry.data ? entry.data.length : 0;
}
function metaEntryBytes(m) {
  const b = new Uint8Array(32);
  const dv = new DataView(b.buffer);
  dv.setUint32(0, m.id);
  dv.setUint32(4, m.nameTableOffset);
  dv.setUint32(8, m.flags1);
  dv.setUint32(12, m.flags2);
  dv.setUint32(16, m.dataOffset);
  dv.setUint32(20, m.dataSize);
  return b;
}
function buildEntryKeys(contentId, passcode, K) {
  const data = new Uint8Array(2048);
  const cid48 = new Uint8Array(48);
  cid48.set(asciiBytes(contentId), 0);
  data.set(C.sha256(cid48), 0);
  let p = 32;
  const digests = [], keys = [];
  for (let i = 0; i < 7; i++) {
    const dk = C.computeKeys(contentId, passcode, i);
    const digest = xorEq(C.sha256(dk).slice(), dk);
    digests.push(digest);
    keys.push(C.rsa2048EncryptKey(C.hexToBytes(K.pkgPublicKeys[i]), dk));
  }
  keys[0] = C.rsa2048EncryptKey(C.hexToBytes(K.pkgPublicKeys[0]), asciiBytes(passcode));
  for (const d of digests) { data.set(d, p); p += 32; }
  for (const k of keys) { data.set(k, p); p += 256; }
  return data;
}
function setGeneralDigest(buf, flag, value32) {
  // layout: unk1(2) type(2) 24 zeros set_digests(4) then digests in fixed order
  const order = [0x2, 0x4, 0x8, 0x10, 0x20, 0x40]; // Content, Game, Header, System, MajorParam, Param
  const idx = order.indexOf(flag);
  if (idx < 0) throw new Error('bad digest flag');
  buf.set(value32, 32 + idx * 32);
  const dv = new DataView(buf.buffer);
  dv.setUint16(0, 0xD256);
  dv.setUint16(2, 0x100);
  dv.setUint32(28, dv.getUint32(28) | flag);   // set_digests flags
}
function majorParamString(sfoEntries) {
  const get = n => sfoEntries.find(e => e.name === n);
  let s = 'ATTRIBUTE' + intToHexString(get('ATTRIBUTE').value);
  if (get('ATTRIBUTE2')) s += 'ATTRIBUTE2' + intToHexString(get('ATTRIBUTE2').value);
  s += 'CATEGORY' + get('CATEGORY').value;
  s += 'FORMAT' + get('FORMAT').value;
  s += 'PUBTOOLVER' + intToHexString(get('PUBTOOLVER').value);
  return s;
}
function computeContentDigest(header, contentId, majorParamDigest) {
  const parts = [asciiBytes(contentId), new Uint8Array(12),
    be32(header.drm_type), be32(header.content_type)];
  if (header.content_type === CONTENT_TYPE_AC || (header.content_flags & 0x02000000)) {
    parts.push(header.pfs_image_digest);
  }
  parts.push(majorParamDigest);
  return C.sha256(concatBytes(parts));
}
function serializeHeader(h, contentId) {
  const buf = new Uint8Array(0x1000);
  const dv = new DataView(buf.buffer);
  buf.set([0x7f, 0x43, 0x4e, 0x54], 0);            // \x7fCNT
  dv.setUint32(0x04, h.flags);
  dv.setUint32(0x08, h.unk_0x08);
  dv.setUint32(0x0C, h.unk_0x0C);
  dv.setUint32(0x10, h.entry_count);
  dv.setUint16(0x14, h.sc_entry_count);
  dv.setUint16(0x16, h.entry_count_2);
  dv.setUint32(0x18, h.entry_table_offset);
  dv.setUint32(0x1C, h.main_ent_data_size);
  dv.setBigUint64(0x20, h.body_offset);
  dv.setBigUint64(0x28, h.body_size);
  buf.set(asciiBytes(contentId), 0x40);
  dv.setUint32(0x70, h.drm_type);
  dv.setUint32(0x74, h.content_type);
  dv.setUint32(0x78, h.content_flags);
  dv.setUint32(0x7C, h.promote_size);
  dv.setUint32(0x80, h.version_date);
  dv.setUint32(0x84, h.version_hash);
  dv.setUint32(0x88, h.unk_0x88);
  dv.setUint32(0x8C, h.unk_0x8C);
  dv.setUint32(0x90, h.unk_0x90);
  dv.setUint32(0x94, h.unk_0x94);
  dv.setUint32(0x98, h.iro_tag);
  dv.setUint32(0x9C, h.ekc_version);
  if (h.sc_entries1_hash) buf.set(h.sc_entries1_hash, 0x100);
  if (h.sc_entries2_hash) buf.set(h.sc_entries2_hash, 0x120);
  if (h.digest_table_hash) buf.set(h.digest_table_hash, 0x140);
  if (h.body_digest) buf.set(h.body_digest, 0x160);
  dv.setUint32(0x400, h.unk_0x400);
  dv.setUint32(0x404, h.pfs_image_count);
  dv.setBigUint64(0x408, h.pfs_flags);
  dv.setBigUint64(0x410, h.pfs_image_offset);
  dv.setBigUint64(0x418, h.pfs_image_size);
  dv.setBigUint64(0x420, h.mount_image_offset);
  dv.setBigUint64(0x428, h.mount_image_size);
  dv.setBigUint64(0x430, h.package_size);
  dv.setUint32(0x438, h.pfs_signed_size);
  dv.setUint32(0x43C, h.pfs_cache_size);
  if (h.pfs_image_digest) buf.set(h.pfs_image_digest, 0x440);
  if (h.pfs_signed_digest) buf.set(h.pfs_signed_digest, 0x460);
  dv.setBigUint64(0x480, h.pfs_split_size_nth_0);
  dv.setBigUint64(0x488, h.pfs_split_size_nth_1);
  return buf;
}

global.PkgBuild = { buildSkinPackDlc, sfoSerialize, placeholderPng, EntryId, PASSCODE_DEFAULT };
if (typeof module !== 'undefined') module.exports = global.PkgBuild;
})(typeof window !== 'undefined' ? window : globalThis);
