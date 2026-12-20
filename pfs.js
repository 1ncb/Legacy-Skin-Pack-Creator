// ============================================================================
// pfs.js - PFS image builder. JS port of LibOrbisPkg PFS/PFSBuilder.cs, PfsStructs.cs,
// PfsProperties.cs, FlatPathTable.cs, FSTree.cs, PFSCWriter.cs (LGPL-3.0).
// Builds the unsigned inner PFS and the signed+encrypted outer PFS exactly like
// PkgTool.Core does for pkg_ps4_ac_data packages.
// ============================================================================
(function (global) {
'use strict';
const C = global.PkgCrypto;

// ---------------------------------------------------------------- FS tree (FSTree.cs)
class FsNode {
  constructor(name) { this.name = name; this.parent = null; this.ino = null; }
  fullPath(suffix) {
    suffix = suffix || '';
    if (this.parent == null) return suffix;      // root
    return this.parent.fullPath('/' + this.name + suffix);
  }
}
class FsDir extends FsNode {
  constructor(name) { super(name); this.dirs = []; this.files = []; this.dirents = []; }
  get size() { return this.dirents.reduce((n, d) => n + d.entSize, 0); }
  getAllChildrenDirs() {
    const ret = this.dirs.slice();
    for (const dir of this.dirs) ret.push(...dir.getAllChildrenDirs());
    return ret;
  }
  getAllChildrenFiles() {
    const ret = this.files.slice();
    for (const dir of this.getAllChildrenDirs()) ret.push(...dir.files);
    return ret;
  }
  getFile(path) {
    const crumbs = path.split('/');
    if (crumbs.length === 1) return this.files.find(f => f.name === path) || null;
    const dir = this.dirs.find(d => d.name === crumbs[0]);
    return dir ? dir.getFile(path.slice(path.indexOf('/') + 1)) : null;
  }
}
class FsFile extends FsNode {
  // data: Uint8Array | function(stream) ; size: number ; compressedSize ; compress flag
  constructor(name, size, compressedSize, compress, writer) {
    super(name);
    this.size = size;
    this.compressedSize = compressedSize;
    this.compress = compress;
    this.writer = writer;      // function(Uint8Array sink, absolute offset) or data bytes
  }
}

// ---------------------------------------------------------------- dirent (PfsDirent)
const DIRENT_TYPE = { FILE: 2, DIRECTORY: 3, DOT: 4, DOTDOT: 5 };
const PFS_DIRENT_MAX = 280;
function makeDirent(name, inodeNumber, type) {
  let entSize = name.length + 17;
  if (entSize % 8 !== 0) entSize += 8 - (entSize % 8);
  return { name, inodeNumber, type, nameLength: name.length, entSize };
}
function writeDirent(buf, pos, d) {
  const dv = new DataView(buf.buffer, buf.byteOffset + pos, d.entSize);
  dv.setUint32(0, d.inodeNumber, true);
  dv.setInt32(4, d.type, true);
  dv.setInt32(8, d.nameLength, true);
  dv.setInt32(12, d.entSize, true);
  for (let i = 0; i < d.nameLength; i++) buf[pos + 16 + i] = d.name.charCodeAt(i) & 0x7f;
  return pos + d.entSize;
}

// ---------------------------------------------------------------- flat path table (FlatPathTable.cs)
function fptHash(name) {
  let hash = 0;
  for (let i = 0; i < name.length; i++) {
    let c = name.charCodeAt(i);
    // char.ToUpper invariant: ASCII a-z -> A-Z
    if (c >= 97 && c <= 122) c -= 32;
    hash = (c + Math.imul(31, hash)) >>> 0;
  }
  return hash;
}
function fptHasCollision(nodes) {
  const seen = new Set();
  for (const n of nodes) {
    const h = fptHash(n.fullPath());
    if (seen.has(h)) return true;
    seen.add(h);
  }
  return false;
}
function createFpt(nodes) {
  const keys = [];                       // sorted by hash ascending
  const map = new Map();                 // hash -> value
  const nodeMap = new Map();             // hash -> [nodes]
  let collision = false;
  for (const n of nodes) {
    const h = fptHash(n.fullPath());
    if (map.has(h)) {
      map.set(h, 0x80000000);
      nodeMap.get(h).push(n);
      collision = true;
    } else {
      map.set(h, (n.ino.number | (n instanceof FsDir ? 0x20000000 : 0)) >>> 0);
      nodeMap.set(h, [n]);
      keys.push(h);
    }
  }
  keys.sort((a, b) => a - b);
  if (!collision) return { fpt: new FlatPathTable(keys, map), resolver: null };
  // collision resolver (CollisionResolver.cs semantics)
  let offset = 0;
  const colEnts = [];
  for (const h of keys) {
    if (map.get(h) !== 0x80000000) continue;
    map.set(h, (0x80000000 | offset) >>> 0);
    const entList = [];
    for (const node of nodeMap.get(h)) {
      const d = makeDirent(node.fullPath(), node.ino.number,
        node instanceof FsDir ? DIRENT_TYPE.DIRECTORY : DIRENT_TYPE.FILE);
      entList.push(d);
      offset += d.entSize;
    }
    offset += 0x18;
    colEnts.push(entList);
  }
  let size = 0;
  for (const l of colEnts) { for (const e of l) size += e.entSize; size += 0x18; }
  return { fpt: new FlatPathTable(keys, map), resolver: { entries: colEnts, size } };
}
class FlatPathTable {
  constructor(keys, map) { this.keys = keys; this.map = map; }
  get size() { return this.keys.length * 8; }
  writeTo(buf, pos) {
    for (const h of this.keys) {
      const dv = new DataView(buf.buffer, buf.byteOffset + pos, 8);
      dv.setUint32(0, h, true);
      dv.setUint32(4, this.map.get(h), true);
      pos += 8;
    }
  }
}

// ---------------------------------------------------------------- inodes (PfsStructs.cs)
const INODE_MODE = { DIR: 0x4000, FILE: 0x8000, RXONLY: 0x16d };
const INODE_FLAGS = { COMPRESSED: 0x1, UNK2: 0x4, UNK3: 0x8, READONLY: 0x10, INTERNAL: 0x20000 };
const DINODE_D32_SIZE = 0xA8;
const DINODE_S32_SIZE = 0x2C8;
const DINODE_S64_SIZE = 0x310;

function makeInode(props, isSigned, fileTime) {
  // {mode, blocks, size, sizeCompressed, nlink, number, flags}
  // C# MakeInode: signed images always set InodeFlags.unk2 | unk3
  const flags = (props.flags || 0) | (isSigned ? (INODE_FLAGS.UNK2 | INODE_FLAGS.UNK3) : 0);
  return {
    number: props.number,
    mode: props.mode,
    nlink: props.nlink != null ? props.nlink : 1,
    flags,
    size: props.size || 0,
    sizeCompressed: props.sizeCompressed || 0,
    time: fileTime,
    uid: 0, gid: 0, unk1: 0, unk2: 0,
    blocks: props.blocks,
    // signed inode: db/ib entries are [sig(32), block]; unsigned: plain ints
    db: new Array(12).fill(0).map(() => (isSigned ? { sig: new Uint8Array(32), block: 0 } : 0)),
    ib: new Array(5).fill(0).map(() => (isSigned ? { sig: new Uint8Array(32), block: 0 } : 0)),
    get startBlock() { return isSigned ? this.db[0].block : this.db[0]; },
    setDirectBlock(idx, block) { if (isSigned) this.db[idx].block = block; else this.db[idx] = block; },
  };
}

function writeInode(buf, pos, ino, isSigned) {
  const dv = new DataView(buf.buffer, buf.byteOffset + pos);
  let o = 0;
  dv.setUint16(o, ino.mode, true); o += 2;
  dv.setUint16(o, ino.nlink, true); o += 2;
  dv.setUint32(o, ino.flags, true); o += 4;
  dv.setBigInt64(o, BigInt(ino.size), true); o += 8;
  dv.setBigInt64(o, BigInt(ino.sizeCompressed), true); o += 8;
  for (let i = 0; i < 4; i++) { dv.setBigInt64(o, BigInt(ino.time), true); o += 8; }
  for (let i = 0; i < 4; i++) { dv.setUint32(o, 0, true); o += 4; }         // nsec
  dv.setUint32(o, ino.uid, true); o += 4;
  dv.setUint32(o, ino.gid, true); o += 4;
  dv.setBigUint64(o, BigInt(ino.unk1), true); o += 8;
  dv.setBigUint64(o, BigInt(ino.unk2), true); o += 8;
  dv.setUint32(o, ino.blocks, true); o += 4;
  if (!isSigned) {
    for (let i = 0; i < 12; i++) { dv.setInt32(o, ino.db[i], true); o += 4; }
    for (let i = 0; i < 5; i++) { dv.setInt32(o, ino.ib[i], true); o += 4; }
    return o; // 0xA8
  }
  for (let i = 0; i < 12; i++) {
    for (let j = 0; j < 32; j++) buf[pos + o + j] = ino.db[i].sig[j];
    o += 32;
    dv.setInt32(o, ino.db[i].block, true); o += 4;
  }
  for (let i = 0; i < 5; i++) {
    for (let j = 0; j < 32; j++) buf[pos + o + j] = ino.ib[i].sig[j];
    o += 32;
    dv.setInt32(o, ino.ib[i].block, true); o += 4;
  }
  return o; // 0x2C8
}

// ---------------------------------------------------------------- PFS header (PfsHeader)
function writePfsHeader(buf, pos, hdr) {
  const dv = new DataView(buf.buffer, buf.byteOffset + pos);
  let o = 0;
  dv.setBigInt64(o, 1n, true); o += 8;                 // Version
  dv.setBigInt64(o, 20130315n, true); o += 8;          // Magic
  dv.setBigInt64(o, 0n, true); o += 8;                 // Id
  buf[pos + o] = 0; o += 1;                            // Fmode
  buf[pos + o] = 0; o += 1;                            // Clean
  buf[pos + o] = 1; o += 1;                            // ReadOnly
  buf[pos + o] = 0; o += 1;                            // Rsv
  dv.setUint16(o, hdr.mode, true); o += 2;
  dv.setUint16(o, 0, true); o += 2;                    // Unk1
  dv.setUint32(o, hdr.blockSize, true); o += 4;
  dv.setUint32(o, 0, true); o += 4;                    // NBackup
  dv.setBigInt64(o, 1n, true); o += 8;                 // NBlock
  dv.setBigInt64(o, BigInt(hdr.dinodeCount), true); o += 8;
  dv.setBigInt64(o, BigInt(hdr.ndblock), true); o += 8;
  dv.setBigInt64(o, BigInt(hdr.dinodeBlockCount), true); o += 8;
  dv.setBigInt64(o, 0n, true); o += 8;
  // InodeBlockSig: DinodeS64
  const sig = hdr.inodeBlockSig;
  const sv = new DataView(buf.buffer, buf.byteOffset + pos + o);
  let so = 0;
  sv.setUint16(so, sig.mode, true); so += 2;
  sv.setUint16(so, sig.nlink, true); so += 2;
  sv.setUint32(so, sig.flags, true); so += 4;
  sv.setBigInt64(so, BigInt(sig.size), true); so += 8;
  sv.setBigInt64(so, BigInt(sig.sizeCompressed), true); so += 8;
  for (let i = 0; i < 4; i++) { sv.setBigInt64(so, BigInt(sig.time), true); so += 8; }
  for (let i = 0; i < 4; i++) { sv.setUint32(so, 0, true); so += 4; }
  sv.setUint32(so, sig.uid, true); so += 4;
  sv.setUint32(so, sig.gid, true); so += 4;
  sv.setBigUint64(so, 0n, true); so += 8;
  sv.setBigUint64(so, 0n, true); so += 8;
  sv.setUint32(so, sig.blocks, true); so += 4;
  sv.setInt32(so, 0, true); so += 4;                   // 4-byte pad (fake 64-bit block size)
  for (let i = 0; i < 12; i++) {
    for (let j = 0; j < 32; j++) buf[pos + o + so + j] = sig.db[i].sig[j];
    so += 32;
    sv.setBigInt64(so, BigInt(sig.db[i].block), true); so += 8;
  }
  for (let i = 0; i < 5; i++) {
    for (let j = 0; j < 32; j++) buf[pos + o + so + j] = sig.ib[i].sig[j];
    so += 32;
    sv.setBigInt64(so, BigInt(sig.ib[i].block), true); so += 8;
  }
  if (hdr.seed) {
    dv.setInt32(0x36C, hdr.unknownIndex, true);
    buf.set(hdr.seed, pos + 0x370);
  } else {
    dv.setInt32(0x368, 1, true);
  }
}

// ---------------------------------------------------------------- PfsBuilder (PFSBuilder.cs)
class PfsBuilder {
  constructor(props, log) {
    this.props = props;      // {root, blockSize, minBlocks, encrypt, sign, ekpfs, seed, fileTime}
    this.log = log || (() => {});
    this.finalSigs = [];     // stack (LIFO via pop)
    this.dataSigs = [];
    this.setup();
  }
  calculatePfsSize() { return this.hdr.ndblock * this.hdr.blockSize; }

  setup() {
    const p = this.props;
    this.finalSigs.push({ block: 0, sigOffset: 0x380, size: 0x5A0 });   // header digest region
    const signed = p.sign;
    this.hdr = {
      blockSize: p.blockSize,
      mode: (signed ? 0x1 : 0) | (p.encrypt ? 0x4 : 0) | 0x8,   // Signed|Encrypted|UnknownFlagAlwaysSet
      unknownIndex: 1,
      ndblock: 0,
      dinodeCount: 0,
      dinodeBlockCount: 0,
      seed: (p.encrypt || p.sign) ? p.seed : null,
      inodeBlockSig: null,
    };
    this.inodes = [];

    this.log('Setting up filesystem structure...');
    // allDirs / allFiles with the sce_sys entry-name filter (PFSBuilder.cs:100)
    const allDirs = p.root.getAllChildrenDirs();
    const allFiles = p.root.getAllChildrenFiles().filter(f => {
      let name = f.name, parent = f.parent, isSceSys = false;
      while (parent != null && parent !== p.root) {
        if (parent.parent === p.root && parent.name === 'sce_sys') { isSceSys = true; break; }
        name = parent.name + '/' + name;
        parent = parent.parent;
      }
      return !isSceSys || !PKG_ENTRY_NAMES.has(name);
    });
    const allNodes = allDirs.slice().sort((a, b) => (a.fullPath() < b.fullPath() ? -1 : a.fullPath() > b.fullPath() ? 1 : 0));
    allNodes.push(...allFiles);
    this.allNodes = allNodes;

    this.setupRootStructure(fptHasCollision(allNodes));

    this.log(`Creating inodes (${allDirs.length} dirs and ${allFiles.length} files)...`);
    this.addDirInodes(allDirs);
    this.addFileInodes(allFiles);

    const r = createFpt(allNodes);
    this.fpt = r.fpt; this.colResolver = r.resolver;

    this.log('Calculating data block layout...');
    this.allNodes.unshift(p.root);
    this.calculateDataBlockLayout();
  }

  setupRootStructure(hasCollision) {
    let inodeNum = 0;
    const mk = (o) => { const ino = makeInode(o, this.props.sign, this.props.fileTime); this.inodes.push(ino); return ino; };
    this.superRootIno = mk({ mode: INODE_MODE.DIR | INODE_MODE.RXONLY, blocks: 1, size: 65536,
      sizeCompressed: 65536, nlink: 1, number: inodeNum++,
      flags: INODE_FLAGS.INTERNAL | INODE_FLAGS.READONLY });
    this.fptIno = mk({ mode: INODE_MODE.FILE | INODE_MODE.RXONLY, blocks: 1, number: inodeNum++,
      flags: INODE_FLAGS.INTERNAL | INODE_FLAGS.READONLY });
    if (hasCollision) {
      this.crIno = mk({ mode: INODE_MODE.FILE | INODE_MODE.RXONLY, blocks: 1, number: inodeNum++,
        flags: INODE_FLAGS.INTERNAL | INODE_FLAGS.READONLY });
    }
    // NOTE: the C# code creates the uroot inode with MakeInode but does NOT add it to the
    // inode list here - addDirInodes() adds properties.root.ino exactly once.
    const urootIno = makeInode({ mode: INODE_MODE.DIR | INODE_MODE.RXONLY, number: inodeNum++,
      size: 65536, sizeCompressed: 65536, blocks: 1, flags: INODE_FLAGS.READONLY, nlink: 3 },
      this.props.sign, this.props.fileTime);

    this.superRootDirents = [makeDirent('flat_path_table', this.fptIno.number, DIRENT_TYPE.FILE)];
    if (hasCollision)
      this.superRootDirents.push(makeDirent('collision_resolver', this.crIno.number, DIRENT_TYPE.FILE));
    this.superRootDirents.push(makeDirent('uroot', urootIno.number, DIRENT_TYPE.DIRECTORY));

    this.props.root.name = 'uroot';
    this.props.root.ino = urootIno;
    this.props.root.dirents = [
      makeDirent('.', urootIno.number, DIRENT_TYPE.DOT),
      makeDirent('..', urootIno.number, DIRENT_TYPE.DOTDOT),
    ];
    if (this.props.sign) {   // HACK: outer PFS lacks readonly flags
      this.superRootIno.flags &= ~INODE_FLAGS.READONLY;
      this.fptIno.flags &= ~INODE_FLAGS.READONLY;
      urootIno.flags &= ~INODE_FLAGS.READONLY;
    }
  }

  addDirInodes(allDirs) {
    this.inodes.push(this.props.root.ino);   // note: root added twice, exactly like the C# code
    for (const dir of allDirs.slice().sort((a, b) => (a.fullPath() < b.fullPath() ? -1 : a.fullPath() > b.fullPath() ? 1 : 0))) {
      const ino = makeInode({
        mode: INODE_MODE.DIR | INODE_MODE.RXONLY,
        number: this.inodes.length,
        blocks: 1, size: 65536,
        flags: INODE_FLAGS.READONLY,
        nlink: 2,
      }, this.props.sign, this.props.fileTime);
      dir.ino = ino;
      dir.dirents.push(makeDirent('.', ino.number, DIRENT_TYPE.DOT));
      dir.dirents.push(makeDirent('..', dir.parent.ino.number, DIRENT_TYPE.DOTDOT));
      const dirent = makeDirent(dir.name, this.inodes.length, DIRENT_TYPE.DIRECTORY);
      dir.parent.dirents.push(dirent);
      dir.parent.ino.nlink++;
      this.inodes.push(ino);
    }
  }

  addFileInodes(allFiles) {
    for (const file of allFiles.slice().sort((a, b) => (a.fullPath() < b.fullPath() ? -1 : a.fullPath() > b.fullPath() ? 1 : 0))) {
      const ino = makeInode({
        mode: INODE_MODE.FILE | INODE_MODE.RXONLY,
        size: file.size,
        sizeCompressed: file.compressedSize,
        number: this.inodes.length,
        blocks: Math.ceil(file.size / this.hdr.blockSize),
        flags: INODE_FLAGS.READONLY | (file.compress ? INODE_FLAGS.COMPRESSED : 0),
      }, this.props.sign, this.props.fileTime);
      if (this.props.sign) ino.flags &= ~INODE_FLAGS.READONLY;   // HACK: outer PFS images don't use readonly?
      file.ino = ino;
      const dirent = makeDirent(file.name, this.inodes.length, DIRENT_TYPE.FILE);
      file.parent.dirents.push(dirent);
      this.inodes.push(ino);
    }
  }

  calculateIndirectBlocks(size) {
    const sigsPerBlock = Math.floor(this.hdr.blockSize / 36);
    let blocks = Math.ceil(size / this.hdr.blockSize);
    let ib = 0;
    if (blocks > 12) { blocks -= 12; ib++; }
    if (blocks > sigsPerBlock) { blocks -= sigsPerBlock; ib += 1 + Math.ceil(blocks / sigsPerBlock); }
    return ib;
  }

  inoNumberToOffset(number, db) {
    db = db || 0;
    return this.hdr.blockSize + (this.props.sign ? DINODE_S32_SIZE : DINODE_D32_SIZE) * number + 0x64 + 36 * db;
  }

  calculateDataBlockLayout() {
    const hdr = this.hdr;
    const bs = hdr.blockSize;
    if (this.props.sign) {
      hdr.ndblock = 1;
      const inodesPerBlock = Math.floor(bs / DINODE_S32_SIZE);
      hdr.dinodeCount = this.inodes.length;
      hdr.dinodeBlockCount = Math.ceil(this.inodes.length / inodesPerBlock);
      hdr.inodeBlockSig = {
        mode: 0, nlink: 1, flags: 0, size: hdr.dinodeBlockCount * bs,
        sizeCompressed: hdr.dinodeBlockCount * bs, blocks: hdr.dinodeBlockCount,
        time: this.props.fileTime, db: new Array(12).fill(0).map(() => ({ sig: new Uint8Array(32), block: 0 })),
        ib: new Array(5).fill(0).map(() => ({ sig: new Uint8Array(32), block: 0 })),
      };
      for (let i = 0; i < hdr.dinodeBlockCount; i++) {
        hdr.inodeBlockSig.db[i].block = 1 + i;
        this.finalSigs.push({ block: 1 + i, sigOffset: 0xB8 + 36 * i, size: 0x10000 });
      }
      hdr.ndblock += hdr.dinodeBlockCount;
      this.superRootIno.setDirectBlock(0, hdr.dinodeBlockCount + 1);
      this.finalSigs.push({ block: this.superRootIno.startBlock, sigOffset: this.inoNumberToOffset(this.superRootIno.number), size: 0x10000 });
      hdr.ndblock += this.superRootIno.blocks;

      this.fptIno.setDirectBlock(0, this.superRootIno.startBlock + 1);
      this.fptIno.size = this.fpt.size;
      this.fptIno.sizeCompressed = this.fpt.size;
      this.fptIno.blocks = Math.ceil(this.fpt.size / bs);
      this.finalSigs.push({ block: this.fptIno.startBlock, sigOffset: this.inoNumberToOffset(this.fptIno.number), size: 0x10000 });
      for (let i = 1; i < this.fptIno.blocks && i < 12; i++) {
        this.fptIno.setDirectBlock(i, hdr.ndblock++);
        this.finalSigs.push({ block: this.fptIno.startBlock, sigOffset: this.inoNumberToOffset(this.fptIno.number, i), size: 0x10000 });
      }

      hdr.ndblock++;                       // DATs include an empty block after the FPT
      this.emptyBlock = hdr.ndblock;       // HACK: outer PFS has a block of zeroes that is not encrypted
      hdr.ndblock++;

      let ibStartBlock = hdr.ndblock;
      hdr.ndblock += this.allNodes.reduce((n, s) => n + this.calculateIndirectBlocks(s.size), 0);

      const sigsPerBlock = Math.floor(bs / 36);
      for (const n of this.allNodes) {
        const blocks = Math.ceil(n.size / bs);
        n.ino.setDirectBlock(0, hdr.ndblock);
        n.ino.blocks = blocks;
        n.ino.size = n instanceof FsDir ? Math.ceil(n.size / bs) * bs : n.size;
        if (n.ino.sizeCompressed === 0) n.ino.sizeCompressed = n.ino.size;

        for (let i = 0; (blocks - i) > 0 && i < 12; i++) {
          this.dataSigs.push({ block: hdr.ndblock++, sigOffset: this.inoNumberToOffset(n.ino.number, i), size: 0x10000 });
        }
        if (blocks > 12) {
          this.finalSigs.push({ block: ibStartBlock, sigOffset: this.inoNumberToOffset(n.ino.number, 12), size: 0x10000 });
          for (let i = 12, pointerOffset = 0; (blocks - i) > 0 && i < (12 + sigsPerBlock); i++, pointerOffset += 36) {
            this.dataSigs.push({ block: hdr.ndblock++, sigOffset: ibStartBlock * bs + pointerOffset, size: 0x10000 });
          }
          ibStartBlock++;
        }
        if (blocks > 12 + sigsPerBlock) {
          let blockSigsDone = 12 + sigsPerBlock;
          this.finalSigs.push({ block: ibStartBlock, sigOffset: this.inoNumberToOffset(n.ino.number, 13), size: 0x10000 });
          const ib1Block = ibStartBlock;
          for (let i = 0; i < sigsPerBlock && blockSigsDone < blocks; i++) {
            this.finalSigs.push({ block: ++ibStartBlock, sigOffset: ib1Block * bs + i * 36, size: 0x10000 });
            for (let j = 0; j < sigsPerBlock && blockSigsDone < blocks; j++, blockSigsDone++) {
              this.dataSigs.push({ block: hdr.ndblock++, sigOffset: ibStartBlock * bs + j * 36, size: 0x10000 });
            }
          }
        }
      }
    } else {
      hdr.ndblock = 1;
      const inodesPerBlock = Math.floor(bs / DINODE_D32_SIZE);
      hdr.dinodeCount = this.inodes.length;
      hdr.dinodeBlockCount = Math.ceil(this.inodes.length / inodesPerBlock);
      hdr.inodeBlockSig = {
        mode: 0, nlink: 1, flags: INODE_FLAGS.READONLY, size: 0x10000, sizeCompressed: 0x10000,
        blocks: hdr.dinodeBlockCount, time: this.props.fileTime,
        db: new Array(12).fill(0).map(() => ({ sig: new Uint8Array(32), block: 0 })),
        ib: new Array(5).fill(0).map(() => ({ sig: new Uint8Array(32), block: 0 })),
      };
      hdr.inodeBlockSig.db[0].block = hdr.ndblock++;
      for (let i = 1; i < hdr.dinodeBlockCount; i++) {
        if (i < 12) hdr.inodeBlockSig.db[i].block = -1;
        hdr.ndblock++;
      }
      this.superRootIno.setDirectBlock(0, hdr.ndblock);
      hdr.ndblock += this.superRootIno.blocks;

      this.fptIno.setDirectBlock(0, hdr.ndblock++);
      this.fptIno.size = this.fpt.size;
      this.fptIno.sizeCompressed = this.fpt.size;
      this.fptIno.blocks = Math.ceil(this.fpt.size / bs);
      for (let i = 1; i < this.fptIno.blocks && i < 12; i++) this.fptIno.setDirectBlock(i, hdr.ndblock++);

      if (this.crIno == null) {
        hdr.ndblock++;
      } else {
        this.crIno.setDirectBlock(0, hdr.ndblock++);
        this.crIno.size = this.colResolver.size;
        this.crIno.sizeCompressed = this.colResolver.size;
        this.crIno.blocks = Math.ceil(this.colResolver.size / bs);
        for (let i = 1; i < this.crIno.blocks && i < 12; i++) this.crIno.setDirectBlock(i, hdr.ndblock++);
      }

      for (const n of this.allNodes) {
        const blocks = Math.ceil(n.size / bs);
        n.ino.setDirectBlock(0, hdr.ndblock);
        n.ino.blocks = blocks;
        n.ino.size = n instanceof FsDir ? Math.ceil(n.size / bs) * bs : n.size;
        if (n.ino.sizeCompressed === 0) n.ino.sizeCompressed = n.ino.size;
        for (let i = 1; i < blocks && i < 12; i++) n.ino.setDirectBlock(i, -1);
        hdr.ndblock += blocks;
      }
    }
    hdr.ndblock = Math.max(hdr.ndblock, this.props.minBlocks || 0);
  }

  // writes header, inodes, superroot dirents and all node data into buf (a Uint8Array of CalculatePfsSize)
  writeData(buf) {
    const hdr = this.hdr, bs = hdr.blockSize;
    const dv = new DataView(buf.buffer, buf.byteOffset);
    writePfsHeader(buf, 0, hdr);
    // inodes
    let pos = bs;
    const inodeSize = this.props.sign ? DINODE_S32_SIZE : DINODE_D32_SIZE;
    for (const di of this.inodes) {
      writeInode(buf, pos, di, this.props.sign);
      pos += inodeSize;
      if (pos % bs > bs - inodeSize) pos += bs - (pos % bs);
    }
    // superroot dirents
    let dpos = bs * (hdr.dinodeBlockCount + 1);
    for (const d of this.superRootDirents) dpos = writeDirent(buf, dpos, d);
    // nodes: fpt, [collision resolver], root, dirs, files
    const nodes = this.allNodes.slice();
    nodes.unshift({ ino: this.fptIno, isFpt: true,
      writeTo: (b, p) => this.fpt.writeTo(b, p), size: this.fpt.size });
    if (this.colResolver) {
      nodes.splice(1, 0, { ino: this.crIno, isCr: true,
        writeTo: (b, p) => {
          for (const list of this.colResolver.entries) {
            for (const d of list) p = writeDirent(b, p, d);
            p += 0x18;
          }
        }, size: this.colResolver.size });
    }
    for (const f of nodes) {
      let p = f.ino.startBlock * bs;
      if (f.isFpt || f.isCr) { f.writeTo(buf, p); continue; }
      if (f instanceof FsDir) {
        let startBlock = f.ino.startBlock;
        for (const d of f.dirents) {
          p = writeDirent(buf, p, d);
          if (p % bs > bs - PFS_DIRENT_MAX) p = (++startBlock) * bs;
        }
      } else {
        // file
        if (f.writer) f.writer(buf, p);
        else buf.set(f.data, p);
      }
    }
  }

  // writes the whole image (data + signing + encryption) into buf
  writeImage(buf, log) {
    log = log || this.log;
    this.writeData(buf);
    const hdr = this.hdr, bs = hdr.blockSize;
    if (hdr.mode & 0x1) {   // signed
      log('Signing in parallel...');
      const signKey = C.pfsGenSignKey(this.props.ekpfs, hdr.seed);
      // data sigs first (stack, LIFO like the C# Stack<T> enumeration)
      while (this.dataSigs.length) {
        const sig = this.dataSigs.pop();
        this.writeBlockSig(buf, sig, signKey);
      }
      while (this.finalSigs.length) {
        const sig = this.finalSigs.pop();
        this.writeBlockSig(buf, sig, signKey);
      }
    }
    if (this.props.debugPreEncrypt) this.preEncryptSnapshot = buf.slice();
    if (hdr.mode & 0x4) {   // encrypted
      log('Encrypting in parallel...');
      const { tweakKey, dataKey } = C.pfsGenEncKey(this.props.ekpfs, hdr.seed);
      const dataRk = C.aes128KeySchedule(dataKey);
      const tweakRk = C.aes128KeySchedule(tweakKey);
      const scratch = new Uint8Array(16);
      const totalSectors = Math.ceil(this.calculatePfsSize() / 0x1000);
      let xtsSector = 16;
      while (xtsSector < totalSectors) {
        if (Math.floor(xtsSector / 0x10) === this.emptyBlock) { xtsSector += 16; continue; }
        C.xtsEncryptSector(buf, xtsSector * 0x1000, 0x1000, xtsSector, dataRk, tweakRk, scratch);
        xtsSector += 1;
      }
    }
  }

  writeBlockSig(buf, sig, signKey) {
    const blockStart = sig.block * this.hdr.blockSize;
    const blockData = buf.subarray(blockStart, blockStart + sig.size);
    const hmac = C.hmacSha256(signKey, blockData);
    buf.set(hmac, sig.sigOffset);
    const dv = new DataView(buf.buffer, buf.byteOffset + sig.sigOffset + 32);
    dv.setInt32(0, sig.block, true);
  }
}

// ---------------------------------------------------------------- PFSC container (PFSCWriter.cs)
function makePfscWriter(size) {
  const BlockSize = 0x10000;
  const numBlocks = Math.ceil(size / BlockSize);
  const pointerTableSize = 8 + numBlocks * 8;
  const additionalPointerBlocks = Math.ceil((pointerTableSize - 0xFC00) / 0x10000);
  const headerSize = 0x10000 + (additionalPointerBlocks > 0 ? BlockSize * additionalPointerBlocks : 0);
  return {
    headerSize,
    numBlocks,
    writeHeader(buf, start) {
      const dv = new DataView(buf.buffer, buf.byteOffset + start);
      dv.setInt32(0, 0x50465343);            // 'PFSC' big-endian
      dv.setInt32(4, 0, true);
      dv.setInt32(8, 6, true);
      dv.setInt32(12, BlockSize, true);
      dv.setBigInt64(16, BigInt(BlockSize), true);
      dv.setBigInt64(24, 0x400n, true);      // block offsets pointer
      dv.setBigUint64(32, BigInt(headerSize), true);   // data start
      dv.setBigInt64(40, BigInt(numBlocks * BlockSize), true);  // data length
      let p = start + 0x400;
      for (let i = 0; i <= numBlocks; i++) {
        dv.setBigInt64(p - start, BigInt(headerSize + i * BlockSize), true);
        p += 8;
      }
    },
  };
}

// sce_sys file names that become PKG entries (EntryNames table, subset relevant here)
const PKG_ENTRY_NAMES = new Set([
  '.digests', '.entry_keys', '.image_key', '.general_digests', '.metas', '.entry_names',
  'license.dat', 'license.info', 'nptitle.dat', 'npbind.dat', 'selfinfo.dat', 'imageinfo.dat',
  'target-deltainfo.dat', 'origin-deltainfo.dat', 'psreserved.dat', 'param.sfo',
  'playgo-chunk.dat', 'playgo-chunk.sha', 'playgo-manifest.xml', 'pronunciation.sig',
  'pronunciation.xml', 'pic1.png', 'pubtoolinfo.dat', 'app/playgo-chunk.dat',
  'app/playgo-chunk.sha', 'app/playgo-manifest.xml', 'shareparam.json', 'shareoverlayimage.png',
  'save_data.png', 'shareprivacyguardimage.png', 'icon0.png', 'pic0.png', 'snd0.at9',
  'changeinfo/changeinfo.xml', 'icon0.dds', 'pic0.dds', 'pic1.dds',
]);

const PfsLayer = { FsDir, FsFile, PfsBuilder, makePfscWriter, DIRENT_TYPE, INODE_FLAGS,
  DINODE_D32_SIZE, DINODE_S32_SIZE };
global.PkgPfs = PfsLayer;
if (typeof module !== 'undefined') module.exports = PfsLayer;
})(typeof window !== 'undefined' ? window : globalThis);
