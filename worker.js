// Worker glue: receives the pck bytes + settings, builds the pkg, streams log lines back.
// The builder core scripts (keys/crypto/pfs/pkg) run before this in the same worker.
self.onmessage = async (e) => {
  const d = e.data;
  const log = (t) => self.postMessage({ log: t });
  try {
    const r = await PkgBuild.buildSkinPackDlc({
      pckBytes: new Uint8Array(d.pckBytes),
      contentId: d.contentId,
      folderLabel: d.folderLabel,
      title: d.title,
      titleId: d.titleId,
      version: d.version,
      iconPng: d.iconPng ? new Uint8Array(d.iconPng) : null,
      coverPng: d.coverPng ? new Uint8Array(d.coverPng) : null,
      productCodesBin: d.productCodesBin ? new Uint8Array(d.productCodesBin) : null,
      keys: LIBORBIS_KEYS,
      log,
    });
    const buf = r.pkg.buffer.slice(0, r.totalSize);
    self.postMessage({ done: true, pkg: buf, size: r.totalSize }, [buf]);
  } catch (err) {
    self.postMessage({ done: false, error: String((err && err.stack) || err) });
  }
};
