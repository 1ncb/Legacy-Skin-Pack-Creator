# PCK Skin Editor + PS4 DLC Builder

**Live: https://1ncb.github.io/Legacy-Skin-Pack-Creator/**

A browser-only tool for Minecraft: Legacy Edition (PS4-style) skin packs:

1. **Editor** — open / edit / save `.pck` skin packs: rename packs (32-language `localisation.loc`), edit pack IDs, add / replace / delete skins, `ANIM` / `FREE` property handling, "Randomise IDs".
2. **Build DLC (.pkg)** — turns the edited pack into an installable, fake-signed PS4 DLC package right in the browser. No backend, no network requests, everything stays on your device.

## Use it

- **Online:** open the live link above and load a `.pck`. The Build DLC box appears once a pack is loaded.
- **Offline:** save the page and the `.js` / `.css` files next to it (`git clone` this repo works) and open `index.html` from disk. Without a web server the worker falls back to a main-thread build — same result, the page just pauses for the second or two the build takes.

Output: `SkinPack-pack<packId>-v<version>.pkg`. Versions auto-bump per pack (stored in `localStorage`); updates of the same pack ID should always get the higher version, so leave the version field empty for rebuilds.

### DLC icon note

The PS4 is picky about `icon0.png`. The tool previews the chosen icon and re-encodes anything that is not a plain 512×512 PNG through a canvas (contain-fit, centred, transparent background) before it goes into the package — the preview always shows the exact bytes that end up in the pkg.

## How it works

The Build DLC feature is a JavaScript port of the package-building part of [OpenOrbis LibOrbisPkg](https://github.com/OpenOrbis/LibOrbisPkg) (LGPL-3.0); this port is a derivative work and is likewise released under the LGPL-3.0. Pure JS crypto (SHA-256, HMAC, AES-CBC/XTS, RSA-2048 via `BigInt`), a full PFS image writer and the PKG container are implemented in `crypto.js` / `pfs.js` / `pkg.js`, with the keys extracted from LibOrbisPkg's published `Keys.cs` (`keys.js`). The build runs in a Web Worker assembled from those files (`worker.js` + `build-ui.js`).

The output was verified byte-identical against the C# `PkgTool.Core pkg_build` reference for multiple test cases, and passes `pkg_validate --verbose` (25/25 OK) and `pkg_listentries` identically.

## Files

| File | Purpose |
|---|---|
| `index.html` | Editor UI + Build DLC UI (page shell) |
| `style.css` (inlined in `index.html`) | Flat retro pixel theme |
| `silkscreen.css` | Silkscreen pixel font (embedded, OFL 1.1) |
| `keys.js`, `crypto.js`, `pfs.js`, `pkg.js` | Builder core (LibOrbisPkg port) |
| `build-ui.js` | Build DLC UI logic + worker assembly |
| `worker.js` | Worker entry point |

## Disclaimer

Unofficial community tool. Not affiliated with Mojang, Microsoft or Sony. For use on jailbroken consoles you own; always keep a backup of the original `.pck`. Big-endian packs (Xbox 360 / PS3 / Wii U) are not supported.

UI font: [Silkscreen](https://fonts.google.com/specimen/Silkscreen) by Jason Kottke (OFL 1.1).

