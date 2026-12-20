# Legacy Skin Pack Creator

**Make custom skin packs for Minecraft: PlayStation 4 Edition (Legacy Console Edition) and turn them into installable DLC, entirely in your browser.**

**Use it here: https://1ncb.github.io/Legacy-Skin-Pack-Creator/**

No server, no account, no installs. Everything runs on your own device and the page makes no network requests. It works on a phone, so you can make a pack, build it and send it to your console without a PC.

> Unofficial community tool. Not affiliated with Mojang, Microsoft or Sony. It is for jailbroken consoles and for your own legally obtained copy of the game. Do not share game files or packages you do not have the right to share.

---

## What it does

* **Skin pack editor:** open a `.pck` skin pack or start a new one. Add, replace, rename, delete and export skins. Set the pack's name (written into all 32 languages) and its pack ID.
* **DLC builder:** one button turns your pack into a fake-signed PS4 DLC `.pkg` that a jailbroken console's package installer accepts. No PC, no command line, no extra tools.
* **Several packs side by side:** every pack ID makes its own DLC, so you can install as many custom packs as you like.
* **Updates:** build the same pack ID again with a higher version and it installs over the old one. The version number goes up by itself.
* **Safe IDs:** "Randomise IDs" gives your pack a random pack ID and skin IDs, so packs from different people do not clash.
* **Skin checks:** only 64x64 and 64x32 PNGs are accepted, and the engine's texture-size flag is set to match the image automatically.

## What you need

* A **jailbroken PS4** with a package installer (a GoldHEN-style homebrew installer).
* **Minecraft: PlayStation 4 Edition**, tested with the EU version (`CUSA00265`).
* Skin images as PNG files, 64x64 or 64x32.
* Any modern browser (tested on Android Chrome-based browsers and desktop).

## Quick start

1. Open the site.
2. Press **New pack** (or **Open .pck** to continue a pack you saved earlier).
3. Type a **pack name**. Leave the pack ID as it is, or press **Randomise IDs** for a fresh one.
4. Press **Add skin PNG(s)** and pick your skins. Give each one a name.
5. Press **Build DLC (.pkg)**. Optionally pick a 512x512 PNG as the DLC's menu icon first.
6. Download the `.pkg`. It is named `SkinPack-pack<PACKID>-v<VERSION>.pkg`.
7. Also press **Save .pck** and keep that file: it is your editable copy of the pack. Reopen it later to change the pack.
8. Copy the `.pkg` to your PS4 and install it with your package installer.
9. **Completely close Minecraft** and start it again. Your pack appears in the skins menu.

## Updating a pack

1. Open the `.pck` you saved, make your changes, and press **Build DLC (.pkg)** again.
2. Keep the **same pack ID**. The page raises the version for you (01.01, 01.02, ...).
3. Install the new `.pkg` over the old one and restart the game.

The version counter is remembered in your browser. If you build the same pack from a different browser or device, type a higher version into the **Version** box yourself. The console only accepts an update with a higher version than the installed one.

## Making more than one pack

Give each pack its **own pack ID** (use **Randomise IDs**). Different IDs become different DLCs and sit side by side. The same ID is treated as an update of the same pack.

## Skin tips

* **Size:** 64x64 (modern layout) or 64x32 (old layout). Anything else is rejected.
* **Slim arms:** choose "Slim/Alex" in the skin's model dropdown for 3-pixel arms.
* **Names:** the name box on each skin is what the game shows.
* **Free flag:** the editor marks skins as free ("FREE=1") so the game does not treat them as locked purchases. New skins get it automatically; "Mark all skins free" applies it to the whole pack.
* **Texture-size flag:** the `ANIM` property carries a "this is a 64x64 texture" bit. A 64x32 skin with that bit set renders as garbage. The editor corrects this on add, replace and save and tells you when it did.

## Advanced settings

Under the build section you can change:

| Setting | Default | Use |
|---|---|---|
| Title ID | `CUSA00265` | The game's title ID. Change it for other regions. |
| Content ID prefix | `EP4433-CUSA00265_00` | First 19 characters of the game's content ID. Change it for other regions. |
| DLC title | pack name | The name the PS4 shows for the DLC. |
| Version | automatic | Force a specific version like `01.07`. |
| Icon | generated placeholder | Optional 512x512 PNG for the DLC icon in the PS4 menus. |

Other regions use a different title ID and content ID prefix. Only the EU version has been tested; you can find yours in the game's `param.sfo`.

## Known limitations

* **PS4 only.** Packs from Xbox 360, PS3 and Wii U use a different byte order and are rejected with a clear message.
* **No pack thumbnail.** The game's pack-list picture comes from files shipped with the base game, which a DLC cannot add. Custom packs show without one. (The DLC icon you can set only affects the PS4's own menus.)
* **Pack name is the same in every language.** The editor writes your name into all language slots.
* **Only the EU build has been tested.** Other regions should work with the right title ID and prefix, but this is unconfirmed.
* **Only skin packs.** Texture packs, mash-up packs and other DLC types are not supported.
* **Multiplayer is untested.** Whether other players see your custom skins in online or LAN sessions has not been confirmed. They may need the same pack installed. If you test it, please report what you find.

## Troubleshooting

* **The pack does not appear:** close the game completely and start it again. Check that the installer finished without an error.
* **The installer refuses the package:** the version is not higher than the installed one. Raise it, or let the page bump it.
* **A skin looks scrambled:** it is probably a 64x32 image flagged as 64x64. Save the pack again (the editor corrects the flag), rebuild and update.
* **Skins repeat in the list:** this is how the game's carousel wraps when a pack has only a few skins.
* **Two of my packs clash:** they share a pack ID. Press **Randomise IDs** on one of them and rebuild.
* **A "pack ID" error:** it must be a whole number.

## How it works

* **The `.pck`:** a little-endian container holding a pack-info entry (`PACKID`), a 32-language `localisation.loc`, and a nested `Skins.pck` with the skin PNGs and their properties (`DISPLAYNAME`, `ANIM`, `FREE`, ...). The editor reads and writes it. Opening and saving without changes gives a byte-identical file.
* **The DLC:** content ID = `<prefix>-CS<PACKID padded to 14 digits>`. The pack is stored in the package at `Orbis/DLC/Custom Skin Pack <last 8 characters of the label>/SkinsCustom.pck`. That folder is where the game looks for DLC packs. Placing the file at the root or under `Orbis/CU/DLC/` did not work in testing.
* **The package:** a `pkg_ps4_ac_data` package, fake-signed, with the same layout the OpenOrbis `PkgTool.Core` produces. The builder is a JavaScript port of the package-building part of LibOrbisPkg (the PKG container, the inner and outer PFS images, and all crypto in pure JS) and runs in a Web Worker so the page stays responsive.
* **Verification:** the JavaScript builder was compared against the real LibOrbisPkg code compiled from source. For test packs from a few KB up to over 1 MB, with and without icons and with non-ASCII titles, the output was **byte-for-byte identical** to `PkgTool.Core pkg_build`, and passed its `pkg_validate`. The author installed the resulting packages on a console and the packs and skins work in game.

## Run it locally

It is a single HTML file. Download `pck-skin-editor-build.html` and open it in a browser, or serve the folder:

```
python3 -m http.server 8000
```

then open `http://localhost:8000/`. It works offline.

## Credits and licence

* **Licence: LGPL-3.0.** The DLC builder is a derivative work of [OpenOrbis LibOrbisPkg](https://github.com/OpenOrbis/LibOrbisPkg) (LGPL-3.0, by Maxton and contributors), including its published fake-package key material. This project is therefore released under the **GNU Lesser General Public License v3.0**. See `LICENSE`. If you change and redistribute it, keep the licence and the upstream attribution.
* **File-format knowledge** comes from the Legacy Edition modding community, in particular [PCK Studio](https://github.com/PhoenixARC/-PCK-Studio) by PhoenixARC and contributors. This project does not contain PCK Studio's code.
* **Font:** [Silkscreen](https://fonts.google.com/specimen/Silkscreen) by Jason Kottke, SIL Open Font License 1.1, embedded so the page stays offline.
* "Minecraft" is a trademark of Mojang AB / Microsoft. "PlayStation" is a trademark of Sony Interactive Entertainment. This project is not endorsed by or associated with any of them.

## Contributing

Bug reports and pull requests are welcome. Useful things to test and report: other regions' title IDs and content prefixes, other firmware and installers, and anything the game does with unusual pack contents. When reporting a problem, say which game region and package installer you use and what you did.
