# luci-app-wireguard

**Read this in other languages: [Русский](README.md)**

Custom LuCI "WireGuard" app — the **VPN → WireGuard** submenu for OpenWrt,
modeled after the OpenVPN submenu.

Page features:

- list of WireGuard interfaces; create, edit, delete;
- interface parameters: name, description, enable/disable, listen port,
  private and public keys, IP addresses, MTU, firewall zone;
- key generation (via the standard rpcd object `luci.wireguard`);
- peers: public key, pre-shared key (optional), AllowedIPs, endpoint
  (host:port), PersistentKeepalive, enable/disable.

Data is stored in the standard UCI (`/etc/config/network`, protocol
`wireguard`), so netifd and `wireguard-tools` work as usual; the standard
interface editor (Network → Interfaces) and this app operate on the same
data and do not conflict. The standard Status → WireGuard page (package
`luci-proto-wireguard`) is preserved.

## Requirements

- OpenWrt 25.12.6 (tested on NanoPi R2S, rockchip/armv8);
- packages: `luci-lua-runtime`, `luci-compat`, `luci-proto-wireguard`
  (installed via `apk` from the standard OpenWrt 25.12 repositories).

## Installation

Copy the 7 files of this repository to the router, preserving the install
paths (the `controller/` and `model/cbi/` directories are repository
directories; the paths on the right are the router paths):

```sh
# the directory for the peer edit page template may not exist on the router
ssh root@<router> 'mkdir -p /usr/lib/lua/luci/view/wireguard-edit'
scp -O controller/wireguard.lua                 root@<router>:/usr/lib/lua/luci/controller/wireguard.lua
scp -O model/cbi/wireguard.lua                  root@<router>:/usr/lib/lua/luci/model/cbi/wireguard.lua
scp -O model/cbi/wireguard-new.lua              root@<router>:/usr/lib/lua/luci/model/cbi/wireguard-new.lua
scp -O model/cbi/wireguard-edit.lua             root@<router>:/usr/lib/lua/luci/model/cbi/wireguard-edit.lua
scp -O root/usr/lib/lua/luci/view/wireguard-edit/tsection.htm
                                                root@<router>:/usr/lib/lua/luci/view/wireguard-edit/tsection.htm
scp -O root/usr/share/rpcd/acl.d/luci-custom-wireguard.json
                                                root@<router>:/usr/share/rpcd/acl.d/luci-custom-wireguard.json
scp -O root/usr/lib/lua/luci/i18n/wireguard.ru.lmo
                                                root@<router>:/usr/lib/lua/luci/i18n/wireguard.ru.lmo
```

The `scp -O` flag makes the new OpenSSH use the old SCP protocol
(compatibility with old dropbear builds on the router).

On the router, strip carriage returns from the TEXT files (the files may
have been transferred from Windows, where lines end with `\r\n`) — do NOT
process the binary `wireguard.ru.lmo` — and refresh LuCI:

```sh
sed -i 's/\r$//' \
  /usr/lib/lua/luci/controller/wireguard.lua \
  /usr/lib/lua/luci/model/cbi/wireguard.lua \
  /usr/lib/lua/luci/model/cbi/wireguard-new.lua \
  /usr/lib/lua/luci/model/cbi/wireguard-edit.lua \
  /usr/lib/lua/luci/view/wireguard-edit/tsection.htm \
  /usr/share/rpcd/acl.d/luci-custom-wireguard.json
rm -f /tmp/luci-indexcache.*.json
/etc/init.d/rpcd restart
```

After this, the "WireGuard" submenu appears in LuCI (VPN → WireGuard).
After logging in to LuCI again the submenu is guaranteed to be in place.

## Removal (rollback)

Delete the same 7 files, reset the cache and restart rpcd:

```sh
rm -f \
  /usr/lib/lua/luci/controller/wireguard.lua \
  /usr/lib/lua/luci/model/cbi/wireguard.lua \
  /usr/lib/lua/luci/model/cbi/wireguard-new.lua \
  /usr/lib/lua/luci/model/cbi/wireguard-edit.lua \
  /usr/lib/lua/luci/view/wireguard-edit/tsection.htm \
  /usr/share/rpcd/acl.d/luci-custom-wireguard.json \
  /usr/lib/lua/luci/i18n/wireguard.ru.lmo
rmdir /usr/lib/lua/luci/view/wireguard-edit 2>/dev/null
rm -f /tmp/luci-indexcache.*.json
/etc/init.d/rpcd restart
```

The WireGuard interface configuration is not affected — it stays in the
standard `/etc/config/network` and remains accessible via Network →
Interfaces and Status → WireGuard.

## Warning: sysupgrade

These files are installed manually and **will be lost after sysupgrade**
(firmware updates). To keep the app, pack the files into an archive and
keep it together with the configuration (e.g. via a `/lib/upgrade/keep.d/`
entry and a restore script in `/etc/rc.local`) — this approach is not
documented in this repository and is left to the router owner.

## Tests

The `tests/` directory contains regression tests for the edit page UX task:

- `step1-test.lua`, `step2-test.lua`, `step3-render-test.lua` — Lua tests
  of the model (inversion of the "Disable interface" flag, case-insensitive
  peer sorting, page rendering). Run on the router with the app files
  installed: `lua tests/step1-test.lua` etc. All UCI changes are in-process
  memory only (no save/commit); `/etc/config/network` is not modified.
- `browser-check.py` — live read-only browser checks of the edit page
  (rendering, JS, layout, mobile viewport; screenshots to `SHOT_DIR`).
  Requires `playwright` and `chromium-headless-shell`:
  `LUCI_USER=... LUCI_PASS=... python3 tests/browser-check.py`.
- `add-delete-check.py` — a live create-and-delete round of a temporary
  peer `zz_probe_tmp` through the UI, with a full UCI-delta rollback at
  the end.

LuCI credentials are passed only via the `LUCI_USER`/`LUCI_PASS`
environment variables and are never printed; the address, interface name
and screenshot directory are configurable via `LUCI_BASE`, `LUCI_IFACE`,
`SHOT_DIR`.

## Screenshots

The shots are cropped to the interface; the edit shot shows a temporary
test interface with test data (no real keys or addresses are used).

| Русский | English |
|---|---|
| ![VPN menu, Russian: «WireGuard» submenu without suffix](screenshots/ru-01-menu-vpn.png) | ![VPN menu: «WireGuard» submenu without suffix](screenshots/en-01-menu-vpn.png) |
| ![WireGuard interface list, Russian](screenshots/ru-02-interface-list.png) | ![WireGuard interface list](screenshots/en-02-interface-list.png) |
| ![Create interface form, Russian](screenshots/ru-03-create-form.png) | ![Create interface form](screenshots/en-03-create-form.png) |
| ![Edit interface form with Peers section, Russian](screenshots/ru-04-edit-form-peers.png) | ![Edit interface form with Peers section](screenshots/en-04-edit-form-peers.png) |

## Notes

- The app interface is bilingual: with the LuCI language set to Russian
  (or a Russian `Accept-Language`) the strings are taken from the
  translation catalog `/usr/lib/lua/luci/i18n/wireguard.ru.lmo`; with the
  English language the English text embedded in the code is shown. The
  catalog source is `root/usr/lib/lua/luci/i18n/wireguard.ru.po` (the
  binary `.lmo` is built from it; the format is LuCI's own binary `.lmo`
  format, not GNU `.mo`). The submenu title is "WireGuard" without any
  suffix in both languages.
- Some strings (e.g. "Peers" → «Равноправные узлы», "Private key" →
  «Закрытый ключ») come from the standard LuCI catalog `base.ru.lmo` —
  the values there are deliberately identical to the standard ones so the
  interface does not "drift apart" from other LuCI pages.
- Private keys are stored in the router configuration as in standard LuCI
  (root access only); in the UI the private key field is a password field.
- The app does not modify existing packages or configurations; rollback is
  the removal of the added files (see above).