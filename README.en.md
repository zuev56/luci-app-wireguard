# luci-app-wireguard

**Read this in other languages: [Русский](README.md)**

Custom LuCI "WireGuard" app — the **VPN → WireGuard** submenu for OpenWrt,
modeled after the OpenVPN submenu.

Page features:

- list of WireGuard interfaces; create, edit, delete;
- interface parameters: name, description, enable/disable, listen port,
  private and public keys, IP addresses, MTU, firewall zone;
- key generation (via the standard rpcd object `luci.wireguard`);
- peers: a table on the interface page (name, description, tunnel address,
  client routes, state) with **Edit**, **Download .conf** (client
  configuration file + QR code) and **Delete** buttons; peer creation and
  editing happen on separate pages;
- peer parameters: public key, private key (masked field), pre-shared key
  (optional), AllowedIPs, client routes, endpoint (host:port),
  PersistentKeepalive, enable/disable.

## Page structure

- `/admin/vpn/wireguard` — list of WireGuard interfaces (standard CBI
  Table);
- `/admin/vpn/wireguard/new` — create an interface;
- `/admin/vpn/wireguard/edit/<iface>` — interface page: parameters +
  **peer table** with Edit / Download .conf / Delete buttons and a
  "Create peer" button above the list;
- `/admin/vpn/wireguard/edit/<iface>/newpeer` — **separate peer creation
  page** (peer name field + all peer parameters; after creation — redirect
  to the interface page). The name `newpeer` in this URL segment is
  **reserved**: a peer named `newpeer` cannot be created (rejected by the
  name validator, otherwise the route would conflict). When the page is
  opened, a key pair is generated automatically (ubus
  `luci.wireguard generateKeyPair`) and filled into the `public_key`/
  `private_key` fields; browser autofill in the form is suppressed
  (`autocomplete`);
- `/admin/vpn/wireguard/edit/<iface>/<peer>` — **separate peer edit page**
  (all peer parameters, Save / Save & Apply);
- the `del/<sid>`, `genkey/<sid>`, `getconf/<peer>` routes are service
  routes (interface deletion, key generation, client configuration for
  Download .conf).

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

Copy the 14 files of this repository to the router, preserving the install
paths (the `controller/`, `model/cbi/` and `root/` directories are
repository directories; the paths on the right are the router paths):

```sh
# the directories for the page templates may not exist on the router
ssh root@<router> 'mkdir -p /usr/lib/lua/luci/view/wireguard-edit \
                        /usr/lib/lua/luci/view/wireguard-peer-edit \
                        /usr/lib/lua/luci/view/wireguard-peer-new \
                        /usr/lib/lua/luci/view/wireguard-new'
scp -O controller/wireguard.lua                 root@<router>:/usr/lib/lua/luci/controller/wireguard.lua
scp -O model/cbi/wireguard.lua                  root@<router>:/usr/lib/lua/luci/model/cbi/wireguard.lua
scp -O model/cbi/wireguard-new.lua              root@<router>:/usr/lib/lua/luci/model/cbi/wireguard-new.lua
scp -O model/cbi/wireguard-edit.lua             root@<router>:/usr/lib/lua/luci/model/cbi/wireguard-edit.lua
scp -O model/cbi/wireguard-peer.lua             root@<router>:/usr/lib/lua/luci/model/cbi/wireguard-peer.lua
scp -O model/cbi/wireguard-peer-edit.lua        root@<router>:/usr/lib/lua/luci/model/cbi/wireguard-peer-edit.lua
scp -O model/cbi/wireguard-peer-new.lua         root@<router>:/usr/lib/lua/luci/model/cbi/wireguard-peer-new.lua
scp -O root/usr/lib/lua/luci/view/wireguard-edit/map.htm
                                                root@<router>:/usr/lib/lua/luci/view/wireguard-edit/map.htm
scp -O root/usr/lib/lua/luci/view/wireguard-edit/confmodal.htm
                                                root@<router>:/usr/lib/lua/luci/view/wireguard-edit/confmodal.htm
scp -O root/usr/lib/lua/luci/view/wireguard-peer-edit/map.htm
                                                root@<router>:/usr/lib/lua/luci/view/wireguard-peer-edit/map.htm
scp -O root/usr/lib/lua/luci/view/wireguard-peer-new/form.htm
                                                root@<router>:/usr/lib/lua/luci/view/wireguard-peer-new/form.htm
scp -O root/usr/lib/lua/luci/view/wireguard-new/form.htm
                                                root@<router>:/usr/lib/lua/luci/view/wireguard-new/form.htm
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
  /usr/lib/lua/luci/model/cbi/wireguard-peer.lua \
  /usr/lib/lua/luci/model/cbi/wireguard-peer-edit.lua \
  /usr/lib/lua/luci/model/cbi/wireguard-peer-new.lua \
  /usr/lib/lua/luci/view/wireguard-edit/map.htm \
  /usr/lib/lua/luci/view/wireguard-edit/confmodal.htm \
  /usr/lib/lua/luci/view/wireguard-peer-edit/map.htm \
  /usr/lib/lua/luci/view/wireguard-peer-new/form.htm \
  /usr/lib/lua/luci/view/wireguard-new/form.htm \
  /usr/share/rpcd/acl.d/luci-custom-wireguard.json
rm -f /tmp/luci-indexcache.*.json
/etc/init.d/rpcd restart
```

If you are upgrading from a version older than task 012, remove the
obsolete template `/usr/lib/lua/luci/view/wireguard-edit/tsection.htm`
(it is not used by the current version).

After this, the "WireGuard" submenu appears in LuCI (VPN → WireGuard).
After logging in to LuCI again the submenu is guaranteed to be in place.

## Removal (rollback)

Delete the same 14 files, reset the cache and restart rpcd:

```sh
rm -f \
  /usr/lib/lua/luci/controller/wireguard.lua \
  /usr/lib/lua/luci/model/cbi/wireguard.lua \
  /usr/lib/lua/luci/model/cbi/wireguard-new.lua \
  /usr/lib/lua/luci/model/cbi/wireguard-edit.lua \
  /usr/lib/lua/luci/model/cbi/wireguard-peer.lua \
  /usr/lib/lua/luci/model/cbi/wireguard-peer-edit.lua \
  /usr/lib/lua/luci/model/cbi/wireguard-peer-new.lua \
  /usr/lib/lua/luci/view/wireguard-edit/map.htm \
  /usr/lib/lua/luci/view/wireguard-edit/confmodal.htm \
  /usr/lib/lua/luci/view/wireguard-peer-edit/map.htm \
  /usr/lib/lua/luci/view/wireguard-peer-new/form.htm \
  /usr/lib/lua/luci/view/wireguard-new/form.htm \
  /usr/share/rpcd/acl.d/luci-custom-wireguard.json \
  /usr/lib/lua/luci/i18n/wireguard.ru.lmo
rmdir /usr/lib/lua/luci/view/wireguard-edit 2>/dev/null
rmdir /usr/lib/lua/luci/view/wireguard-peer-edit 2>/dev/null
rmdir /usr/lib/lua/luci/view/wireguard-peer-new 2>/dev/null
rmdir /usr/lib/lua/luci/view/wireguard-new 2>/dev/null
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

The `tests/` directory contains regression tests:

- `t012-step1-test.lua`, `t012-step2-test.lua`, `t012-step3-table-test.lua`
  — Lua harness tests of task 012 (peer edit page, peer creation page,
  peer table). Run on the router with the app files installed:
  `lua /tmp/<file>.lua` (copy the file first). All mutating UCI calls
  (save/commit/sys.call) are writing stubs; test sections are created and
  removed by the test itself.
- `step1-test.lua`, `step2-test.lua`, `step3-conf-btn-test.lua`,
  `step3-render-test.lua` — historical tests of tasks 010/011 (the previous
  inline peer page structure); `step3-render-test.lua` is marked obsolete
  (replaced by `t012-step3-table-test.lua`).
- `browser-check.py` — live read-only browser checks: the peer table on
  the interface page, Edit / Download .conf / Delete buttons (no submits),
  the conf modal with QR and .conf download, peer edit and create pages,
  EN locale (screenshots to `SHOT_DIR`). Requires `playwright` and
  `chromium-headless-shell`:
  `LUCI_USER=... LUCI_PASS=... python3 tests/browser-check.py`.
- `add-delete-check.py` — a live create-and-delete round of a temporary
  peer `zz_probe_tmp` through the UI (obsolete: targets the previous
  inline peer page structure from before task 012).

LuCI credentials are passed only via the `LUCI_USER`/`LUCI_PASS`
environment variables and are never printed; the address, interface name
and screenshot directory are configurable via `LUCI_BASE`, `LUCI_IFACE`,
`SHOT_DIR`.

## Screenshots

The shots are cropped to the interface; the look is post-task 015 (LuCI
25.12 reference). Shot ru/en-01 — the VPN menu with the «WireGuard»
submenu; ru/en-02 — the interface list (the «Create interface» button
below the table, the Edit/Delete actions column); ru/en-03 — the create
interface form (the «Create interface» and «Back to overview» buttons);
ru/en-04 — the peer table on the interface page (task 012): columns name /
description / tunnel address / client routes / state + Edit, Download .conf,
Delete buttons, plus the reference page-actions block. The shots show the
real wg0 interface (peer names and tunnel addresses are configuration
values, not secrets; keys are not in the shots — the key fields are wiped
before capturing).

| Русский | English |
|---|---|
| ![VPN menu, Russian: «WireGuard» submenu without suffix](screenshots/ru-01-menu-vpn.png) | ![VPN menu: «WireGuard» submenu without suffix](screenshots/en-01-menu-vpn.png) |
| ![WireGuard interface list, Russian](screenshots/ru-02-interface-list.png) | ![WireGuard interface list](screenshots/en-02-interface-list.png) |
| ![Create interface form, Russian](screenshots/ru-03-create-form.png) | ![Create interface form](screenshots/en-03-create-form.png) |
| ![Peer table on the interface page, Russian](screenshots/ru-04-edit-form-peers.png) | ![Peer table on the interface page](screenshots/en-04-edit-form-peers.png) |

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