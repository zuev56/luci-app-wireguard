# luci-app-wireguard

**Этот текст также доступен на: [English](README.en.md)**

Кастомное приложение LuCI «WireGuard» — подменю **VPN → WireGuard** для OpenWrt,
по образцу подменю OpenVPN.

Возможности страницы:

- список WireGuard-интерфейсов; создание, редактирование, удаление;
- параметры интерфейса: имя, описание, включение/отключение, порт
  прослушивания, приватный и публичный ключи, IP-адреса, MTU, зона firewall;
- генерация ключей (через штатный rpcd-объект `luci.wireguard`);
- пиры: публичный ключ, pre-shared key (опционально), AllowedIPs,
  endpoint (хост:порт), PersistentKeepalive, включение/отключение.

Данные хранятся в штатном UCI (`/etc/config/network`, протокол `wireguard`),
поэтому netifd и `wireguard-tools` работают как обычно, штатный редактор
интерфейсов (Network → Interfaces) и это приложение работают с одними
и теми же данными и не конфликтуют. Штатная страница Status → WireGuard
(пакет `luci-proto-wireguard`) сохраняется.

## Требования

- OpenWrt 25.12.6 (проверено на NanoPi R2S, rockchip/armv8);
- пакеты: `luci-lua-runtime`, `luci-compat`, `luci-proto-wireguard`
  (ставятся через `apk`, штатные репозитории OpenWrt 25.12).

## Установка

Скопируйте 7 файлов репозитория на роутер, соблюдая пути установки
(каталоги `controller/` и `model/cbi/` — это каталоги репозитория;
пути справа — пути на роутере):

```sh
# каталог для шаблона страницы правки пира на роутере может отсутствовать
ssh root@<роутер> 'mkdir -p /usr/lib/lua/luci/view/wireguard-edit'
scp -O controller/wireguard.lua                 root@<роутер>:/usr/lib/lua/luci/controller/wireguard.lua
scp -O model/cbi/wireguard.lua                  root@<роутер>:/usr/lib/lua/luci/model/cbi/wireguard.lua
scp -O model/cbi/wireguard-new.lua              root@<роутер>:/usr/lib/lua/luci/model/cbi/wireguard-new.lua
scp -O model/cbi/wireguard-edit.lua             root@<роутер>:/usr/lib/lua/luci/model/cbi/wireguard-edit.lua
scp -O root/usr/lib/lua/luci/view/wireguard-edit/tsection.htm
                                                root@<роутер>:/usr/lib/lua/luci/view/wireguard-edit/tsection.htm
scp -O root/usr/share/rpcd/acl.d/luci-custom-wireguard.json
                                                root@<роутер>:/usr/share/rpcd/acl.d/luci-custom-wireguard.json
scp -O root/usr/lib/lua/luci/i18n/wireguard.ru.lmo
                                                root@<роутер>:/usr/lib/lua/luci/i18n/wireguard.ru.lmo
```

Ключ `scp -O` нужен, чтобы новый OpenSSH использовал старый протокол SCP
(совместимость со старыми сборками dropbear на роутере).

На роутере уберите возврат каретки у ТЕКСТОВЫХ файлов (файлы могли быть
перенесены с Windows, где строки заканчиваются на `\r\n`) — бинарный
`wireguard.ru.lmo` обрабатывать НЕ нужно — и обновите LuCI:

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

После этого в LuCI (VPN → WireGuard) появится подменю «WireGuard».
После повторного входа в LuCI подменю гарантированно на месте.

## Удаление (откат)

Удалите те же 7 файлов, сбросьте кэш и перезапустите rpcd:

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

Конфигурация интерфейсов WireGuard при этом не затрагивается — она остаётся
в штатном `/etc/config/network` и остаётся доступной через Network → Interfaces
и Status → WireGuard.

## Внимание: sysupgrade

Эти файлы установлены вручную и **пропадут после sysupgrade** (обновления
прошивки). Чтобы сохранить приложение, упакуйте файлы в архив и сохраните
его вместе с настройками (например, через каталог `/lib/upgrade/keep.d/`
и скрипт восстановления в `/etc/rc.local`) — этот способ не описан в
репозитории и остаётся на усмотрение владельца роутера.

## Тесты

В каталоге `tests/` — регрессионные тесты задачи UX страницы правки:

- `step1-test.lua`, `step2-test.lua`, `step3-render-test.lua` — Lua-тесты
  модели (инверсия Флага «Выключить интерфейс», сортировка пиров без учёта
  регистра, рендер страницы). Запуск на роутере при установленных файлах
  приложения: `lua tests/step1-test.lua` и т.д. Все изменения UCI — только
  в памяти процесса (без save/commit), `/etc/config/network` не изменяется.
- `browser-check.py` — живые браузерные проверки страницы правки в режиме
  только чтение (рендер, JS, вёрстка, мобильный viewport; скриншоты в
  `SHOT_DIR`). Нужны `playwright` и `chromium-headless-shell`:
  `LUCI_USER=... LUCI_PASS=... python3 tests/browser-check.py`.
- `add-delete-check.py` — живой раунд создания и удаления временного пира
  `zz_probe_tmp` через UI, с полным откатом UCI-дельты в конце.

Учётные данные LuCI передаются только через переменные окружения
`LUCI_USER`/`LUCI_PASS` и никогда не печатаются; адреса, имена интерфейсов
и каталог скриншотов настраиваются через `LUCI_BASE`, `LUCI_IFACE`,
`SHOT_DIR`.

## Скриншоты

Кадры обрезаны до интерфейса; в кадре правки показан временный тестовый
интерфейс с тестовыми данными (реальные ключи и адреса не используются).

| Русский | English |
|---|---|
| ![Меню VPN: подменю «WireGuard» без суффикса](screenshots/ru-01-menu-vpn.png) | ![VPN menu: «WireGuard» submenu without suffix](screenshots/en-01-menu-vpn.png) |
| ![Список WireGuard-интерфейсов](screenshots/ru-02-interface-list.png) | ![WireGuard interface list](screenshots/en-02-interface-list.png) |
| ![Форма создания интерфейса](screenshots/ru-03-create-form.png) | ![Create interface form](screenshots/en-03-create-form.png) |
| ![Форма правки интерфейса с секцией «Пиры»](screenshots/ru-04-edit-form-peers.png) | ![Edit interface form with Peers section](screenshots/en-04-edit-form-peers.png) |

## Замечания

- Интерфейс приложения двуязычный: при языке LuCI «русский» (или русском
  `Accept-Language`) строки берутся из каталога переводов
  `/usr/lib/lua/luci/i18n/wireguard.ru.lmo`; при английском языке выводится
  английский текст, зашитый в код. Источник каталога —
  `root/usr/lib/lua/luci/i18n/wireguard.ru.po` (бинарный `.lmo` собран из
  него; формат — собственный бинарный формат LuCI `.lmo`, не GNU `.mo`).
  Заголовок подменю — «WireGuard» без суффиксов на обоих языках.
- Часть строк (например, «Равноправные узлы», «Закрытый ключ») берётся из
  штатного каталога LuCI `base.ru.lmo` — значения в них намеренно совпадают
  со штатными, чтобы интерфейс не «расходился» с другими страницами LuCI.
- Приватные ключи хранятся в конфиге роутера как в штатном LuCI
  (доступ только у root); в интерфейсе поле приватного ключа — password.
- Приложение не изменяет существующие пакеты и конфиги; откат — удаление
  добавленных файлов (см. выше).