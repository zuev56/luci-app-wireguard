# luci-app-wireguard

**Этот текст также доступен на: [English](README.en.md)**

Кастомное приложение LuCI «WireGuard» — подменю **VPN → WireGuard** для OpenWrt,
по образцу подменю OpenVPN.

Возможности страницы:

- список WireGuard-интерфейсов; создание, редактирование, удаление;
- параметры интерфейса: имя, описание, включение/отключение, порт
  прослушивания, приватный и публичный ключи, IP-адреса, MTU, зона firewall;
- генерация ключей (через штатный rpcd-объект `luci.wireguard`);
- пиры: табличный список на странице интерфейса (имя, описание, адрес в
  туннеле, маршруты клиента, состояние) с кнопками **Edit**,
  **Download .conf** (файл конфигурации клиента + QR-код) и **Delete**;
  создание и редактирование пира — на отдельных страницах;
- параметры пира: публичный ключ, приватный ключ (masked-поле), pre-shared
  key (опционально), AllowedIPs, маршруты клиента, endpoint (хост:порт),
  PersistentKeepalive, включение/отключение.

## Структура страниц

- `/admin/vpn/wireguard` — список WireGuard-интерфейсов (штатный CBI Table);
- `/admin/vpn/wireguard/new` — создание интерфейса;
- `/admin/vpn/wireguard/edit/<iface>` — страница интерфейса: параметры +
  **табличный список пиров** с кнопками Edit / Download .conf / Delete и
  кнопкой «Создать пира» вверху списка;
- `/admin/vpn/wireguard/edit/<iface>/newpeer` — **отдельная страница
  создания пира** (поле «имя пира» + все параметры пира; после создания —
  переход на страницу интерфейса). Имя `newpeer` в этом сегменте URL —
  **зарезервированное**: создать пира с именем `newpeer` нельзя
  (отклоняется валидатором имени, иначе конфликт маршрута). При открытии
  страницы пара ключей генерируется автоматически (ubus
  `luci.wireguard generateKeyPair`) и подставляется в поля
  `public_key`/`private_key`; автозаполнение браузера в форме подавлено
  (`autocomplete`);
- `/admin/vpn/wireguard/edit/<iface>/<peer>` — **отдельная страница правки
  пира** (все параметры пира, Save / Save & Apply);
- маршруты `del/<sid>`, `genkey/<sid>`, `getconf/<peer>` — служебные
  (удаление интерфейса, генерация ключей, конфигурация клиента для
  Download .conf).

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

Скопируйте 14 файлов репозитория на роутер, соблюдая пути установки
(каталоги `controller/`, `model/cbi/` и `root/` — каталоги репозитория;
пути справа — пути на роутере):

```sh
# каталоги для шаблонов страниц на роутере могут отсутствовать
ssh root@<роутер> 'mkdir -p /usr/lib/lua/luci/view/wireguard-edit \
                        /usr/lib/lua/luci/view/wireguard-peer-edit \
                        /usr/lib/lua/luci/view/wireguard-peer-new \
                        /usr/lib/lua/luci/view/wireguard-new'
scp -O controller/wireguard.lua                 root@<роутер>:/usr/lib/lua/luci/controller/wireguard.lua
scp -O model/cbi/wireguard.lua                  root@<роутер>:/usr/lib/lua/luci/model/cbi/wireguard.lua
scp -O model/cbi/wireguard-new.lua              root@<роутер>:/usr/lib/lua/luci/model/cbi/wireguard-new.lua
scp -O model/cbi/wireguard-edit.lua             root@<роутер>:/usr/lib/lua/luci/model/cbi/wireguard-edit.lua
scp -O model/cbi/wireguard-peer.lua             root@<роутер>:/usr/lib/lua/luci/model/cbi/wireguard-peer.lua
scp -O model/cbi/wireguard-peer-edit.lua        root@<роутер>:/usr/lib/lua/luci/model/cbi/wireguard-peer-edit.lua
scp -O model/cbi/wireguard-peer-new.lua         root@<роутер>:/usr/lib/lua/luci/model/cbi/wireguard-peer-new.lua
scp -O root/usr/lib/lua/luci/view/wireguard-edit/map.htm
                                                root@<роутер>:/usr/lib/lua/luci/view/wireguard-edit/map.htm
scp -O root/usr/lib/lua/luci/view/wireguard-edit/confmodal.htm
                                                root@<роутер>:/usr/lib/lua/luci/view/wireguard-edit/confmodal.htm
scp -O root/usr/lib/lua/luci/view/wireguard-peer-edit/map.htm
                                                root@<роутер>:/usr/lib/lua/luci/view/wireguard-peer-edit/map.htm
scp -O root/usr/lib/lua/luci/view/wireguard-peer-new/form.htm
                                                root@<роутер>:/usr/lib/lua/luci/view/wireguard-peer-new/form.htm
scp -O root/usr/lib/lua/luci/view/wireguard-new/form.htm
                                                root@<роутер>:/usr/lib/lua/luci/view/wireguard-new/form.htm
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

Если обновляетесь с версии до задачи 012 — удалите устаревший шаблон
`/usr/lib/lua/luci/view/wireguard-edit/tsection.htm` (в текущей версии
он не используется).

После этого в LuCI (VPN → WireGuard) появится подменю «WireGuard».
После повторного входа в LuCI подменю гарантированно на месте.

## Удаление (откат)

Удалите те же 14 файлов, сбросьте кэш и перезапустите rpcd:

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

В каталоге `tests/` — регрессионные тесты:

- `t012-step1-test.lua`, `t012-step2-test.lua`, `t012-step3-table-test.lua`
  — Lua-харнесс-тесты задачи 012 (страница правки пира, страница создания
  пира, табличный список пиров). Запуск на роутере при установленных
  файлах приложения: `lua /tmp/<файт>.lua` (предварительно скопировать).
  Все мутирующие вызовы UCI (save/commit/sys.call) — записывающие заглушки;
  тестовые секции создаются и удаляются самим тестом.
- `step1-test.lua`, `step2-test.lua`, `step3-conf-btn-test.lua`,
  `step3-render-test.lua` — исторические тесты задач 010/011 (предыдущая
  inline-структура страницы пиров); `step3-render-test.lua` помечен
  устаревшим (заменён на `t012-step3-table-test.lua`).
- `browser-check.py` — живые браузерные проверки в режиме только чтение:
  табличный список пиров на странице интерфейса, кнопки Edit /
  Download .conf / Delete (без сабмитов), модалка конфига с QR и
  скачиванием .conf, страницы правки и создания пира, EN-локаль
  (скриншоты в `SHOT_DIR`). Нужны `playwright` и
  `chromium-headless-shell`:
  `LUCI_USER=... LUCI_PASS=... python3 tests/browser-check.py`.
- `add-delete-check.py` — живой раунд создания и удаления временного пира
  `zz_probe_tmp` через UI (устарел: ориентирован на предыдущую
  inline-структуру страницы пиров до задачи 012).

Учётные данные LuCI передаются только через переменные окружения
`LUCI_USER`/`LUCI_PASS` и никогда не печатаются; адреса, имена интерфейсов
и каталог скриншотов настраиваются через `LUCI_BASE`, `LUCI_IFACE`,
`SHOT_DIR`.

## Скриншоты

Кадры обрезаны до интерфейса; вид — после задачи 015 (эталон LuCI 25.12).
Кадр ru/en-01 — меню VPN с подменю «WireGuard»; ru/en-02 — список
интерфейсов (кнопка «Создать интерфейс» под таблицей, колонка действий
«Изменить»/«Удалить»); ru/en-03 — форма создания интерфейса (кнопки
«Создать интерфейс» и «Назад к обзору»); ru/en-04 — табличный список пиров
на странице интерфейса (задача 012): колонки имя / описание / адрес в
туннеле / маршруты клиента / состояние + кнопки Edit, Download .conf,
Delete, эталонный блок действий страницы. В кадрах реальный интерфейс wg0
(имена пиров и адреса туннеля — значения конфигурации, не секреты; ключи в
кадры не попадают — поля ключей затираются перед съёмкой).

| Русский | English |
|---|---|
| ![Меню VPN: подменю «WireGuard» без суффикса](screenshots/ru-01-menu-vpn.png) | ![VPN menu: «WireGuard» submenu without suffix](screenshots/en-01-menu-vpn.png) |
| ![Список WireGuard-интерфейсов](screenshots/ru-02-interface-list.png) | ![WireGuard interface list](screenshots/en-02-interface-list.png) |
| ![Форма создания интерфейса](screenshots/ru-03-create-form.png) | ![Create interface form](screenshots/en-03-create-form.png) |
| ![Табличный список пиров на странице интерфейса](screenshots/ru-04-edit-form-peers.png) | ![Peer table on the interface page](screenshots/en-04-edit-form-peers.png) |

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