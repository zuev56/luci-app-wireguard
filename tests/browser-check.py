#!/usr/bin/env python3
# Живые браузерные проверки LuCI WireGuard ПОСЛЕ задачи 012:
# табличный список пиров на странице интерфейса + отдельные страницы
# правки (edit/<iface>/<peer>) и создания (edit/<iface>/newpeer) пира.
#
# Режим ТОЛЬКО ЧТЕНИЕ: POST-сабмиты создания/удаления/сохранения на боевом
# роутере ЗАПРЕЩЕНЫ (commit_handler выполняет реальные uci:commit +
# ifdown/ifup). Разрешены только GET-переходы и скачивание .conf
# (getconf — чтение). Кнопки Delete и Save НЕ нажимаются.
#
# Учётные данные читаются из переменных окружения LUCI_USER/LUCI_PASS и
# НИКОГДА не печатаются. Значения ключей не печатаются; перед скриншотом
# страницы правки пира значения полей ключей затираются в DOM (клиентский
# вызов, на сервере ничего не меняется).
#
# Запуск (нужны playwright и chromium-headless-shell):
#   LUCI_USER=... LUCI_PASS=... python3 tests/browser-check.py
# Переменные окружения:
#   LUCI_USER, LUCI_PASS — обязательны (учётная запись LuCI);
#   LUCI_BASE  — адрес роутера, по умолчанию https://192.168.1.1;
#   LUCI_IFACE — имя интерфейса WireGuard, по умолчанию wg0;
#   SHOT_DIR   — каталог скриншотов, по умолчанию ./screenshots.

import os
import pathlib
import sys

from playwright.sync_api import sync_playwright, TimeoutError as PWTimeout

user = os.environ.get('LUCI_USER', '').strip()
pw = os.environ.get('LUCI_PASS', '').strip()
if not user or not pw:
    sys.exit('Задайте переменные окружения LUCI_USER и LUCI_PASS')

BASE = os.environ.get('LUCI_BASE', 'https://192.168.1.1').rstrip('/')
IFACE = os.environ.get('LUCI_IFACE', 'wg0')
EDIT = BASE + '/cgi-bin/luci/admin/vpn/wireguard/edit/' + IFACE
SHOT = pathlib.Path(os.environ.get('SHOT_DIR', 'screenshots'))
SHOT.mkdir(parents=True, exist_ok=True)

results = []


def check(name, ok, info=''):
    results.append((name, bool(ok)))
    print(('PASS ' if ok else 'FAIL ') + name + ((' | ' + info) if info else ''))


console_errors = []


def is_noise(text):
    # «Failed to load resource» (403/404 на ресурсах) и RPC -32002 «Access
    # denied» от чужих виджетов LuCI-ядра — шум, не связанный с приложением.
    return (('favicon' in text)
            or ('Failed to load resource' in text)
            or ('RPC call to' in text and '-32002' in text))


with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    # locale='ru-RU': язык страницы LuCI зависит от локали браузера, а
    # проверки ниже ожидают русские строки (headless Chromium по умолчанию
    # — en-US).
    ctx = browser.new_context(ignore_https_errors=True, locale='ru-RU',
                              viewport={'width': 1366, 'height': 900})
    page = ctx.new_page()
    page.on('console', lambda m: console_errors.append(m.text) if m.type == 'error' and not is_noise(m.text) else None)
    page.on('pageerror', lambda e: console_errors.append(str(e)) if not is_noise(str(e)) else None)

    # --- вход в LuCI ---
    page.goto(BASE + '/cgi-bin/luci/', wait_until='networkidle')
    page.fill('#luci_username', user)
    page.fill('#luci_password', pw)
    page.click('button.btn')
    page.wait_for_load_state('networkidle')
    login_gone = page.locator('#luci_password').count() == 0
    check('Вход в LuCI успешен', login_gone,
          'форма входа исчезла' if login_gone else 'форма входа всё ещё видна')

    # --- страница интерфейса с табличным списком пиров ---
    resp = page.goto(EDIT, wait_until='networkidle')
    status = resp.status if resp else None
    check('Страница интерфейса edit/<iface> отдаётся (HTTP 200)', status == 200,
          f'status={status}')

    rows = page.locator('tr.cbi-section-table-row')
    n = rows.count()
    check('Таблица пиров: строки отрисованы', n >= 1, f'строк: {n}')

    # Заголовки колонок на RU (порядок — дизайн-раздел plan.md задачи 012)
    heads = page.evaluate("""() => [...document.querySelectorAll('table.cbi-section-table th, .cbi-section-table thead th')]
        .map(e => e.textContent.trim()).filter(Boolean)""")
    want_heads = ['Имя', 'Описание', 'Адрес в туннеле', 'Маршруты клиента',
                  'Состояние', 'Скачать .conf', 'Удаление']
    check('Заголовки колонок на RU присутствуют',
          all(h in heads for h in want_heads), f'заголовков: {len(heads)}')

    # Кнопка Edit в каждой строке → edit/<iface>/<peer>
    edit_btns = page.locator('input.cbi-button-edit')
    edit_ok = edit_btns.count() == n
    hrefs = []
    for i in range(edit_btns.count()):
        oc = edit_btns.nth(i).get_attribute('onclick') or ''
        hrefs.append(oc)
    url_ok = all(f'/admin/vpn/wireguard/edit/{IFACE}/' in h for h in hrefs)
    check('Кнопка Edit в каждой строке ведёт на edit/<iface>/<peer>',
          edit_ok and url_ok, f'кнопок: {edit_btns.count()}, строк: {n}')

    # Имена пиров из URL Edit-кнопок; сортировка без учёта регистра
    peers = [h.split('/edit/' + IFACE + '/')[-1].rstrip("';\"") for h in hrefs]
    check('Список пиров отсортирован по имени без учёта регистра',
          peers == sorted(peers, key=str.upper), f'пиров: {len(peers)}')

    # Delete-сабмиты в каждой строке (НЕ нажимаем!)
    dels = page.locator('input[name^="cbi.rts.network."]')
    del_ok = dels.count() == n
    state_ok = page.evaluate("""() => [...document.querySelectorAll('input[name^="cbi.rts.network."]')]
        .every(e => (e.getAttribute('onclick') || '').includes("cbi_state='del-section'"))""")
    check('Delete-сабмит cbi.rts.network.<peer> в каждой строке (cbi_state=del-section)',
          del_ok and state_ok, f'сабмитов: {dels.count()}')

    # Кнопки «Скачать .conf» в каждой строке
    btns = page.locator('.wg-conf-btn')
    check('Кнопка «Скачать .conf» (.wg-conf-btn) в каждой строке',
          btns.count() == n, f'кнопок: {btns.count()}, строк: {n}')
    btn0 = btns.first
    check('Кнопка .wg-conf-btn: type=button, data-url → getconf',
          btn0.get_attribute('type') == 'button'
          and '/admin/vpn/wireguard/getconf' in (btn0.get_attribute('data-url') or ''))
    check('Кнопка активна всегда (список вне форм ввода, dirty-tracking не нужен)',
          not btn0.is_disabled())

    # Кнопка «Создать пира» → edit/<iface>/newpeer
    create = page.locator(f'a.cbi-button-add[href$="/newpeer"]')
    check('Кнопка «Создать пира» ведёт на edit/<iface>/newpeer',
          create.count() == 1, f'ссылок: {create.count()}')
    check('Подпись кнопки создания на RU — «Создать пира»',
          create.count() == 1 and create.first.inner_text().strip() == 'Создать пира')

    # Старая inline-разметка пиров отсутствует
    old_markup = page.evaluate("""() => ({
        cts: document.querySelectorAll('[name^="cbi.cts"]').length,
        peerdel: document.querySelectorAll('.wg-peer-del').length,
        createsep: document.querySelectorAll('.wg-create-sep').length })""")
    check('Старая inline-разметка пиров (cbi.cts / .wg-peer-del / .wg-create-sep) отсутствует',
          old_markup['cts'] == 0 and old_markup['peerdel'] == 0
          and old_markup['createsep'] == 0, str(old_markup))

    # Модалка конфига: оверлей создаётся динамически (скрипт confmodal),
    # в исходном DOM его нет — проверяем наличие скрипта с closeModal.
    modal_html = page.evaluate("""() => ({
        script: [...document.querySelectorAll('script')].some(s => (s.textContent || '').includes('closeModal')),
        preoverlay: document.querySelectorAll('.wg-conf-modal-overlay').length })""")
    check('Скрипт модалки конфига (confmodal, closeModal) подключён на странице',
          modal_html['script'] and modal_html['preoverlay'] == 0, str(modal_html))

    # Состояния: RU-локаль — «включено»/«отключено» (перевод enabled/disabled)
    states = page.evaluate("""() => [...document.querySelectorAll('tr.cbi-section-table-row')]
        .map(r => [...r.querySelectorAll('td')].map(td => td.textContent.trim()))
        .map(t => t.filter(x => x === 'enabled' || x === 'disabled'
                             || x === 'включено' || x === 'отключено').length)""")
    check('Колонка «Состояние»: enabled/disabled (включено/отключено) в каждой строке',
          len(states) == n and all(s == 1 for s in states))

    # --- скачивание .conf через модалку (только чтение) ---
    dialogs = []
    page.on('dialog', lambda d: (dialogs.append(d.message), d.dismiss()))
    success_idx = -1
    err_pairs = []
    for i in range(btns.count()):
        dialogs.clear()
        btns.nth(i).click()
        try:
            page.locator('.wg-conf-modal').wait_for(state='visible', timeout=4000)
            success_idx = i
            break
        except PWTimeout:
            derr = btns.nth(i).get_attribute('data-error')
            err_pairs.extend((derr, d) for d in dialogs)
    check('Модалка «Конфигурация пира» открылась (пир с ключом)', success_idx >= 0,
          ('номер кнопки: %d' % (success_idx + 1)) if success_idx >= 0
          else 'ни одна кнопка не открыла окно')
    if err_pairs:
        err_ok = all(d == e for e, d in err_pairs)
        check('Пиры без ключа → alert с текстом data-error', err_ok,
              ('alerts: %d' % len(err_pairs)) if err_ok
              else 'расхождение: ожидалось %r, получено %r' % (err_pairs[0][0], err_pairs[0][1]))
    else:
        check('Пиры без ключа → alert с текстом data-error', True,
              'среди пиров роутера нет пиров без ключа')

    if success_idx >= 0:
        modal = page.locator('.wg-conf-modal')
        check('Модальное окно на странице ровно одно', modal.count() == 1)
        mtitle = modal.locator('h3').first.inner_text().strip()
        check('Заголовок окна на RU — «Конфигурация пира <пир>»',
              mtitle.startswith('Конфигурация пира'), mtitle)
        qr = modal.locator('.wg-conf-qr svg')
        qr.wait_for(state='attached', timeout=10000)
        check('QR-код отрисован (SVG внутри .wg-conf-qr)', qr.count() == 1)

        success_peer = btns.nth(success_idx).get_attribute('data-peer')
        with page.expect_download(timeout=15000) as dl_info:
            modal.locator('.wg-conf-actions button.cbi-button-positive').click()
        dl = dl_info.value
        fname = dl.suggested_filename
        check('Имя скачанного файла — <iface>-<пир>.conf',
              fname == IFACE + '-' + success_peer + '.conf', fname)
        cpath = dl.path()
        conf_txt = open(cpath, encoding='utf-8').read() if cpath else ''
        # Структура конфига; значения ключей НЕ печатаются и не копируются
        struct_ok = all(s in conf_txt for s in
                        ('[Interface]', 'PrivateKey = ', 'Address = ',
                         '[Peer]', 'PublicKey = ', 'Endpoint = ', 'AllowedIPs = '))
        check('.conf валиден по структуре ([Interface]/[Peer]/ключи/Endpoint)', struct_ok)

        page.keyboard.press('Escape')
        page.wait_for_timeout(200)
        check('Окно закрывается по Escape', modal.count() == 0)

    # Скриншот страницы интерфейса с таблицей пиров (RU)
    page.screenshot(path=str(SHOT / 'interface-page.png'), full_page=True)

    # --- страница правки пира edit/<iface>/<peer> (GET, без сабмитов) ---
    peer_page_url = f'{BASE}/cgi-bin/luci/admin/vpn/wireguard/edit/{IFACE}/{success_peer}'
    resp = page.goto(peer_page_url, wait_until='networkidle')
    check('Страница правки пира edit/<iface>/<peer> отдаётся (HTTP 200)',
          resp and resp.status == 200, f'status={resp.status if resp else None}')
    flds = page.evaluate("""() => [...document.querySelectorAll('input[name^="cbid.network."]')]
        .map(e => e.name)""")
    need = ['public_key', 'private_key', 'preshared_key', 'client_allowed_ips',
            'allowed_ips', 'endpoint_host', 'endpoint_port', 'persistent_keepalive']
    check('Форма правки пира содержит все поля (ключи, allowed_ips, endpoint и т.д.)',
          all(any(nm.endswith('.' + k) for nm in flds) for k in need),
          f'полей: {len(flds)}')
    pwd = page.locator('input[type="password"][name$=".private_key"]')
    check('Приватный ключ — masked-поле (password)', pwd.count() == 1)
    save_btns = page.locator('input.cbi-button-save, button.cbi-button-save, '
                             'input.cbi-button-action, input[type="submit"]')
    check('Кнопки сохранения на странице правки присутствуют (НЕ нажимаются)',
          save_btns.count() >= 1, f'сабмитов: {save_btns.count()}')

    # Скриншот страницы правки: значения ключей затираются в DOM перед съёмкой
    page.evaluate("""() => {
        for (const e of document.querySelectorAll('input[name^="cbid.network."]'))
            if (/\\.(public_key|private_key|preshared_key)$/.test(e.name)) e.value = '';
    }""")
    page.screenshot(path=str(SHOT / 'peer-edit-page.png'), full_page=True)

    # --- страница создания пира edit/<iface>/newpeer (GET, без сабмита) ---
    resp = page.goto(EDIT + '/newpeer', wait_until='networkidle')
    check('Страница создания пира edit/<iface>/newpeer отдаётся (HTTP 200)',
          resp and resp.status == 200, f'status={resp.status if resp else None}')
    name_in = page.locator('input[name$=".peer_name"]')
    check('Поле «имя пира» (peer_name) присутствует', name_in.count() == 1)
    check('Поле имени пустое (форма НЕ отправляется)',
          name_in.count() == 1 and (name_in.first.input_value() or '') == '')
    page.screenshot(path=str(SHOT / 'peer-create-page.png'), full_page=True)

    # --- EN-локаль: отдельный контекст с той же сессией ---
    state = ctx.storage_state()
    ectx = browser.new_context(ignore_https_errors=True, storage_state=state,
                               locale='en-US', viewport={'width': 1366, 'height': 900})
    ep = ectx.new_page()
    ep.goto(EDIT, wait_until='networkidle')
    ebtn = ep.locator('.wg-conf-btn').first
    elabel = ebtn.inner_text().strip() if ebtn.count() else ''
    check('EN-локаль — надпись кнопки «Download .conf»', elabel == 'Download .conf', elabel)
    eheads = ep.evaluate("""() => [...document.querySelectorAll('th')].map(e => e.textContent.trim())""")
    # Задача 016, шаг 2: заголовки колонок действий пусты (title обнулён,
    # как в эталоне LuCI 25.12); надпись — на самой кнопке (проверка выше).
    check('EN-локаль — заголовки колонок действий пустые (эталон)',
          'Download .conf' not in eheads and 'Deletion' not in eheads, eheads)
    ectx.close()

    check('Ошибок консоли нет', len(console_errors) == 0, f'ошибок: {len(console_errors)}')
    for e in console_errors[:5]:
        print('  console error:', e[:200])

    browser.close()

fails = [r[0] for r in results if not r[1]]
print(f'ИТОГ: {len(results) - len(fails)}/{len(results)} PASS')
if fails:
    print('Провалено:', ', '.join(fails))
sys.exit(1 if fails else 0)