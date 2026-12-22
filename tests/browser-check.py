#!/usr/bin/env python3
# Живые браузерные проверки страницы правки пира LuCI WireGuard.
# Режим ТОЛЬКО ЧТЕНИЕ: мутации UCI не выполняются (ввод имени в поле создания —
# только клиентский ввод, форма НЕ отправляется). Учётные данные читаются из
# переменных окружения LUCI_USER/LUCI_PASS и НИКОГДА не печатаются.
# Имена/IP пиров не печатаются.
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

from playwright.sync_api import sync_playwright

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
    return ('favicon' in text) or ('Failed to load resource' in text)


JS_NODE_OPACITY = """() => {
    const i = document.querySelector('.wg-peer-del input[name^="cbi.rts"]');
    if (!i) return null;
    const bits = i.name.split(/\\./);
    const node = document.getElementById('cbi-' + bits[2] + '-' + bits[3]);
    return node ? getComputedStyle(node).opacity : null;
}"""

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    # locale='ru-RU': язык страницы LuCI зависит от локали браузера, а проверки
    # ниже ожидают русские строки (headless Chromium по умолчанию — en-US).
    ctx = browser.new_context(ignore_https_errors=True, locale='ru-RU',
                              viewport={'width': 1366, 'height': 900})
    page = ctx.new_page()
    page.on('console', lambda m: console_errors.append(m.text) if m.type == 'error' and not is_noise(m.text) else None)
    page.on('pageerror', lambda e: console_errors.append(str(e)))

    # --- вход в LuCI ---
    page.goto(BASE + '/cgi-bin/luci/', wait_until='networkidle')
    page.fill('#luci_username', user)
    page.fill('#luci_password', pw)
    page.click('button.btn')
    page.wait_for_load_state('networkidle')
    login_gone = page.locator('#luci_password').count() == 0
    check('Вход в LuCI успешен', login_gone,
          'форма входа исчезла' if login_gone else 'форма входа всё ещё видна')

    # --- страница правки ---
    # Ошибки консоли считаем только на странице правки: на лендинге после входа
    # LuCI есть шум «uci/get Access denied» от чужого виджета (не относится к 010).
    console_errors.clear()
    resp = page.goto(EDIT, wait_until='networkidle')
    status = resp.status if resp else None
    check('Страница правки отдаётся (HTTP 200)', status == 200, f'status={status}')

    peers = page.locator('.wg-peer-del')
    n = peers.count()
    check('Блоки Delete пиров отрисованы (.wg-peer-del)', n >= 1, f'количество: {n}')

    # п.8 — сортировка списка пиров (сами имена не печатаем).
    # Имя пира — <h3> перед нодой пира; нода — предыдущий сосед блока Delete.
    titles = page.evaluate("""() => [...document.querySelectorAll('.wg-peer-del')].map(d => {
        const node = d.previousElementSibling;
        const h = node && node.previousElementSibling;
        return h ? h.textContent.trim() : '';
    })""")
    check('П.8: список пиров отсортирован по имени', titles == sorted(titles),
          f'заголовков: {len(titles)}')

    # п.3 (поздняя правка) — кнопка Delete внизу блока пира (под его полями),
    # в одной колонке с текстбоксами: начало кнопки по X совпадает с первым
    # текстовым полем пира
    ok3 = True
    detail3 = ''
    for i in range(n):
        info = peers.nth(i).evaluate("""el => {
            const node = el.previousElementSibling;
            const nb = node ? node.getBoundingClientRect() : null;
            const btn = el.querySelector('input[type="submit"]').getBoundingClientRect();
            const inp = node ? node.querySelector('input[type="text"]').getBoundingClientRect() : null;
            return { btnLeft: btn.left, btnTop: btn.top,
                     inpLeft: inp ? inp.left : null,
                     nodeBottom: nb ? nb.bottom : null };
        }""")
        below = info['nodeBottom'] is not None and info['btnTop'] >= info['nodeBottom'] - 1
        col = info['inpLeft'] is not None and abs(info['btnLeft'] - info['inpLeft']) <= 5
        if not (below and col):
            ok3 = False
            detail3 = f'блок {i}: под полями={below}, колонка полей={col}'
            break
    check('П.3: кнопка Delete внизу блока пира, в одной колонке с текстбоксами', ok3,
          f'проверено блоков: {n}' + ((' | ' + detail3) if detail3 else ''))

    # hover-затемление ноды пира (обработчик cbi.js)
    first_del = peers.nth(0).locator('input[type="submit"]')
    first_del.hover()
    page.wait_for_timeout(250)
    op_hover = page.evaluate(JS_NODE_OPACITY)
    page.mouse.move(5, 5)
    page.wait_for_timeout(250)
    op_after = page.evaluate(JS_NODE_OPACITY)
    check('Hover по Delete затемняет ноду пира (0.5) и снимает затемнение',
          op_hover == '0.5' and op_after in ('1', ''),
          f'при наведении: {op_hover}, после: {op_after}')

    # п.2 — блок создания пира
    sep = page.locator('.wg-create-sep')
    check('П.2: блок создания пира существует', sep.count() == 1)
    bt = page.evaluate("() => { const s = document.querySelector('.wg-create-sep'); return s ? getComputedStyle(s).borderTopWidth : null; }")
    check('П.2: отделительная линия блока видна', bt not in (None, '0px'),
          f'border-top-width: {bt}')
    x_create = page.evaluate("() => { const e = document.querySelector('.wg-create-sep .cbi-value-field'); const r = e && e.getBoundingClientRect(); return r ? Math.round(r.x) : null; }")
    x_normal = page.evaluate("() => { const els = [...document.querySelectorAll('.cbi-section-node .cbi-value-field')]; const e = els.find(x => x.getBoundingClientRect().width > 0); const r = e && e.getBoundingClientRect(); return r ? Math.round(r.x) : null; }")
    aligned = x_create is not None and x_normal is not None and abs(x_create - x_normal) <= 4
    check('П.2: поле создания в той же колонке, что и остальные поля', aligned,
          f'x создания: {x_create}, x обычного поля: {x_normal}')
    lbl = page.locator('.wg-create-sep .cbi-value-title')
    check('П.2: подпись блока «Новый пир»', lbl.count() == 1 and lbl.first.inner_text().strip() == 'Новый пир')

    # кнопка Add: подпись, блокировка до ввода имени, активация (JS, без отправки)
    add_btn = page.locator('.wg-create-sep input.cbi-button-add')
    # перевод «Add peer» в wireguard.ru.po: «Добавить узел (peer)»
    check('Кнопка Add подписана «Добавить узел (peer)»',
          add_btn.count() == 1 and add_btn.get_attribute('value') == 'Добавить узел (peer)')
    check('Кнопка Add заблокирована до ввода имени', add_btn.is_disabled())
    name_in = page.locator('.wg-create-sep input.cbi-section-create-name')
    name_in.fill('probe_check')  # только клиентский ввод, форма НЕ отправляется
    name_in.dispatch_event('keyup')  # обработчик cbi.js (строка 60) сидит на keyup
    page.wait_for_timeout(150)
    check('JS: кнопка Add активируется после ввода имени', not add_btn.is_disabled())
    name_in.fill('')
    name_in.dispatch_event('keyup')
    page.wait_for_timeout(150)
    check('JS: кнопка Add снова блокируется при очистке имени', add_btn.is_disabled())

    # пп.5/6 — чекбоксы «Включить интерфейс» / «Включить пира».
    # Разметка LuCI (cbi-checkbox): у чекбокса пустой внутренний label, а заголовок —
    # отдельный .cbi-value-title с for=<div-обёртке>, поэтому get_by_label не
    # работает; ищем чекбоксы по имени опции (.disabled), заголовки — по тексту.
    flags = page.evaluate("""() => {
        const boxes = [...document.querySelectorAll('input[type=checkbox]')]
            .filter(e => e.name.endsWith('.disabled'));
        return { count: boxes.length, allChecked: boxes.every(e => e.checked) };
    }""")
    check('П.5/П.6: чекбокс-флаг у интерфейса и у каждого пира', flags['count'] == n + 1,
          f'флагов: {flags["count"]}, ожидалось: {n + 1}')
    check('П.5/П.6: все флаги включены (галочки стоят)', flags['allChecked'])
    t_if = page.locator('text=Включить интерфейс').count()
    t_pe = page.locator('text=Включить пира').count()
    check('П.5/П.6: заголовки «Включить интерфейс» (1) и «Включить пира» (по числу пиров)',
          t_if == 1 and t_pe == n, f'интерфейс: {t_if}, пиры: {t_pe}/{n}')

    # п.7 — отступы подсказок по правилам CSS страницы: базово margin-top:0;
    # 4px — после текстовых/парольных полей, комбобоксов (select) и у публичных
    # ключей (DummyValue), чтобы подсказка не прилипала к полю (правки 009/010).
    desc_info = page.evaluate("""() => [...document.querySelectorAll('.cbi-value-description')].map(e => {
        const field = e.closest('.cbi-value-field');
        const val = e.closest('.cbi-value');
        const afterInput = !!(field && field.querySelector('input[type="text"],input[type="password"]'));
        const hasSelect = !!(field && field.querySelector('select'));
        const isPubKey = !!(val && (val.id || '').endsWith('-public_key'));
        return { mt: getComputedStyle(e).marginTop,
                 want: (afterInput || hasSelect || isPubKey) ? '4px' : '0px' };
    })""")
    bad = [d for d in desc_info if d['mt'] != d['want']]
    check('П.7: отступы подсказок соответствуют CSS (0px; 4px после текстовых полей, комбобоксов и у публичных ключей)',
          len(desc_info) > 0 and not bad,
          f'подсказок: {len(desc_info)}, отклонений: {len(bad)}')
    style_ok = page.evaluate("() => [...document.querySelectorAll('style')].some(s => s.textContent.includes('#cbi-network'))")
    check('П.7: CSS-блок страницы со scope #cbi-network присутствует', style_ok)

    # п.1 (рендер) — masked-поле приватного ключа: у интерфейса и у каждого пира
    peer_pwd = page.evaluate("""() => {
        const dels = [...document.querySelectorAll('.wg-peer-del')];
        return dels.map(d => {
            const node = d.previousElementSibling;
            return node ? !!node.querySelector('input[type="password"]') : false;
        });
    }""")
    check('П.1: у каждого пира есть masked-поле приватного ключа',
          len(peer_pwd) == n and all(peer_pwd), f'пиров с полем: {sum(peer_pwd)}/{n}')
    if_priv = page.evaluate("""() => {
        const dels = [...document.querySelectorAll('.wg-peer-del')];
        const peerNodes = new Set(dels.map(d => d.previousElementSibling).filter(Boolean));
        return [...document.querySelectorAll('input[type="password"]')]
            .filter(e => !peerNodes.has(e.closest('.cbi-section-node')))
            .some(e => e.value.length > 0);
    }""")
    check('П.1: приватный ключ интерфейса отображается masked-полем (значение не проверяется)', if_priv)

    # мобильный viewport (отдельный контекст с той же сессией)
    state = ctx.storage_state()
    mctx = browser.new_context(ignore_https_errors=True, storage_state=state,
                               locale='ru-RU', viewport={'width': 390, 'height': 844})
    mp = mctx.new_page()
    mp.goto(EDIT, wait_until='networkidle')
    overflow = mp.evaluate("() => document.documentElement.scrollWidth - document.documentElement.clientWidth")
    check('Мобильный viewport (390px): нет горизонтального переполнения', overflow <= 1,
          f'переполнение: {overflow}px')
    # поздняя правка: на мобильном кнопка Delete привязана к левому краю
    # (та же координата X, что у текстовых полей) и не во всю ширину
    minfo = mp.evaluate("""() => {
        const el = document.querySelector('.wg-peer-del');
        const node = el.previousElementSibling;
        const btn = el.querySelector('input[type="submit"]').getBoundingClientRect();
        const inp = node.querySelector('input[type="text"]').getBoundingClientRect();
        const blk = el.getBoundingClientRect();
        return { btnLeft: btn.left, inpLeft: inp.left,
                 btnW: btn.width, blkW: blk.width };
    }""")
    mok = (abs(minfo['btnLeft'] - minfo['inpLeft']) <= 5
           and minfo['btnW'] < minfo['blkW'] * 0.9)
    check('Мобильный viewport (390px): кнопка Delete у левого края, не во всю ширину', mok,
          f"кнопка x={minfo['btnLeft']:.0f}, поле x={minfo['inpLeft']:.0f}, "
          f"ширина {minfo['btnW']:.0f} из {minfo['blkW']:.0f}px блока")
    mp.screenshot(path=str(SHOT / 'mobile.png'), full_page=True)
    mctx.close()

    # скриншоты для просмотра пользователем (содержат реальные имена пиров)
    page.screenshot(path=str(SHOT / 'desktop-full.png'), full_page=True)
    peers.nth(0).screenshot(path=str(SHOT / 'peer-delete.png'))
    page.locator('.wg-create-sep').screenshot(path=str(SHOT / 'create-block.png'))

    check('Ошибок консоли нет', len(console_errors) == 0, f'ошибок: {len(console_errors)}')
    for e in console_errors[:5]:
        print('  console error:', e[:200])

    browser.close()

fails = [r[0] for r in results if not r[1]]
print(f'ИТОГ: {len(results) - len(fails)}/{len(results)} PASS')
if fails:
    print('Провалено:', ', '.join(fails))
sys.exit(1 if fails else 0)
