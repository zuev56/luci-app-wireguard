#!/usr/bin/env python3
# Живой раунд Add/Delete пира через UI.
# Мутация: создаёт временного пира 'zz_probe_tmp' в UCI-дельте rpcd и удаляет его.
# Печатаем только количества и булевы значения; реальные ключи/имена — нет.
#
# Запуск (нужны playwright и chromium-headless-shell):
#   LUCI_USER=... LUCI_PASS=... python3 tests/add-delete-check.py
# Переменные окружения:
#   LUCI_USER, LUCI_PASS — обязательны (учётная запись LuCI);
#   LUCI_BASE  — адрес роутера, по умолчанию https://192.168.1.1;
#   LUCI_IFACE — имя интерфейса WireGuard, по умолчанию wg0.
import os
import sys

from playwright.sync_api import sync_playwright

user = os.environ.get('LUCI_USER', '').strip()
pw = os.environ.get('LUCI_PASS', '').strip()
if not user or not pw:
    sys.exit('Задайте переменные окружения LUCI_USER и LUCI_PASS')

BASE = os.environ.get('LUCI_BASE', 'https://192.168.1.1').rstrip('/')
IFACE = os.environ.get('LUCI_IFACE', 'wg0')
EDIT = BASE + '/cgi-bin/luci/admin/vpn/wireguard/edit/' + IFACE
PROBE = 'zz_probe_tmp'

results = []


def check(name, ok, info=''):
    results.append((name, bool(ok)))
    print(('PASS ' if ok else 'FAIL ') + name + ((' | ' + info) if info else ''))


with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    ctx = browser.new_context(ignore_https_errors=True, viewport={'width': 1366, 'height': 900})
    page = ctx.new_page()
    page.goto(BASE + '/cgi-bin/luci/', wait_until='networkidle')
    page.fill('#luci_username', user)
    page.fill('#luci_password', pw)
    page.click('button.btn')
    page.wait_for_load_state('networkidle')

    page.goto(EDIT, wait_until='networkidle')
    n0 = page.locator('.wg-peer-del').count()
    check('До: пиров на странице', n0 == 3, f'блоков Delete: {n0}')

    # ADD: ввод имени + клик «Добавить пира» (отправка формы)
    name_in = page.locator('.wg-create-sep input.cbi-section-create-name')
    name_in.fill(PROBE)
    name_in.dispatch_event('keyup')
    page.wait_for_timeout(150)
    add_btn = page.locator('.wg-create-sep input.cbi-button-add')
    add_btn.click()
    page.wait_for_load_state('networkidle')
    page.wait_for_timeout(500)

    # имена пиров: <h3> перед нодой пира; нода — предыдущий сосед блока Delete
    names_js = """() => [...document.querySelectorAll('.wg-peer-del')].map(d => {
        const node = d.previousElementSibling;
        const h = node && node.previousElementSibling;
        return h ? h.textContent.trim() : '';
    })"""
    heads = page.evaluate(names_js)
    probe_upper = PROBE.upper()
    check('Add: пира стало 4', len(heads) == 4, f'голов: {len(heads)}')
    check('Add: новый пир виден в списке', probe_upper in [h.upper() for h in heads])

    # DELETE: кнопка Delete у нового пира (блок wg-peer-del под его полями)
    removed = page.evaluate("""(probe) => {
        const probeUp = probe.toUpperCase();
        const dels = [...document.querySelectorAll('.wg-peer-del')];
        const d = dels.find(x => {
            const node = x.previousElementSibling;
            const h = node && node.previousElementSibling;
            return h && h.textContent.trim().toUpperCase() === probeUp;
        });
        if (!d) return 'no-head';
        const del = d.querySelector('input[type="submit"]');
        if (!del) return 'no-button';
        del.click();
        return 'clicked';
    }""", PROBE)
    check('Delete: кнопка найдена и нажата', removed == 'clicked', f'итог: {removed}')
    page.wait_for_load_state('networkidle')
    page.wait_for_timeout(500)

    heads2 = page.evaluate(names_js)
    check('Delete: пиров снова 3', len(heads2) == 3, f'голов: {len(heads2)}')
    check('Delete: временного пира больше нет',
          probe_upper not in [h.upper() for h in heads2])
    check('Delete: исходные 3 пира на месте',
          sorted(h.upper() for h in heads if h.upper() != probe_upper)
          == sorted(h.upper() for h in heads2))

    browser.close()

fails = [r[0] for r in results if not r[1]]
print(f'ИТОГ Add/Delete: {len(results) - len(fails)}/{len(results)} PASS')
sys.exit(1 if fails else 0)
