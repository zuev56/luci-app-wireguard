-- Тест задачи 012, шаг 3: табличный список пиров на странице правки
-- интерфейса (edit/wg0). Заменяет старый tests/step3-render-test.lua
-- (инлайн-блоки пиров удалены). Покрывает:
--   * R1: рендер edit/wg0 — Table-секция пиров: строки всех пиров,
--     заголовки колонок (Name/Description/Tunnel address/Client routes/
--     State/Download .conf/Deletion), сортировка по имени без учёта
--     регистра, кнопка Edit (extedit → edit/wg0/<peer>), ссылка
--     «Создать пира» (→ edit/wg0/newpeer), Delete-сабмит
--     cbi.rts.network.<peer> + cbi_state='del-section', кнопки
--     «Download .conf» (data-peer/data-url), подключение модалки
--     wireguard-edit/confmodal.htm; отсутствие старого инлайн-блока
--     (Add-ветка, cbi.cts., tsection, мёртвый CSS); рендер ничего
--     не записывает;
--   * (задача 015, шаг 3А) проверки обновлены под новый UI (логика та же):
--     m.pageaction=false + эмулированный эталонный блок .cbi-page-actions
--     в map.htm (A3-1), CSS nowrap-фикс A3-2, отсутствие инлайн-CSS
--     в m.description (A3-3), «Создать пира» — блок .cbi-section-create
--     под таблицей, Delete — эталонный <button> в td.cbi-section-actions;
--   * D1: Delete через parse — структурный submit cbi.rts.network.<peer>:
--     uci:delete + uci:save, БЕЗ commit/sys.call/set; пир удаляется из
--     снапшота Table-секции; перерендер той же карты (как делает
--     диспетчер) больше не содержит строку; сообщение «Peer deleted»;
--   * S1: Save-путь не сломан — submit БЕЗ ключей cbi.rts проходит
--     оригинальным Map.parse → uci:save → commit_handler (uci:commit
--     network + ifdown/ifup — всё под записывающими заглушками).
-- Запуск на роутере: /usr/bin/lua /tmp/t012-step3-table-test.lua
--
-- Безопасность (те же правила, что в t012-step1-test.lua):
--   * HTML НЕ печатается (страница содержит ключи) — только счётчики;
--   * commit/apply НЕ выполняются: ucimod.commit/save — записывающие
--     заглушки (реальный commit записал бы /etc/config/network!);
--   * sys.call — заглушка (ifdown/ifup не вызываются);
--   * util.ubus — заглушка, КРОМЕ хоста "uci" (сквозняк к оригиналу);
--   * set/set_list/delete — заглушки-рекордеры, ВЫЗЫВАЮЩИЕ оригинал:
--     изменения живут только в ubus-сессии rpcd (дельта /tmp/.uci/network);
--     в конце теста revert + rm /tmp/.uci/network + сверка md5 конфига;
--   * тестовый пир Test_t012_del создаётся в сессии rpcd и удаляется
--     самим тестом (D1); реальные ключи не читаются и не печатаются.

local fails, passes = 0, 0
local function check(name, cond, extra)
	if cond then
		passes = passes + 1
		print("PASS: " .. name)
	else
		fails = fails + 1
		print("FAIL: " .. name .. (extra and (" — " .. tostring(extra)) or ""))
	end
end

local FORM_PROCEED, FORM_INVALID, FORM_VALID, FORM_CHANGED = 0, -1, 1, 2

-- Задача 015, шаг 3А: буфер вывода объявлен ДО подстановки HTTP-окружения —
-- в него захватывается всё (шаблоны через _G.write, модель через
-- require("luci.http").write → L.print, см. заглушку L.print ниже).
local out = {}

-- ===== Подстановка HTTP-окружения (luci.http → L.http) =====
-- Семантика заглушек — как в http.uc: formvalue(name) — posts[name] как
-- есть; formvaluetable(pref) — к префиксу добавляется «.», ключи БЕЗ
-- префикса, значения tostring().
local posts = {}

_G.L = _G.L or {}
_G.L.http = {
	formvalue = function(self, name) return posts[name] end,
	formvaluetable = function(self, prefix)
		local t = {}
		prefix = (prefix or "") .. "."
		for k, v in pairs(posts) do
			if k:sub(1, #prefix) == prefix then
				t[k:sub(#prefix + 1)] = tostring(v)
			end
		end
		return t
	end,
	getenv = function(self, name) return nil end,
	content = function(self) return "" end,
	prepare_content = function(self, mime) end,
	-- Задача 015, шаг 3А: http.write перехватывается в out — код, вызывающий
	-- L.http.write напрямую, захватывается в html харнесса. (Модель шага 3А
	-- пишет через require("luci.http").write → L.print — см. заглушку
	-- _G.L.print ниже; обе ветки попадают в один буфер out.)
	write = function(self, s) out[#out + 1] = tostring(s) end,
	status = function(self, c, m) end,
	redirect = function(self, u) end,
	close = function(self) end,
	setfilehandler = function(self, cb) end
}

-- Диспетчер: стабильная заглушка; requestargs = { "wg0" } — страница
-- интерфейса (без второго сегмента — делегирования на peer-модели нет).
local disp_stub = {
	context = {
		request = { "admin", "vpn", "wireguard", "edit", "wg0" },
		requestargs = { "wg0" },
		request_path = { "admin", "vpn", "wireguard", "edit", "wg0" },
		-- Задача 015, шаг 3А: реальный dispatcher (luci-lua-runtime) даёт
		-- context.requestpath как алиас L.ctx.request_path (metatable);
		-- шаблон map.htm использует <%=REQUEST_URI%> (template.lua:
		-- disp.build_url(unpack(disp.context.requestpath))) — без алиаса
		-- рендер падал бы на unpack(nil).
		requestpath = { "admin", "vpn", "wireguard", "edit", "wg0" },
		path = "admin/vpn/wireguard/edit/wg0"
	},
	build_url = function(...)
		local t, s = { ... }, "/cgi-bin/luci"
		for _, x in ipairs(t) do s = s .. "/" .. x end
		return s
	end,
	is_authenticated = function() return nil end,
	node = function() return {} end
}
package.loaded["luci.dispatcher"] = disp_stub
_G.L.dispatcher = disp_stub
_G.L.ctx = {
	request_path = { "admin", "vpn", "wireguard", "edit", "wg0" },
	request_args = { "wg0" }
}
_G.L.config = { main = { resourcebase = "/luci-static" } }
_G.L.media = "bootstrap"

-- Захват вывода шаблонов: скомпилированный шаблон вызывает глобальную
-- write(); окружение шаблона резолвит её как _G[key] or L[key] (template.lua).
_G.write = function(s) out[#out + 1] = tostring(s) end

-- Задача 015, шаг 3Б: UI шага 3А (модель wireguard-edit.lua) пишет HTML
-- через require("luci.http").write (блок .cbi-section-create и Delete-
-- кнопки). В прошивке luci.http — обёртка: почти все функции делегируют
-- в L.http:xxx, НО write() вызывает L.print(content) (http.lua:68). Без
-- L.print рендер падал с «attempt to call field 'print' (a nil value)» —
-- падение вызвано исключительно новой markup-записью через http.write,
-- логика не менялась. В боевой среде L.print определяет рантайм
-- (luci-lua-runtime); здесь — захват в тот же буфер out (как _G.write).
_G.L.print = function(s) out[#out + 1] = tostring(s) end

-- ===== Записывающие заглушки (ДО загрузки моделей) =====
-- cursor() возвращает таблицу модуля _M, поэтому подмена полей модуля
-- перехватывает все вызовы (и модели, и хелпера, и тестового кода).
local rec = { commits = {}, saves = {}, syscalls = {}, sets = {}, setlists = {}, dels = {}, ubus = {} }
local function reset_rec()
	rec.commits, rec.saves, rec.syscalls = {}, {}, {}
	rec.sets, rec.setlists, rec.dels, rec.ubus = {}, {}, {}, {}
end

local ucimod = require("luci.model.uci")
local orig_set, orig_set_list, orig_delete = ucimod.set, ucimod.set_list, ucimod.delete
ucimod.commit = function(self, config)
	rec.commits[#rec.commits + 1] = tostring(config)
	return true  -- НИКОГДА не настоящий commit
end
ucimod.save = function(self, config)
	rec.saves[#rec.saves + 1] = tostring(config)
	return true
end
ucimod.set = function(self, config, section, option, ...)
	rec.sets[#rec.sets + 1] = tostring(config) .. ":" .. tostring(section) .. ":" .. tostring(option)
	return orig_set(self, config, section, option, ...)
end
ucimod.set_list = function(self, config, section, option, value)
	rec.setlists[#rec.setlists + 1] = tostring(config) .. ":" .. tostring(section) .. ":" .. tostring(option)
	return orig_set_list(self, config, section, option, value)
end
ucimod.delete = function(self, config, section, option)
	rec.dels[#rec.dels + 1] = tostring(config) .. ":" .. tostring(section) .. ":" .. tostring(option)
	return orig_delete(self, config, section, option)
end
local sysmod = require("luci.sys")
sysmod.call = function(...)
	rec.syscalls[#rec.syscalls + 1] = table.concat({ ... }, " ")
	return 0
end
local utilmod = require("luci.util")
-- ВАЖНО: luci.model.uci в этой прошивке — ubus-обёртка rpcd: ВСЕ операции UCI
-- (чтение и запись) идут через util.ubus("uci", ...). Заглушка перехватывает
-- ТОЛЬКО метод "luci.wireguard" (ветка добора ключей commit_handler), всё
-- остальное — сквозняком к оригиналу, иначе тест «не видел» бы конфиг.
local orig_ubus = utilmod.ubus
utilmod.ubus = function(host, method, ...)
	if host == "uci" then
		return orig_ubus(host, method, ...)
	end
	rec.ubus[#rec.ubus + 1] = tostring(method)
	return nil  -- добор публичного ключа через ubus НЕ выполняем
end

-- ===== i18n (ДО загрузки моделей: msgstr фиксируются при загрузке) =====
require("luci.i18n").setlanguage("ru")
do
	local tr = require("luci.i18n").translate
	local t = tr("Peer deleted")
	if t ~= "Пир удалён" then
		-- Фолбэк: локаль в формате ru_RU
		require("luci.i18n").setlanguage("ru_RU")
		t = tr("Peer deleted")
	end
	check("i18n: RU-переводы загружены", t == "Пир удалён", tostring(t))
end
local translate = require("luci.i18n").translate

-- ===== Константы =====
local SID       = "wg0"
local PEER_TYPE = "wireguard_" .. SID
local VICTIM    = "Test_t012_del"
-- ВАЖНО: URL кнопки Edit — edit/<sid>/<peer> (делегирование в начале модели);
-- extedit модели обязан включать сегмент sid (иначе sid = имя пира).
local EDIT_URL      = "/cgi-bin/luci/admin/vpn/wireguard/edit/" .. SID
local NEWPEER_URL   = EDIT_URL .. "/newpeer"
local GETCONF_URL   = "/cgi-bin/luci/admin/vpn/wireguard/getconf"

-- ===== Окружение UCI =====
local uci0 = require("luci.model.uci").cursor()

-- Реальные пиры интерфейса (имена не печатаются — только счётчики;
-- используются внутри проверок).
local real_peers = {}
uci0:foreach("network", PEER_TYPE, function(s)
	real_peers[#real_peers + 1] = s[".name"]
end)
local N_PEERS = #real_peers
check("окружение: у wg0 есть пиры (" .. N_PEERS .. ")", N_PEERS > 0)

local md5_before = io.popen("md5sum /etc/config/network 2>/dev/null"):read("*l")
md5_before = md5_before and md5_before:match("^(%w+)") or "?"

-- ===== Загрузка моделей =====
-- cbi.load кэша НЕ делает — файл перечитывается (снапшот peers rebuilding).
local cbi = require "luci.cbi"
local function load_model()
	local ok, maps = pcall(cbi.load, "wireguard-edit")
	if not ok then
		print("FATAL: не удалось загрузить модель: " .. tostring(maps))
		uci0:revert("network"); uci0:revert("firewall")
		os.execute("rm -f /tmp/.uci/network /tmp/.uci/firewall")
		os.exit(2)
	end
	return maps[1]
end

-- Table-секция пиров: ищем по шаблону (у Table sectiontype == "table",
-- а НЕ типом UCI-секции — в отличие от старого инлайн-блока).
local function find_table_section(m)
	for _, sec in ipairs(m.children or {}) do
		if sec.template == "cbi/tblsection" then return sec end
	end
end

-- Рендер карты с тем же scope, что и диспетчер (firstmap — первый снимок).
local function render_map(m)
	out = {}
	local ok, err = pcall(function()
		m:render({ readable = true, writable = true, firstmap = true, messages = {} })
	end)
	if not ok then
		print("FATAL: ошибка рендера: " .. tostring(err))
		uci0:revert("network"); uci0:revert("firewall")
		os.execute("rm -f /tmp/.uci/network /tmp/.uci/firewall")
		os.exit(2)
	end
	return table.concat(out)
end

local function count(s, sub)
	local n, pos = 0, 1
	while true do
		local a, b = s:find(sub, pos, true)
		if not a then return n end
		n = n + 1
		pos = b + 1
	end
end

-- Есть ли в списке rec.* запись с данным префиксом.
local function rec_has(list, prefix)
	for _, v in ipairs(list) do
		if v:sub(1, #prefix) == prefix then return true end
	end
	return false
end

-- ===== R1: модель =====
local m = load_model()
check("R1: m.template = wireguard-edit/map", m.template == "wireguard-edit/map",
	tostring(m.template))

local s_peers = find_table_section(m)
check("R1: Table-секция пиров найдена", s_peers ~= nil)
check("R1: s_peers.sectiontype = table", s_peers and s_peers.sectiontype == "table",
	tostring(s_peers and s_peers.sectiontype))
check("R1: секций cbi/tblsection — 1 (инлайн-блоков пиров больше нет)",
	select(2, pcall(function()
		local n = 0
		for _, sec in ipairs(m.children or {}) do
			if sec.template == "cbi/tblsection" then n = n + 1 end
			if sec.sectiontype == PEER_TYPE then error("инлайн-секция пиров на месте") end
		end
		return n
	end)) == 1)
check("R1: addremove = false (Add-ветка не рисуется)",
	s_peers and s_peers.addremove == false, tostring(s_peers and s_peers.addremove))
check("R1: extedit = <edit-url>/%s (кнопка Edit)",
	s_peers and type(s_peers.extedit) == "string"
	and s_peers.extedit:sub(1, #EDIT_URL) == EDIT_URL
	and s_peers.extedit:sub(-3) == "/%s", tostring(s_peers and s_peers.extedit))
check("R1: колонок — 7 (Name..Deletion)",
	s_peers and #s_peers.children == 7, tostring(s_peers and #s_peers.children))
-- Задача 015, шаг 3А: ссылка «Создать пира» перенесена из description
-- секции в эталонный блок .cbi-section-create под таблицей; инлайн-CSS
-- в m.description удалён (дефект A3-3); page-actions подавлены (A3-1).
check("R1: description секции — без ссылки «Создать пира» (перенесена под таблицу)",
	s_peers and not (type(s_peers.description) == "string"
	and s_peers.description:find("cbi-button-add", 1, true)))
check("R1: m.description — без <style> (A3-3)",
	not (type(m.description) == "string" and m.description:find("<style>", 1, true)))
check("R1: m.pageaction = false (A3-1: кнопки футера подавлены)",
	m.pageaction == false, tostring(m.pageaction))

-- Сортировка cfgsections: без учёта регистра (переопределение в модели).
local sorted_expected = {}
for _, p in ipairs(real_peers) do sorted_expected[#sorted_expected + 1] = p end
table.sort(sorted_expected, function(a, b) return a:upper() < b:upper() end)
do
	local cs = s_peers:cfgsections()
	local ok = #cs == #sorted_expected
	if ok then
		for i = 1, #cs do
			if cs[i] ~= sorted_expected[i] then ok = false break end
		end
	end
	check("R1: cfgsections отсортированы без учёта регистра", ok,
		string.format("cfgsections=%d expected=%d", #cs, #sorted_expected))
end

-- ===== R1: рендер =====
local html = render_map(m)
check("R1: рендер страницы без ошибок", true)

-- Строки пиров (id строки: cbi-table-<peer>; config Table-секции = "table").
check(string.format("R1: строк пиров — %d", N_PEERS),
	count(html, "cbi-section-table-row") == N_PEERS,
	count(html, "cbi-section-table-row"))
do
	local missing = false
	for _, peer in ipairs(real_peers) do
		if not html:find('id="cbi-table-' .. peer .. '"', 1, true) then missing = true end
	end
	check("R1: id строк cbi-table-<peer> — все на месте", not missing)
end

-- Порядок строк в HTML == порядок cfgsections().
do
	-- ВАЖНО: %w в Lua НЕ включает подчёркивание — имя пира захватываем
	-- классом [%w_]+; кавычка сразу после имени отсекает cell-дивы
	-- (id="cbi-table-<peer>-<option>").
	local rows = {}
	for name in html:gmatch('id="cbi%-table%-([%w_]+)"') do
		if name ~= "table" then rows[#rows + 1] = name end  -- id секции cbi-table-table
	end
	local cs = s_peers:cfgsections()
	local ok = #rows == #cs
	if ok then
		for i = 1, #cs do
			if rows[i] ~= cs[i] then ok = false break end
		end
	end
	check("R1: порядок строк == cfgsections()", ok,
		string.format("rows=%d sections=%d", #rows, #cs))
end

-- Заголовки колонок (русская локаль; допускается msgid — как в старом тесте).
do
	local t1 = html:find("cbi-section-table-titles", 1, true)
	local titles = t1 and html:sub(t1, html:find("</tr>", t1, true) or #html) or ""
	check("R1: заголовочная строка таблицы есть", titles ~= "")
	-- 7 колонок данных + отдельный th действий (класс cbi-section-actions,
	-- рисуется т.к. задан extedit).
	check("R1: th-колонок — 7 + actions",
		count(titles, '<th class="th cbi-section-table-cell"') == 7
		and count(titles, "cbi-section-actions") == 1,
		string.format("cols=%d actions=%d",
			count(titles, '<th class="th cbi-section-table-cell"'),
			count(titles, "cbi-section-actions")))
	local function hdr(ru, en) return count(titles, ru) + count(titles, en) >= 1 end
	check("R1: колонка Name/Имя", hdr("Имя", "Name"))
	check("R1: колонка Description/Описание", hdr("Описание", "Description"))
	check("R1: колонка Tunnel address/Адрес в туннеле", hdr("Адрес в туннеле", "Tunnel address"))
	check("R1: колонка Client routes/Маршруты клиента", hdr("Маршруты клиента", "Client routes"))
	check("R1: колонка State/Состояние", hdr("Состояние", "State"))
	-- Задача 016, шаг 2: колонки действий (conf/del) рендерят пустой th
	-- (title обнулён, как в эталонных таблицах LuCI 25.12); надписи —
	-- только на самих кнопках.
	check("R1: колонки действий — пустые th (без подписей Download .conf/Deletion)",
		count(titles, "Скачать .conf") + count(titles, "Download .conf") == 0
		and count(titles, "Удаление") + count(titles, "Deletion") == 0,
		titles:match("[^<>]*</tr>") or titles)
end

-- Кнопка Edit (extedit): location.href → edit/wg0/<peer>.
check("R1: кнопок Edit — N", count(html, "cbi-button-edit") == N_PEERS,
	count(html, "cbi-button-edit"))
do
	local ok = true
	for _, peer in ipairs(real_peers) do
		if not html:find("location.href='" .. EDIT_URL .. "/" .. peer .. "'", 1, true) then
			ok = false
		end
	end
	check("R1: Edit → location.href edit/wg0/<peer> — все", ok)
end

-- «Создать пира» (задача 015, шаг 3А): эталонный блок .cbi-section-create
-- под таблицей — <button type="button" class="cbi-button cbi-button-add">
-- с переходом location.href → edit/wg0/newpeer. Метка встречается 2 раза:
-- title + текст кнопки (как в model/cbi/wireguard.lua и эталонном dhcp).
check("R1: блок «Создать пира» — cbi-section-create + button + newpeer",
	html:find("cbi-section-create", 1, true) ~= nil
	and html:find("cbi-button-add", 1, true) ~= nil
	and html:find("location.href='" .. NEWPEER_URL .. "'", 1, true) ~= nil)
check("R1: подпись «Создать пира»/«Create peer» — 2 (title + текст кнопки)",
	count(html, "Создать пира") + count(html, "Create peer") == 2,
	count(html, "Создать пира") + count(html, "Create peer"))

-- Delete: raw-сабмит из колонки Deletion.
check("R1: Delete-сабмитов cbi.rts.network.<peer> — N",
	count(html, 'name="cbi.rts.network.') == N_PEERS,
	count(html, 'name="cbi.rts.network.'))
check("R1: submit cbi_state='del-section' — N",
	count(html, "cbi_state='del-section'") == N_PEERS,
	count(html, "cbi_state='del-section'"))
	-- Задача 015, шаг 3А: Delete — эталонный <button> внутри
	-- <td class="td cbi-section-table-cell nowrap cbi-section-actions">
	-- (переопределён option:render вместо rawhtml) — двойной скрытой
	-- копии значения (cbi/dvalue.htm) больше нет; маркер — закрывающая
	-- кавычка класса <button>.
	check("R1: кнопок cbi-button-remove — N",
		count(html, 'cbi-button-remove">') == N_PEERS,
		count(html, 'cbi-button-remove">'))

-- «Download .conf»: кнопки + модалка.
check("R1: кнопок wg-conf-btn (data-peer) — N",
	count(html, 'data-peer="') == N_PEERS, count(html, 'data-peer="'))
	-- 2N+1: N кнопок (raw) + N скрытых input-копий (dvalue.htm) + 1
	-- querySelectorAll в JS confmodal.htm.
	check("R1: упоминаний wg-conf-btn — 2N+1 (кнопки + hidden + JS)",
		count(html, "wg-conf-btn") == 2 * N_PEERS + 1, count(html, "wg-conf-btn"))
check("R1: data-url кнопки → getconf — N",
	count(html, 'data-url="' .. GETCONF_URL .. '"') == N_PEERS,
	count(html, 'data-url="' .. GETCONF_URL .. '"'))
check("R1: модалка confmodal подключена (CSS+JS)",
	html:find("wg-conf-modal-overlay", 1, true) ~= nil
	and html:find("wg-conf-qr", 1, true) ~= nil
	and html:find("data-wired", 1, true) ~= nil)

-- Старая разметка отсутствует.
check("R1: нет cbi.cts. (блок Add)", count(html, "cbi.cts.") == 0, count(html, "cbi.cts."))
check("R1: нет add-section submit", count(html, "cbi_state='add-section'") == 0)
check("R1: нет «секция пуста»", count(html, "This section contains no values yet") == 0
	and count(html, "table-row placeholder") == 0)
-- Задача 015, шаг 3А: из списка мёртвого CSS убран .cbi-value.nowrap —
-- map.htm теперь содержит единственный живой селектор
-- «#cbi-network .cbi-value.nowrap .cbi-value-description{white-space:normal}»
-- (мобильный nowrap-фикс, дефект A3-2).
check("R1: нет мёртвого CSS (.wg-peer-del/.wg-peer-actions/.wg-create-)",
	count(html, ".wg-peer-del") == 0 and count(html, ".wg-peer-actions") == 0
	and count(html, ".wg-create-") == 0)
check("R1: поля интерфейса отрисованы (cbid.network.wg0.*)",
	count(html, "cbid.network.wg0.") > 0, count(html, "cbid.network.wg0."))
check("R1: описание секции пиров отрисовано (cbi-section-descr)",
	count(html, 'class="cbi-section-descr"') >= 1, count(html, 'class="cbi-section-descr"'))

-- Рендер ничего не записал.
check("R1: commit НЕ вызывался", #rec.commits == 0, #rec.commits)
check("R1: save НЕ вызывался", #rec.saves == 0, #rec.saves)
check("R1: sys.call НЕ вызывался", #rec.syscalls == 0, #rec.syscalls)
check("R1: set/set_list НЕ вызывались", #rec.sets == 0 and #rec.setlists == 0)

-- ===== D1: Delete через parse (структурный submit) =====
reset_rec()
uci0:section("network", PEER_TYPE, VICTIM)

local m2 = load_model()
local s_peers2 = find_table_section(m2)
check("D1: снапшот — N+1 пиров", s_peers2 and #s_peers2:cfgsections() == N_PEERS + 1,
	s_peers2 and #s_peers2:cfgsections())
local html5 = render_map(m2)
check("D1: рендер — N+1 строк", count(html5, "cbi-section-table-row") == N_PEERS + 1,
	count(html5, "cbi-section-table-row"))
check("D1: строка тестового пира есть",
	html5:find('id="cbi-table-' .. VICTIM .. '"', 1, true) ~= nil)

-- Submit как у штатной кнопки Delete: cbi.submit=1 (скрытое поле формы) +
-- name="cbi.rts.network.<peer>" (нажатая кнопка).
posts["cbi.submit"] = "1"
posts["cbi.rts.network." .. VICTIM] = "Delete"
m2.save = true

local rc = m2:parse()
check("D1: parse → FORM_PROCEED", rc == FORM_PROCEED, tostring(rc))
check("D1: uci:delete network:" .. VICTIM,
	rec_has(rec.dels, "network:" .. VICTIM .. ":"))
check("D1: uci:save network — ровно 1", #rec.saves == 1 and rec.saves[1] == "network",
	table.concat(rec.saves, ","))
check("D1: commit НЕ вызывался", #rec.commits == 0, table.concat(rec.commits, ","))
check("D1: sys.call НЕ вызывался", #rec.syscalls == 0, table.concat(rec.syscalls, " "))
check("D1: set/set_list НЕ вызывались (нет синхронизации zone)",
	#rec.sets == 0 and #rec.setlists == 0)
check("D1: пир удалён из снапшота Table-секции",
	#s_peers2:cfgsections() == N_PEERS, #s_peers2:cfgsections())
check("D1: секция удалена из UCI-сессии", uci0:get_all("network", VICTIM) == nil)
check("D1: сообщение «Peer deleted»",
	m2.message == translate("Peer deleted"), tostring(m2.message))

-- Диспетчер после parse перерендеривает ТУ ЖЕ карту (invoke_cbi_action):
-- удалённой строки в списке быть не должно.
local html4 = render_map(m2)
check("D1: перерендер — N строк, без тестового пира",
	count(html4, "cbi-section-table-row") == N_PEERS
	and not html4:find(VICTIM, 1, true),
	count(html4, "cbi-section-table-row"))

posts["cbi.submit"] = nil
posts["cbi.rts.network." .. VICTIM] = nil

-- ===== S1: Save-путь не сломан =====
-- Submit БЕЗ ключей cbi.rts.network.* → m.parse передаёт управление
-- оригинальному Map.parse → save → commit_handler.
reset_rec()
posts["cbi.submit"] = "1"

local m3 = load_model()
m3.save = true
local rc3 = m3:parse()

check("S1: parse прошёл через Map.parse (uci:save network)",
	rec_has(rec.saves, "network"), table.concat(rec.saves, ","))
check("S1: commit_handler отработал (uci:commit network)",
	rec_has(rec.commits, "network"), table.concat(rec.commits, ","))
check("S1: ifdown wg0 вызван",
	rec_has(rec.syscalls, "/sbin/ifdown wg0"), table.concat(rec.syscalls, " "))
do
	-- Пир-секции удаляться не должны (отличаем от Delete-ветки).
	local ok = true
	for _, p in ipairs(real_peers) do
		if rec_has(rec.dels, "network:" .. p .. ":") then ok = false end
	end
	if rec_has(rec.dels, "network:" .. VICTIM .. ":") then ok = false end
	check("S1: ни один пир не удалён", ok, table.concat(rec.dels, " "))
end
check("S1: секция интерфейса не удалена",
	not rec_has(rec.dels, "network:wg0:nil"), table.concat(rec.dels, " "))
check("S1: состояние FORM_CHANGED/FORM_VALID (не INVALID)",
	rc3 == FORM_CHANGED or rc3 == FORM_VALID, tostring(rc3))

-- ===== Очистка =====
uci0:revert("network")
uci0:revert("firewall")
os.execute("rm -f /tmp/.uci/network /tmp/.uci/firewall")

local md5_after = io.popen("md5sum /etc/config/network 2>/dev/null"):read("*l")
md5_after = md5_after and md5_after:match("^(%w+)") or "?"
check("файл /etc/config/network не изменён", md5_before == md5_after,
	string.format("%s → %s", md5_before, md5_after))

-- ===== Итог =====
print(string.format("\nИТОГ: %d pass, %d fail", passes, fails))
os.exit(fails == 0 and 0 or 1)