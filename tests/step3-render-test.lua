-- УСТАРЕЛ (задача 012, шаг 3): инлайн-формы пиров и шаблон
-- wireguard-edit/tsection.htm удалены — список пиров переведён на Table-
-- секцию. Тест заменён на tests/t012-step3-table-test.lua (табличный
-- список: колонки, Edit/Delete/Download .conf, Delete через parse, Save-
-- путь). Оставлен только как исторический артефакт задачи 010, НЕ запускать.
--
-- Тест шага 3 задачи 010: рендер страницы правки WireGuard с новым
-- шаблоном секции пиров (wireguard-edit/tsection.htm) и CSS через m.description.
-- Запуск на роутере: lua /tmp/step3-render-test.lua
--
-- Безопасность:
--   * HTML-вывод НЕ печатается — только результаты проверок (счётчики);
--   * реальные ключи, имена пиров, эндпоинты не фиксируются (имена секций
--     используются внутри проверок, но не выводятся);
--   * рендер не должен ничего записывать: commit/save/sys.call — под
--     записывающими заглушками;
--   * в конце дельта ubus-сессии откатывается и удаляется.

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

-- ===== Подстановка HTTP-окружения (та же, что в step2-test.lua) =====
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
	write = function(self, s) end,
	status = function(self, c, m) end,
	redirect = function(self, u) end,
	close = function(self) end,
	setfilehandler = function(self, cb) end
}
_G.L.ctx = {
	request_path = { "admin", "vpn", "wireguard", "edit", "wg0" },
	request_args = { "wg0" }
}
_G.L.dispatcher = {
	build_url = function(...)
		local t, s = { ... }, "/cgi-bin/luci"
		for _, x in ipairs(t) do s = s .. "/" .. x end
		return s
	end,
	is_authenticated = function() return nil end
}
package.loaded["luci.dispatcher"] = {
	context = {
		request = { "admin", "vpn", "wireguard", "edit", "wg0" },
		requestargs = { "wg0" },
		request_path = { "admin", "vpn", "wireguard", "edit", "wg0" },
		path = "admin/vpn/wireguard/edit/wg0"
	},
	build_url = _G.L.dispatcher.build_url,
	is_authenticated = _G.L.dispatcher.is_authenticated,
	node = function() return {} end
}
_G.L.config = { main = { resourcebase = "/luci-static" } }
_G.L.media = "bootstrap"

-- Захват вывода шаблонов: скомпилированный шаблон вызывает глобальную
-- write(); окружение шаблона резолвит её как _G[key] or L[key] (template.lua).
local out = {}
_G.write = function(s) out[#out + 1] = tostring(s) end

-- ===== Записывающие заглушки (рендер не должен ничего записывать) =====
local ucimod = require("luci.model.uci")
local commits, saves = {}, {}
ucimod.commit = function(self, config)
	commits[#commits + 1] = tostring(config)
	return true
end
ucimod.save = function(self, config)
	saves[#saves + 1] = tostring(config)
	return true
end
local sysmod = require("luci.sys")
local syscalls = {}
sysmod.call = function(...)
	syscalls[#syscalls + 1] = table.concat({ ... }, " ")
	return 0
end

-- ===== Загрузка модели =====
local cbi = require "luci.cbi"
local ok, maps = pcall(cbi.load, "wireguard-edit")
if not ok then
	print("FATAL: не удалось загрузить модель: " .. tostring(maps))
	os.execute("rm -f /tmp/.uci/network /tmp/.uci/firewall")
	os.exit(2)
end

local m = maps[1]
assert(m, "модель не вернула карту")

local md5_before = io.popen("md5sum /etc/config/network 2>/dev/null"):read("*l")
md5_before = md5_before and md5_before:match("^(%w+)") or "?"

local s_peers
for _, sec in ipairs(m.children) do
	if sec.sectiontype == "wireguard_wg0" then s_peers = sec end
end
assert(s_peers, "секция пиров не найдена")

-- ===== Проверки модели =====
check("s_peers.template = wireguard-edit/tsection",
	s_peers.template == "wireguard-edit/tsection", tostring(s_peers.template))
check("m.description — строка с <style>",
	type(m.description) == "string" and m.description:find("<style>", 1, true) ~= nil)

-- ===== Рендер страницы =====
local rendered, rerr = pcall(function()
	m:render({ readable = true, writable = true, firstmap = true, messages = {} })
end)
check("рендер страницы без ошибок", rendered, rerr)
if not rendered then
	os.execute("rm -f /tmp/.uci/network /tmp/.uci/firewall")
	print(string.format("\nИТОГ: %d pass, %d fail", passes, fails))
	os.exit(2)
end

local html = table.concat(out)

local function count(sub)
	local n, pos = 0, 1
	while true do
		local s, e = html:find(sub, pos, true)
		if not s then return n end
		n = n + 1
		pos = e + 1
	end
end

-- ===== П.3: кнопка Delete — отдельный блок внизу блока пира =====
-- (считаем разметку, а не CSS: в <style> то же имя класса встречается)
check("блок wg-peer-del — по одному на пира (3)",
	count('wg-peer-del">') == 3, count('wg-peer-del">'))
check("класс cbi-section-remove сохранён (hover-обработчик cbi.js)",
	count('class="cbi-section-remove wg-peer-del"') == 3,
	count('class="cbi-section-remove wg-peer-del"'))
local n_del_after_node = 0
for _ in html:gmatch('</div>%s*<div class="cbi%-section%-remove wg%-peer%-del"') do
	n_del_after_node = n_del_after_node + 1
end
check("блок Delete идёт сразу за нодой пира (внизу блока пира)",
	n_del_after_node == 3, n_del_after_node)
check("старый класс wg-peer-head больше не используется",
	count('wg-peer-head') == 0, count('wg-peer-head'))
check("кнопки Delete cbi.rts.network.* — 3",
	count('name="cbi.rts.network.') == 3, count('name="cbi.rts.network.'))
check("submit del-section — 3",
	count("cbi_state='del-section'") == 3, count("cbi_state='del-section'"))

local raw_names = s_peers:cfgsections()  -- отсортированы переопределением
check("секций пиров — 3", #raw_names == 3, #raw_names)

local ids_ok = true
for _, name in ipairs(raw_names) do
	if not html:find('id="cbi-network-' .. name .. '"', 1, true) then
		ids_ok = false
	end
end
check("id нод пира cbi-network-<пир> сохранены", ids_ok)

-- ===== П.8: заголовки пиров отсортированы по имени =====
-- Имя пира — <h3> непосредственно перед его нодой; нода — предыдущий сосед
-- блока Delete, т.е. имя пира = последний <h3> перед каждым wg-peer-del
-- (заголовок секции «Пиры» и h3 интерфейса не попадают в выборку).
local heads = {}
local pos = 1
while true do
	local s = html:find('wg-peer-del">', pos, true)
	if not s then break end
	local last = nil
	for h in html:sub(1, s):gmatch('<h3>([^<]*)</h3>') do last = h end
	heads[#heads + 1] = last or ''
	pos = s + 1
end
local order_ok = #heads == #raw_names
if order_ok then
	for i = 1, #heads do
		if heads[i] ~= raw_names[i]:upper() then order_ok = false break end
	end
end
check("заголовки пиров = cfgsections() в порядке сортировки", order_ok,
	string.format("heads=%d sections=%d", #heads, #raw_names))

-- ===== П.2: блок создания пира =====
check("разделитель wg-create-sep — 1 (разметка, без CSS)",
	count('<div class="wg-create-sep">') == 1, count('<div class="wg-create-sep">'))
-- Язык рендера зависит от локализации тестовой среды: допускается msgid
-- («New peer») или русский перевод («Новый пир» из wireguard.ru.po).
local new_peer_label = count("New peer") + count("Новый пир")
check("подпись блока создания («New peer»/«Новый пир») — 1",
	new_peer_label == 1, new_peer_label)
check("блок создания: разделитель → .cbi-value → label.cbi-value-title",
	html:find('<div class="wg%-create%-sep">%s*<div class="cbi%-value">%s*<label class="cbi%-value%-title"') ~= nil)
check("поле имени: id и name = cbi.cts.network.wireguard_wg0. (плюс for= у label) — 3",
	count("cbi.cts.network.wireguard_wg0.") == 3, count("cbi.cts.network.wireguard_wg0."))
-- То же для кнопки Add: msgid «Add peer» или перевод «Добавить узел (peer)»
-- (wireguard.ru.po); в разметке встречается дважды — value и title.
local add_btn_label = count("Add peer") + count("Добавить узел (peer)")
check("кнопка Add («Add peer»/«Добавить узел (peer)»): value + title — 2",
	add_btn_label == 2, add_btn_label)
check("submit add-section — 1", count("cbi_state='add-section'") == 1, count("cbi_state='add-section'"))
check("кнопка Add исходно disabled", count('disabled=""') == 1, count('disabled=""'))
check("JS-валидация имени cbi_validate_named_section_add — 1",
	count("cbi_validate_named_section_add(this)") == 1,
	count("cbi_validate_named_section_add(this)"))
check("data-type=uciname у поля имени — 1",
	count('data-type="uciname"') == 1, count('data-type="uciname"'))
check("старый класс-обёртка cbi-section-create не используется",
	html:find('class="cbi-section-create"', 1, true) == nil)

-- ===== П.7: CSS страницы через m.description =====
check("блок <style> — 1", count("<style>") == 1 and count("</style>") == 1,
	string.format("%d/%d", count("<style>"), count("</style>")))
check("CSS: скрыт <br /> перед подсказкой",
	html:find("#cbi-network .cbi-value-field > br{display:none}", 1, true) ~= nil)
check("CSS: обнулён верхний отступ подсказки",
	html:find("#cbi-network .cbi-value-description{margin-top:0}", 1, true) ~= nil)
check("CSS: wg-peer-del — выравнивание по колонке полей и отступ",
	html:find("#cbi-network .wg-peer-del{text-align:left;margin-top:8px;padding-left:200px}", 1, true) ~= nil)
check("CSS: wg-peer-del — без отступа на мобильном (max-device-width: 600px)",
	html:find("@media screen and (max-device-width: 600px){#cbi-network .wg-peer-del{padding-left:0}}", 1, true) ~= nil)
check("CSS: отступ подсказки у комбобокса (select) — 4px",
	html:find("#cbi-network .cbi-value-field:has(select)", 1, true) ~= nil)
check("CSS: wg-create-sep — border-top",
	html:find("#cbi-network .wg-create-sep{border-top", 1, true) ~= nil)
check("CSS: wg-create-field — flex",
	html:find("#cbi-network .wg-create-field{display:flex", 1, true) ~= nil)

-- ===== Осанность: остальная страница на месте =====
check("поля интерфейса отрисованы (cbid.network.wg0.*)",
	count("cbid.network.wg0.") > 0, count("cbid.network.wg0."))
check("описание секции пиров отрисовано (cbi-section-descr)",
	count('class="cbi-section-descr"') >= 1, count('class="cbi-section-descr"'))
check("сообщение «секция пуста» отсутствует (пиры есть)",
	html:find("This section contains no values yet", 1, true) == nil)

-- ===== Рендер ничего не записал =====
check("commit НЕ вызывался", #commits == 0, #commits)
check("save НЕ вызывался", #saves == 0, #saves)
check("sys.call НЕ вызывался", #syscalls == 0, #syscalls)

-- ===== Очистка =====
m.uci:revert("network")
m.uci:revert("firewall")
os.execute("rm -f /tmp/.uci/network /tmp/.uci/firewall")

local md5_after = io.popen("md5sum /etc/config/network 2>/dev/null"):read("*l")
md5_after = md5_after and md5_after:match("^(%w+)") or "?"
check("файл /etc/config/network не изменён", md5_before == md5_after,
	string.format("%s → %s", md5_before, md5_after))

-- ===== Итог =====
print(string.format("\nИТОГ: %d pass, %d fail", passes, fails))
os.exit(fails == 0 and 0 or 1)