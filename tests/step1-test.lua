-- Тест шага 1 задачи 010: инверсия Flag «disabled» + сортировка cfgsections.
-- Запуск на роутере: lua /tmp/step1-test.lua
-- Все изменения UCI — только в памяти процесса (нет save/commit):
-- файл /etc/config/network не изменяется.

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

-- ===== Подстановка HTTP-окружения (luci.http → L.http) =====
local posts = {}
local captured = {}

_G.L = _G.L or {}
_G.L.http = {
	formvalue = function(self, name) return posts[name] end,
	formvaluetable = function(self, prefix)
		local t = {}
		for k, v in pairs(posts) do
			if k:sub(1, #prefix) == prefix then
				t[k:sub(#prefix + 1)] = v
			end
		end
		return t
	end,
	getenv = function(self, name) return nil end,
	content = function(self) return "" end,
	prepare_content = function(self, mime) end,
	write = function(self, s) captured[#captured + 1] = s end,
	status = function(self, c, m) end,
	redirect = function(self, u) end,
	close = function(self) end,
	setfilehandler = function(self, cb) end
}
_G.L.ctx = {
	request_path = { "admin", "vpn", "wireguard", "edit", "wg0" },
	request_args = { "wg0" }
}
-- диспетчер: модель требует его напрямую (require("luci.dispatcher")),
-- поэтому подменяем модуль в package.loaded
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

-- точки захвата вывода шаблонов (механизм parser.so неизвестен —
-- пробуем и _G.write, и L.write)
_G.write = function(s) captured[#captured + 1] = s end

-- ===== Загрузка модели =====
local cbi = require "luci.cbi"
local util = require "luci.util"
local ok, maps = pcall(cbi.load, "wireguard-edit")
if not ok then
	print("FATAL: не удалось загрузить модель: " .. tostring(maps))
	os.exit(2)
end

-- cbi.load возвращает таблицу {map}
local m = maps[1]
assert(m, "модель не вернула карту")

-- Поиск опций: m.children = [s_if (NamedSection wg0), s_peers (TypedSection)]
local s_if, s_peers, o_dis, o_pdis
for _, sec in ipairs(m.children) do
	if sec.section == "wg0" then s_if = sec end
	if sec.sectiontype == "wireguard_wg0" then s_peers = sec end
end
assert(s_if and s_peers, "секции не найдены")
for _, o in ipairs(s_if.children) do
	if o.option == "disabled" then o_dis = o end
end
for _, o in ipairs(s_peers.children) do
	if o.option == "disabled" then o_pdis = o end
end
assert(o_dis and o_pdis, "опции disabled не найдены")

check("o_dis.enabled == '0'", o_dis.enabled == "0", o_dis.enabled)
check("o_dis.disabled == '1'", o_dis.disabled == "1", o_dis.disabled)
check("o_dis.default == '0'", o_dis.default == "0", o_dis.default)
check("o_pdis.enabled == '0'", o_pdis.enabled == "0", o_pdis.enabled)
check("o_pdis.disabled == '1'", o_pdis.disabled == "1", o_pdis.disabled)
check("o_pdis.default == '0'", o_pdis.default == "0", o_pdis.default)

-- ===== Временные секции пиров — только в памяти =====
local tmp_names = {}
for _, nm in ipairs({ "Test_c", "Test_a", "Test_b", "Test_d" }) do
	local s = m.uci:section("network", "wireguard_wg0", nm)
	assert(s == nm, "не удалось создать секцию " .. nm)
	tmp_names[nm] = true
end
m.uci:set("network", "Test_d", "disabled", "1")

-- ===== П.8: сортировка cfgsections =====
local secs = s_peers.cfgsections(s_peers)
local sorted_ok, missing = true, {}
local expect = {}
for _, nm in ipairs(secs) do expect[nm] = true end
for _, nm in ipairs({ "Test_a", "Test_b", "Test_c", "Test_d" }) do
	if not expect[nm] then missing[#missing + 1] = nm end
end
for i = 2, #secs do
	if secs[i - 1] > secs[i] then sorted_ok = false end
end
-- Маскировка: реальные имена пиров в вывод не печатаем (правило безопасности)
local function mask(list)
	local t = {}
	for _, nm in ipairs(list) do
		t[#t + 1] = nm:match("^Test_") and nm or "<пир>"
	end
	return table.concat(t, ",")
end

check("cfgsections содержит все временные секции", #missing == 0,
	table.concat(missing, ","))
check("cfgsections отсортирован лексикографически", sorted_ok, mask(secs))

-- Физический порядок UCI не изменился: порядок реальных секций в состоянии
-- ubus-сессии (то, что видит foreach) совпадает с порядком их объявления в
-- файле /etc/config/network (файл на диске не изменялся).
local file_order = {}
do
	local content = require("nixio.fs").readfile("/etc/config/network") or ""
	for line in content:gmatch("[^\n]+") do
		local nm = line:match("^%s*config%s+wireguard_wg0%s+'([^']+)'")
			or line:match('^%s*config%s+wireguard_wg0%s+"([^"]+)"')
		if nm then file_order[#file_order + 1] = nm end
	end
end

local cursor_order = {}
m.uci:foreach("network", "wireguard_wg0", function(s)
	cursor_order[#cursor_order + 1] = s[".name"]
end)

local phys_ok = (#file_order > 0)
do
	local k = 1
	for _, nm in ipairs(file_order) do
		while cursor_order[k] and tmp_names[cursor_order[k]] do k = k + 1 end
		if cursor_order[k] ~= nm then phys_ok = false break end
		k = k + 1
	end
end
check("физический порядок UCI не изменился", phys_ok,
	mask(cursor_order) .. " vs файл: " .. mask(file_order))

-- ===== Пп.5/6: cfgvalue — состояние галочки =====
-- wg0: опция disabled отсутствует → галочка стоит (cfgvalue == enabled "0")
check("o_dis.cfgvalue(wg0) == '0' (галочка стоит, опции нет)",
	o_dis:cfgvalue("wg0") == "0", tostring(o_dis:cfgvalue("wg0")))
-- Test_a: без disabled → галочка стоит
check("o_pdis.cfgvalue(Test_a) == '0' (новый пир — галочка стоит)",
	o_pdis:cfgvalue("Test_a") == "0", tostring(o_pdis:cfgvalue("Test_a")))
-- Test_d: disabled="1" → галочка снята (cfgvalue == disabled "1")
check("o_pdis.cfgvalue(Test_d) == '1' (disabled=1 — галочка снята)",
	o_pdis:cfgvalue("Test_d") == "1", tostring(o_pdis:cfgvalue("Test_d")))

-- ===== Пп.5/6: Flag.parse — симуляция POST =====
local function post(name, val) posts[name] = val end
local function unpost(name) posts[name] = nil end

-- Снятие галочки с пира Test_a: hidden-поле есть, чекбокс не прислан
unpost("cbid.network.Test_a.disabled")
post("cbi.cbe.network.Test_a.disabled", "1")
o_pdis:parse("Test_a")
check("снятие галочки пира → uci disabled='1'",
	m.uci:get("network", "Test_a", "disabled") == "1",
	tostring(m.uci:get("network", "Test_a", "disabled")))

-- Установка галочки обратно: чекбокс прислан со значением enabled="0"
post("cbid.network.Test_a.disabled", "0")
o_pdis:parse("Test_a")
check("установка галочки пира → опция disabled удалена",
	m.uci:get("network", "Test_a", "disabled") == nil,
	tostring(m.uci:get("network", "Test_a", "disabled")))

-- Снятие галочки с интерфейса wg0
unpost("cbid.network.wg0.disabled")
post("cbi.cbe.network.wg0.disabled", "1")
o_dis:parse("wg0")
check("снятие галочки интерфейса → uci disabled='1'",
	m.uci:get("network", "wg0", "disabled") == "1",
	tostring(m.uci:get("network", "wg0", "disabled")))

-- Установка галочки обратно
post("cbid.network.wg0.disabled", "0")
o_dis:parse("wg0")
check("установка галочки интерфейса → опция disabled удалена",
	m.uci:get("network", "wg0", "disabled") == nil,
	tostring(m.uci:get("network", "wg0", "disabled")))

-- ===== Контракт JS-виджета (выражение из cbi/fvalue.htm) =====
local js = util.serialize_json({
	"Checkbox", o_dis:cfgvalue("wg0") or o_dis.default, {
		id = "cbid.network.wg0.disabled",
		name = "cbid.network.wg0.disabled",
		hiddenname = "cbi.cbe.network.wg0.disabled",
		value_enabled = o_dis.enabled,
		value_disabled = o_dis.disabled
	}
})
check("JSON-виджет содержит value_enabled=\"0\"",
	js:find('"value_enabled":"0"', 1, true) ~= nil, js)
check("JSON-виджет содержит value_disabled=\"1\"",
	js:find('"value_disabled":"1"', 1, true) ~= nil, js)
check("JSON-виджет: состояние wg0 — \"0\" (галочка)",
	js:find('"Checkbox","0"', 1, true) ~= nil, js)

-- ===== Очистка =====
-- Тестовые изменения жили только в ubus-сессии, но rpcd персистит дельту
-- сессии в /tmp/.uci/<config>, и libuci подмешивает её при любых
-- последующих чтениях uci (включая CLI). Удаляем дельту, созданную этим
-- тестом, и откатываем сессию штатным revert.
m.uci:revert("network")
os.execute("rm -f /tmp/.uci/network")

-- ===== Итог =====
print(string.format("\nИТОГ: %d pass, %d fail", passes, fails))
os.exit(fails == 0 and 0 or 1)