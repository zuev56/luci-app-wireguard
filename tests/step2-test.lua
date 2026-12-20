-- Тест шага 2 задачи 010: структурные submit'ы Add/Delete + поле private_key пира.
-- Запуск на роутере: lua /tmp/step2-test.lua
--
-- Безопасность:
--   * реальные приватные/публичные ключи НЕ печатаются (проверяются только
--     длина и алфавит);
--   * имена реальных пиров НЕ печатаются (используются внутри, маскируются);
--   * commit/apply/ifdown/ifup НЕ выполняются:uci.commit и luci.sys.call
--     подменены записывающими заглушками до загрузки модели;
--   * все изменения UCI живут только в ubus-сессии процесса; в конце теста
--     дельта сессии откатывается (revert) и удаляется (/tmp/.uci/*).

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

local FORM_PROCEED, FORM_INVALID = 0, -1

-- ===== Подстановка HTTP-окружения (luci.http → L.http) =====
local posts = {}

_G.L = _G.L or {}
_G.L.http = {
	formvalue = function(self, name) return posts[name] end,
	formvaluetable = function(self, prefix)
		-- Точная семантика ucode /usr/share/ucode/luci/http.uc:
		-- к префиксу добавляется «.», ключи возвращаются БЕЗ префикса,
		-- значения приводятся к строке, пустые значения ВКЛЮЧАЮТСЯ.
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

-- ===== Записывающие заглушки commit/save/sys.call (ДО загрузки модели) =====
-- Модель берёт курсор = таблица модуля luci.model.uci и таблицу модуля
-- luci.sys, поэтому подмена полей в этих таблицах перехватывает все вызовы.
local commits, saves, syscalls = {}, {}, {}
local ucimod = require("luci.model.uci")
ucimod.commit = function(self, config)
	commits[#commits + 1] = tostring(config)
	return true
end
ucimod.save = function(self, config)
	saves[#saves + 1] = tostring(config)
	return true
end
local sysmod = require("luci.sys")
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

local s_if, s_peers
for _, sec in ipairs(m.children) do
	if sec.section == "wg0" then s_if = sec end
	if sec.sectiontype == "wireguard_wg0" then s_peers = sec end
end
assert(s_if and s_peers, "секции не найдены")

-- ===== Поле private_key пира (пп.1/3 задачи 010) =====
local o_pkey, o_ppriv, o_psk, idx_pkey, idx_ppriv
for i, o in ipairs(s_peers.children) do
	if o.option == "public_key" then o_pkey, idx_pkey = o, i end
	if o.option == "private_key" then o_ppriv, idx_ppriv = o, i end
	if o.option == "preshared_key" then o_psk = o end
end
check("rmempty=true по умолчанию у private_key пира",
	o_ppriv ~= nil and o_ppriv.rmempty == true,
	o_ppriv and tostring(o_ppriv.rmempty))
check("option private_key есть у секции пиров", o_ppriv ~= nil)
if o_ppriv then
	check("private_key: password = true (masked-поле)", o_ppriv.password == true)
	check("private_key: datatype = 'base64'", o_ppriv.datatype == "base64",
		tostring(o_ppriv.datatype))
	check("private_key: size = 60", o_ppriv.size == 60, tostring(o_ppriv.size))
	check("private_key: подсказка про клиентское устройство",
		type(o_ppriv.description) == "string"
		and o_ppriv.description:find("Приватный ключ пира") ~= nil,
		tostring(o_ppriv.description))
	check("private_key расположено сразу после public_key",
		o_pkey ~= nil and idx_ppriv == idx_pkey + 1,
		string.format("pkey=%s ppriv=%s", tostring(idx_pkey), tostring(idx_ppriv)))

	-- cfgvalue читает значение из UCI (маскирование — на стороне браузера)
	local tmpval = "TEMP_TEST_VALUE_not_a_real_key"
	m.uci:section("network", "wireguard_wg0", "Test_step2cfg")
	m.uci:set("network", "Test_step2cfg", "private_key", tmpval)
	check("private_key: cfgvalue читает значение из UCI",
		o_ppriv:cfgvalue("Test_step2cfg") == tmpval,
		tostring(o_ppriv:cfgvalue("Test_step2cfg")))
	m.uci:delete("network", "Test_step2cfg")
end

-- ===== Базовое состояние =====
local function count_peers()
	local n = 0
	m.uci:foreach("network", "wireguard_wg0", function() n = n + 1 end)
	return n
end

local peer_count_base = count_peers()
local victim -- имя реального пира (не печатаем!)
m.uci:foreach("network", "wireguard_wg0", function(s)
	if not victim then victim = s[".name"] end
end)
check("на роутере есть хотя бы один реальный пир", victim ~= nil)
if not victim then
	print("FATAL: нет реальных пиров — сценарии Delete невыполнимы")
	os.execute("rm -f /tmp/.uci/network /tmp/.uci/firewall")
	os.exit(2)
end

local md5_before = io.popen("md5sum /etc/config/network 2>/dev/null"):read("*l")
md5_before = md5_before and md5_before:match("^(%w+)") or "?"

local function reset_posts()
	for k in pairs(posts) do posts[k] = nil end
	posts["cbi.submit"] = "1"
	-- Имитация нового запроса: в реальном потоке на каждый POST cbi.load
	-- создаёт НОВЫЙ объект Map, поэтому сбрасываем поля запроса. Иначе
	-- Map.parse вернётся досрочно по устаревшему self.state от предыдущего
	-- сценария (строка 380 cbi.lua: if self.state ~= nil then return ...).
	m.state = nil
	m.proceed = false
	m.changed = false
	m.apply_needed = nil
end

local function run_parse()
	local ok2, rc = pcall(m.parse, m)
	if not ok2 then return nil, rc end
	return rc, nil
end

-- ===== Сценарий A: Add с допустимым именем =====
reset_posts()
posts["cbi.cts.network.wireguard_wg0."] = "Test_step2add"
posts["cbid.network.wg0.description"] = "SENTINEL_IFACE"
posts["cbid.network." .. victim .. ".description"] = "SENTINEL_PEER"

local rc, err = run_parse()
check("A: Add возвращает FORM_PROCEED", rc == FORM_PROCEED, err or tostring(rc))
check("A: сообщение «Пир добавлен…»",
	type(m.message) == "string" and m.message:find("добавлен") ~= nil,
	tostring(m.message))

local secA = m.uci:get_all("network", "Test_step2add")
check("A: секция создана", type(secA) == "table")
if type(secA) == "table" then
	check("A: тип секции wireguard_wg0", secA[".type"] == "wireguard_wg0",
		tostring(secA[".type"]))
	local pub, priv = secA["public_key"], secA["private_key"]
	-- Значения ключей НЕ печатаем — только длина и алфавит
	check("A: public_key — строка длиной 44",
		type(pub) == "string" and #pub == 44, "len=" .. tostring(pub and #pub))
	check("A: private_key — строка длиной 44",
		type(priv) == "string" and #priv == 44, "len=" .. tostring(priv and #priv))
	check("A: ключи — base64-алфавит",
		type(pub) == "string" and pub:match("^[A-Za-z0-9+/=]+$") ~= nil
		and type(priv) == "string" and priv:match("^[A-Za-z0-9+/=]+$") ~= nil)
end
check("A: чужие поля НЕ сохранены (wg0.description)",
	m.uci:get("network", "wg0", "description") ~= "SENTINEL_IFACE",
	tostring(m.uci:get("network", "wg0", "description")))
check("A: чужие поля НЕ сохранены (peer.description)",
	m.uci:get("network", victim, "description") ~= "SENTINEL_PEER")
check("A: commit НЕ вызывался", #commits == 0, table.concat(commits, ","))
check("A: ifdown/ifup НЕ вызывались", #syscalls == 0, table.concat(syscalls, " "))
check("A: uci:save вызывался", #saves >= 1, table.concat(saves, ","))
check("A: число пиров увеличилось на 1", count_peers() == peer_count_base + 1,
	string.format("base=%d now=%d", peer_count_base, count_peers()))

-- ===== Сценарий B: Add с недопустимым именем =====
reset_posts()
posts["cbi.cts.network.wireguard_wg0."] = "bad name!"
rc, err = run_parse()
check("B: Add с недопустимым именем → FORM_INVALID", rc == FORM_INVALID,
	err or tostring(rc))
check("B: сообщение «Недопустимое имя…»",
	type(m.message) == "string" and m.message:find("Недопустимое имя") ~= nil,
	tostring(m.message))
check("B: секция не создана", m.uci:get_all("network", "bad name!") == nil)
check("B: commit НЕ вызывался", #commits == 0)
check("B: число пиров не изменилось", count_peers() == peer_count_base + 1)

-- ===== Сценарий C: Add с конфликтующим именем (существующая секция) =====
reset_posts()
posts["cbi.cts.network.wireguard_wg0."] = "wg0"
rc, err = run_parse()
check("C: конфликт имён → FORM_INVALID", rc == FORM_INVALID,
	err or tostring(rc))
check("C: сообщение «уже существует»",
	type(m.message) == "string" and m.message:find("уже существует") ~= nil,
	tostring(m.message))
check("C: wg0 не тронут", m.uci:get("network", "wg0", "proto") == "wireguard")
check("C: commit НЕ вызывался", #commits == 0)

-- ===== Сценарий E: Delete-кнопка для НЕ-пира (защита от подделки) =====
reset_posts()
posts["cbi.rts.network.wg0"] = "Удалить"
rc, err = run_parse()
check("E: rts-ключ для wg0 → FORM_PROCEED", rc == FORM_PROCEED,
	err or tostring(rc))
check("E: wg0 НЕ удалён (тип не совпадает)",
	m.uci:get("network", "wg0", "proto") == "wireguard")
check("E: commit НЕ вызывался", #commits == 0)
check("E: число пиров не изменилось", count_peers() == peer_count_base + 1)

-- ===== Сценарий F: Save (пустое Add-поле) → штатный полный parse =====
-- Текущая зона wg0 (только чтение) — чтобы zone-синхронизация commit_handler
-- не создавала дельту в конфиге firewall.
local cur_zone
m.uci:foreach("firewall", "zone", function(z)
	local devs = m.uci:get_list("firewall", z[".name"], "device") or {}
	for _, d in ipairs(devs) do
		if d == "wg0" then cur_zone = z[".name"] end
	end
end)

reset_posts()
posts["cbi.cts.network.wireguard_wg0."] = ""
posts["cbid.network.wg0.fw_zone"] = cur_zone or ""

local commits_before, syscalls_before = #commits, #syscalls
rc, err = run_parse()
check("F: полный parse отработал без ошибки", rc ~= nil, err)
check("F: Save НЕ перехвачен обёрткой — commit_handler выполнен",
	#commits > commits_before,
	string.format("commits %d→%d", commits_before, #commits))
check("F: Save — перезапуск интерфейса вызван (ifdown)",
	#syscalls > syscalls_before
	and syscalls[syscalls_before + 1]:find("/sbin/ifdown") ~= nil,
	table.concat(syscalls, " "))
check("F: структура не изменилась (секции не создавались/не удалялись)",
	count_peers() == peer_count_base + 1,
	string.format("now=%d", count_peers()))

-- ===== Сценарий G: Save & Apply (cbi.apply=1) — полный parse + commit_handler =====
-- Имитация реального POST браузера: поля присылаются, необязательные —
-- пустыми строками. Проверяем: пустое private_key (опции нет в UCI) НЕ
-- вызывает ошибку missing (rmempty=true по умолчанию у AbstractValue),
-- apply-ветка Map.parse отработала (apply_needed + commit_handler).
local victim_pub = m.uci:get("network", victim, "public_key") -- значение НЕ печатаем

reset_posts()
posts["cbi.cts.network.wireguard_wg0."] = ""
posts["cbi.apply"] = "1"
posts["cbid.network.wg0.fw_zone"] = cur_zone or ""
posts["cbid.network." .. victim .. ".public_key"] = victim_pub
posts["cbid.network." .. victim .. ".private_key"] = ""
posts["cbid.network." .. victim .. ".preshared_key"] = ""
posts["cbid.network." .. victim .. ".description"] = ""

local commits_before_g, syscalls_before_g = #commits, #syscalls
rc, err = run_parse()
check("G: Save & Apply отработал без ошибки", rc ~= nil, err)
check("G: apply-ветка Map.parse выполнена (apply_needed)", m.apply_needed == true)
check("G: commit_handler выполнен (uci:commit)", #commits > commits_before_g,
	string.format("commits %d→%d", commits_before_g, #commits))
check("G: перезапуск интерфейса вызван", #syscalls > syscalls_before_g)
check("G: ошибок валидации нет (map.save = true)", m.save == true)
check("G: пустое private_key не даёт ошибку missing",
	o_ppriv ~= nil and o_ppriv.error == nil,
	o_ppriv and tostring(o_ppriv.error))
check("G: пустое preshared_key не даёт ошибку missing",
	o_psk ~= nil and o_psk.error == nil,
	o_psk and tostring(o_psk.error))
check("G: структура не изменилась", count_peers() == peer_count_base + 1)

-- ===== Сценарий D: Delete реального пира =====
-- (выполняется после F, поэтому счётчики сравниваются с приращением, а не с 0)
local commits_before_d, syscalls_before_d = #commits, #syscalls
reset_posts()
posts["cbi.cts.network.wireguard_wg0."] = ""
posts["cbi.rts.network." .. victim] = "Удалить"
rc, err = run_parse()
check("D: Delete возвращает FORM_PROCEED", rc == FORM_PROCEED,
	err or tostring(rc))
check("D: сообщение «Пир удалён»",
	type(m.message) == "string" and m.message:find("удалён") ~= nil,
	tostring(m.message))
check("D: секция пира удалена", m.uci:get_all("network", victim) == nil)
check("D: wg0 не тронут", m.uci:get("network", "wg0", "proto") == "wireguard")
check("D: commit НЕ вызывался", #commits == commits_before_d,
	string.format("%d→%d", commits_before_d, #commits))
check("D: ifdown/ifup НЕ вызывались", #syscalls == syscalls_before_d,
	string.format("%d→%d", syscalls_before_d, #syscalls))
check("D: uci:save вызывался", #saves >= 1)
check("D: число пиров вернулось к базовому",
	count_peers() == peer_count_base,
	string.format("base=%d now=%d", peer_count_base, count_peers()))

-- ===== Очистка =====
-- Все изменения жили в ubus-сессии; rpcd персистит дельту в /tmp/.uci/<config>
-- и libuci подмешивает её при любых чтениях. Откатываем сессию и удаляем дельту.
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