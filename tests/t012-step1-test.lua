-- Тест задачи 012, шаг 1: страница правки пира edit/<iface>/<peer>.
-- Покрывает:
--   * юнит-тесты общего хелпера model/cbi/wireguard-peer.lua (wg_key_valid,
--     wg_key_validator, assign_tunnel_address — включая ветки ошибок);
--   * рендер страницы пира (делегирование из wireguard-edit.lua при
--     requestargs = { <iface>, <peer> }): все поля хелпера, заголовок,
--     обратная ссылка, отсутствие Add/Delete, commit_handler;
--   * валидацию на странице пира (пустой public_key, BADKEY-ключи) —
--     сообщения идентичны инлайн-странице (тот же хелпер);
--   * parse: валидное сохранение и apply-ветка — commit_handler вызывается
--     НА КАЖДОМ успешном parse (cbi.lua Map.parse, строки 420–422, внутри
--     «if self.save then», НЕ зависит от cbi.apply): commit network +
--     ifdown/ifup; изменение поля;
--   * ветку «Peer not found» (нет пира / не-WireGuard интерфейс / чужой тип
--     секции / недопустимое имя / пир = имя интерфейса) — сообщение БЕЗ формы;
--   * регрессию инлайн-страницы edit/wg0 (requestargs = { "wg0" }): поля
--     хелпера на месте, addremove сохранился.
-- Запуск на роутере: /usr/bin/lua /tmp/t012-step1-test.lua
--
-- Безопасность (те же правила, что в step2-test.lua задачи 011):
--   * реальные приватные/публичные ключи НЕ печатаются (только длина/алфавит);
--   * имена реальных пиров НЕ печатаются (используются внутри, находятся
--     динамически — первый пир wireguard_wg0);
--   * commit/apply НЕ выполняются: ucimod.commit/save — записывающие заглушки
--     (реальный commit записал бы /etc/config/network!);
--   * sys.call — заглушка (ifdown/ifup не вызываются);
--   * util.ubus — заглушка (возвращает nil, запись только в лог вызовов);
--   * set/set_list/delete — заглушки-рекордеры, ВЫЗЫВАЮЩИЕ оригинал:
--     изменения живут только в ubus-сессии rpcd (дельта /tmp/.uci/network);
--     в конце теста revert + rm /tmp/.uci/network + сверка md5 конфига.
--
-- Семантика заглушек HTTP — как в step2-test.lua (сверено с http.uc):
--   formvalue(name)      — posts[name] как есть;
--   formvaluetable(pref) — к префиксу добавляется «.», ключи БЕЗ префикса,
--                           значения tostring(), пустые ВКЛЮЧАЮТСЯ.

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

-- Валидный тестовый ключ-фикстура (НЕ настоящий): 44 символа base64.
local TESTKEY = string.rep("A", 43) .. "="
-- Ключ с неверным алфавитом (длина верная, но «!» вне base64).
local BADKEY  = string.rep("A", 42) .. "=!"

-- ===== Подстановка HTTP-окружения (luci.http → L.http) =====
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
-- Диспетчер: стабильная заглушка, context.requestargs мутируется между
-- загрузками модели (cbi.load кэша НЕ делает — файл перечитывается).
local disp_stub = {
	context = {
		request = { "admin", "vpn", "wireguard", "edit", "wg0" },
		requestargs = { "wg0" },
		request_path = { "admin", "vpn", "wireguard", "edit", "wg0" },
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
-- ТОЛЬКО метод "luci.wireguard" (ветка добора ключей), всё остальное —
-- сквозняком к оригиналу, иначе тест «не видел» бы конфиг.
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
		-- Фолбэк: локаль в формате ru_RU (как в step2-test.lua)
		require("luci.i18n").setlanguage("ru_RU")
		t = tr("Peer deleted")
	end
	check("i18n: RU-переводы загружены", t == "Пир удалён", tostring(t))
end
local translate  = require("luci.i18n").translate
local translatef = require("luci.i18n").translatef

-- ===== Юнит-тесты хелпера wireguard-peer.lua =====
local H = require("luci.model.cbi.wireguard-peer")
check("хелпер: wg_key_valid — функция", type(H.wg_key_valid) == "function")
check("хелпер: wg_key_validator — функция", type(H.wg_key_validator) == "function")
check("хелпер: assign_tunnel_address — функция", type(H.assign_tunnel_address) == "function")
check("хелпер: define_peer_options — функция", type(H.define_peer_options) == "function")

check("wg_key_valid: TESTKEY → true", H.wg_key_valid(TESTKEY) == true)
check("wg_key_valid: BADKEY (алфавит) → false", H.wg_key_valid(BADKEY) == false)
check("wg_key_valid: короткая строка → false", H.wg_key_valid("abc") == false)
check("wg_key_valid: 44 символа без «=» → false", H.wg_key_valid(string.rep("A", 44)) == false)
check("wg_key_valid: nil → false", H.wg_key_valid(nil) == false)
check("wg_key_valid: число → false", H.wg_key_valid(12345) == false)

-- Фабрика валидаторов: семантика AbstractValue.validate (value, nil) — успех;
-- (nil, сообщение) — ошибка; пустое值 допустимо при rmempty ~= false.
local v = H.wg_key_validator("REQ", "INV")
local r1, m1 = v({ rmempty = false }, nil)
check("валидатор: пустой + rmempty=false → (nil, REQ)", r1 == nil and m1 == "REQ",
	string.format("r=%s m=%s", tostring(r1), tostring(m1)))
local r2, m2 = v({ rmempty = false }, "")
check("валидатор: пустая строка + rmempty=false → (nil, REQ)", r2 == nil and m2 == "REQ")
local r3, m3 = v({ rmempty = false }, TESTKEY)
check("валидатор: TESTKEY + rmempty=false → (TESTKEY, nil)", r3 == TESTKEY and m3 == nil)
local r4, m4 = v({ rmempty = false }, BADKEY)
check("валидатор: BADKEY + rmempty=false → (nil, INV)", r4 == nil and m4 == "INV")
local r5, m5 = v({ }, "")
check("валидатор: пустое + rmempty не false → («», nil)", r5 == "" and m5 == nil)
local r6, m6 = v({ }, BADKEY)
check("валидатор: BADKEY + rmempty не false → (nil, INV)", r6 == nil and m6 == "INV")

-- ===== Базовое состояние UCI =====
local uci0 = require("luci.model.uci").cursor()
local SID = "wg0"
local PEER_TYPE = "wireguard_" .. SID

local md5_before = io.popen("md5sum /etc/config/network 2>/dev/null"):read("*l")
md5_before = md5_before and md5_before:match("^(%w+)") or "?"

-- Занятые /32 и ожидаемый следующий свободный адрес (независимый расчёт,
-- копия логики step2-test.lua) — для проверки assign_tunnel_address.
local occupied = {}
do
	local ifaddrs = uci0:get_list("network", SID, "addresses") or {}
	for _, a in ipairs(ifaddrs) do
		local ip = a:match("^([0-9%.]+)%/")
		if ip then occupied[ip] = true end
	end
	uci0:foreach("network", PEER_TYPE, function(sec)
		local ai = sec.allowed_ips
		if type(ai) == "table" then
			for _, x in ipairs(ai) do
				local ip = type(x) == "string" and x:match("^([0-9%.]+)") or nil
				if ip then occupied[ip] = true end
			end
		elseif type(ai) == "string" then
			local ip = ai:match("^([0-9%.]+)")
			if ip then occupied[ip] = true end
		end
	end)
end
local expected_new_addr
do
	local base24
	for _, a in ipairs(uci0:get_list("network", SID, "addresses") or {}) do
		local ip = a:match("^([0-9%.]+)%/")
		if ip then base24 = (ip:match("^(.+)%.%d+$") or "") .. "." break end
	end
	if base24 then
		for i = 1, 254 do
			local ip = base24 .. i
			if not occupied[ip] then expected_new_addr = ip .. "/32" break end
		end
	end
end

local addr, aerr = H.assign_tunnel_address(SID, PEER_TYPE)
check("assign_tunnel_address(wg0): адрес выдан", addr ~= nil, tostring(aerr))
check("assign_tunnel_address(wg0): == независимому расчёту следующего /32",
	addr == expected_new_addr,
	string.format("получено %s, ожидалось %s", tostring(addr), tostring(expected_new_addr)))
check("assign_tunnel_address(wg0): формат адрес/32",
	type(addr) == "string" and addr:match("^%d+%.%d+%.%d+%.%d+/32$") ~= nil, tostring(addr))

-- Ветка ошибки: интерфейс без IPv4-адресов.
uci0:section("network", "interface", "Test_t012_noaddr")
local a2, e2 = H.assign_tunnel_address("Test_t012_noaddr", PEER_TYPE)
check("assign_tunnel_address: интерфейс без IPv4 → nil + сообщение",
	a2 == nil and e2 == translate("Cannot assign a tunnel address: the interface has no IPv4 address"),
	string.format("a=%s e=%s", tostring(a2), tostring(e2)))
uci0:delete("network", "Test_t012_noaddr")

-- Ветка ошибки: /24 занят целиком (254 адреса интерфейса).
uci0:section("network", "interface", "Test_t012_full")
local full_addrs = {}
for i = 1, 254 do full_addrs[i] = "10.77.0." .. i .. "/24" end
uci0:set_list("network", "Test_t012_full", "addresses", full_addrs)
local a3, e3 = H.assign_tunnel_address("Test_t012_full", "wireguard_Test_t012_full")
check("assign_tunnel_address: подсеть занята → nil + сообщение",
	a3 == nil and e3 == translatef("No free tunnel address in subnet %s.0/24", "10.77.0"),
	string.format("a=%s e=%s", tostring(a3), tostring(e3)))
uci0:delete("network", "Test_t012_full")

-- Реальный пир для сценариев (первый; имя НЕ печатаем).
local victim
uci0:foreach("network", PEER_TYPE, function(s)
	if not victim then victim = s[".name"] end
end)
assert(victim, "нет реального пира для сценариев")
local victim_pub = uci0:get("network", victim, "public_key") -- значение НЕ печатаем
check("у пира есть public_key (условие сценариев P3/P4)",
	victim_pub ~= nil and victim_pub ~= "", "public_key пира отсутствует")
local wg0_disabled = uci0:get("network", SID, "disabled")

-- ===== Загрузка моделей =====
-- set_args подменяет requestargs для следующего cbi.load (и для L.ctx).
local function set_args(args)
	disp_stub.context.requestargs = args
	_G.L.ctx.request_args = args
end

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

local function opt_of(section, name)
	if not section then return nil end
	for _, o in ipairs(section.children or {}) do
		if o.option == name then return o end
	end
end

-- ===== Рендер страницы пира (requestargs = { wg0, <peer> }) =====
set_args({ SID, victim })
local m = load_model()
assert(m, "модель не вернула карту")

check("страница пира: сообщение отсутствует (страница отрендерена)", m.message == nil, tostring(m.message))
-- Задача 015, шаг 4 (дефект A4-2): pageaction теперь выключен намеренно —
-- штатные <input>-кнопки футера подавлены, эталонный блок .cbi-page-actions
-- (дропдаун .important + <button> Save/Reset) эмулируется в шаблоне
-- wireguard-peer-edit/map.htm (как на шаге 3 для страницы интерфейса).
check("страница пира: pageaction выключен (эмуляция page-actions в шаблоне, задача 015 шаг 4)",
	m.pageaction == false, tostring(m.pageaction))
check("страница пира: заголовок содержит имя пира",
	type(m.title) == "string" and m.title:find(victim, 1, true) ~= nil,
	string.format("title тип %s", type(m.title)))
check("страница пира: обратная ссылка на edit/wg0 в description",
	type(m.description) == "string"
	and m.description:find("/admin/vpn/wireguard/edit/" .. SID, 1, true) ~= nil,
	"description отсутствует или без ссылки")
check("страница пира: commit_handler — функция", type(m.commit_handler) == "function")

local s_peer
for _, sec in ipairs(m.children or {}) do
	if sec.section == victim then s_peer = sec end
end
check("страница пира: секция пира найдена", s_peer ~= nil)
if s_peer then
	check("страница пира: тип секции wireguard_wg0", s_peer.sectiontype == PEER_TYPE,
		tostring(s_peer.sectiontype))
	check("страница пира: Add/Delete нет (addremove не включён)", not s_peer.addremove,
		tostring(s_peer.addremove))
end

-- Поля хелпера на странице пира (структура).
local o_pkey  = opt_of(s_peer, "public_key")
local o_ppriv = opt_of(s_peer, "private_key")
local o_psk   = opt_of(s_peer, "preshared_key")
local o_cai   = opt_of(s_peer, "client_allowed_ips")
local o_ai    = opt_of(s_peer, "allowed_ips")
local o_eh    = opt_of(s_peer, "endpoint_host")
local o_ep    = opt_of(s_peer, "endpoint_port")
local o_ka    = opt_of(s_peer, "persistent_keepalive")
local o_rai   = opt_of(s_peer, "route_allowed_ips")
local o_pdis  = opt_of(s_peer, "disabled")
local o_pdesc = opt_of(s_peer, "description")
check("страница пира: все 11 полей пира на месте",
	o_pkey and o_ppriv and o_psk and o_cai and o_ai and o_eh and o_ep
	and o_ka and o_rai and o_pdis and o_pdesc)

check("страница пира: public_key rmempty=false, datatype=base64, валидатор — функция",
	o_pkey and o_pkey.rmempty == false and o_pkey.datatype == "base64"
	and type(o_pkey.validate) == "function")
check("страница пира: private_key — masked (password), datatype=base64",
	o_ppriv and o_ppriv.password == true and o_ppriv.datatype == "base64")
check("страница пира: preshared_key — masked (password)",
	o_psk and o_psk.password == true)
check("страница пира: client_allowed_ips datatype=ipmask",
	o_cai and o_cai.datatype == "ipmask")
check("страница пира: allowed_ips readonly=true", o_ai and o_ai.readonly == true)
check("страница пира: endpoint_host datatype=host", o_eh and o_eh.datatype == "host")
check("страница пира: endpoint_port datatype=port, placeholder=51820",
	o_ep and o_ep.datatype == "port" and o_ep.placeholder == "51820")
check("страница пира: persistent_keepalive datatype=range(0,65535)",
	o_ka and o_ka.datatype == "range(0,65535)")
check("страница пира: route_allowed_ips — поле есть", o_rai ~= nil)
check("страница пира: disabled — инверсия Flag (enabled=0, disabled=1, default=0)",
	o_pdis and o_pdis.enabled == "0" and o_pdis.disabled == "1" and o_pdis.default == "0")

-- cfgvalue client_allowed_ips на странице пира: дефолт {0.0.0.0/0} при пустой
-- опции (временная секция в сессии, потом удаляем).
do
	uci0:section("network", PEER_TYPE, "Test_t012_cv")
	local cv_empty = o_cai:cfgvalue("Test_t012_cv")
	check("страница пира: cfgvalue cai — пустая опция → {0.0.0.0/0}",
		type(cv_empty) == "table" and cv_empty[1] == "0.0.0.0/0",
		type(cv_empty) == "table" and tostring(cv_empty[1]) or tostring(cv_empty))
	uci0:set("network", "Test_t012_cv", "client_allowed_ips", "10.99.0.0/24")
	local cv_set = o_cai:cfgvalue("Test_t012_cv")
	check("страница пира: cfgvalue cai — заданная опция → значение из UCI",
		type(cv_set) == "table" and cv_set[1] == "10.99.0.0/24", tostring(cv_set))
	uci0:delete("network", "Test_t012_cv")
end

-- ===== Сценарии parse страницы пира =====
local function reset_posts()
	for k in pairs(posts) do posts[k] = nil end
	posts["cbi.submit"] = "1"
	m.state = nil
	m.proceed = false
	m.changed = false
	m.apply_needed = nil
	m.message = nil
	m.save = true
	for _, sec in ipairs(m.children or {}) do
		sec.error = nil
		sec.changed = false
		sec.tag_error, sec.tag_invalid, sec.tag_deperror = {}, {}, {}
		if sec.children then
			for _, o in ipairs(sec.children) do
				o.error = nil
				o.tag_error, o.tag_invalid, o.tag_missing, o.tag_reqerror = {}, {}, {}, {}
			end
		end
	end
end

local function run_parse()
	local ok2, rc = pcall(m.parse, m)
	if not ok2 then return nil, rc end
	return rc, nil
end

local function has_set(secname, opt)
	for _, s in ipairs(rec.sets) do
		if s == "network:" .. secname .. ":" .. opt then return true end
	end
	return false
end

-- Ключ «длина 44 + base64-алфавит» (значение НЕ печатаем).
local function is_wgkey(v)
	if type(v) ~= "string" or #v ~= 44 or v:sub(44) ~= "=" then return false end
	return #v:sub(1, 43):gsub("[A-Za-z0-9+/]", "") == 0
end

local rc, err

-- ----- P1: пустой public_key → ошибка обязательности (как в инлайн-форме) -----
reset_posts(); reset_rec()
posts["cbid.network." .. victim .. ".public_key"] = ""
rc, err = run_parse()
check("P1: пустой public_key → FORM_INVALID", rc == FORM_INVALID, tostring(err or rc))
check("P1: map.save = false", m.save == false)
check("P1: сообщение «Публичный ключ обязателен»",
	o_pkey.error ~= nil and o_pkey.error[victim] == "Публичный ключ обязателен",
	o_pkey.error and tostring(o_pkey.error[victim]) or "error=nil")
check("P1: тег missing у public_key",
	o_pkey.tag_missing ~= nil and o_pkey.tag_missing[victim] == true)
check("P1: public_key в сессии не перезаписан",
	uci0:get("network", victim, "public_key") ~= "")
check("P1: commit/save/syscalls не вызывались",
	#rec.commits == 0 and #rec.saves == 0 and #rec.syscalls == 0)

-- ----- P2: BADKEY у трёх ключей пира — точные сообщения (как в инлайн-форме) -----
reset_posts(); reset_rec()
posts["cbid.network." .. victim .. ".public_key"]    = BADKEY
posts["cbid.network." .. victim .. ".private_key"]   = BADKEY
posts["cbid.network." .. victim .. ".preshared_key"] = BADKEY
rc, err = run_parse()
check("P2: BADKEY-ключи → FORM_INVALID", rc == FORM_INVALID, tostring(err or rc))
check("P2: map.save = false", m.save == false)
check("P2: публичный ключ — точное сообщение",
	o_pkey.error ~= nil and o_pkey.error[victim] ==
	"Неверный формат публичного ключа пира (ожидается 44 символа base64)",
	o_pkey.error and tostring(o_pkey.error[victim]) or "error=nil")
check("P2: приватный ключ пира — точное сообщение",
	o_ppriv.error ~= nil and o_ppriv.error[victim] ==
	"Неверный формат приватного ключа пира (ожидается 44 символа base64)",
	o_ppriv.error and tostring(o_ppriv.error[victim]) or "error=nil")
check("P2: preshared key — точное сообщение",
	o_psk.error ~= nil and o_psk.error[victim] ==
	"Неверный формат дополнительного ключа (ожидается 44 символа base64)",
	o_psk.error and tostring(o_psk.error[victim]) or "error=nil")
check("P2: BADKEY не записан в сессию",
	uci0:get("network", victim, "public_key") ~= BADKEY
	and uci0:get("network", victim, "private_key") ~= BADKEY)
check("P2: commit/save/syscalls не вызывались",
	#rec.commits == 0 and #rec.saves == 0 and #rec.syscalls == 0)

-- ----- P3: валидное сохранение БЕЗ apply -----
-- Присылаются public_key + все опциональные поля с сырыми значениями из UCI
-- (иначе rmempty=true сделал бы remove() — артефакт сессии, см. step2 S8).
-- readonly allowed_ips никогда не присылается.
reset_posts(); reset_rec()
posts["cbid.network." .. victim .. ".public_key"] = victim_pub
for _, opt in ipairs({ "private_key", "preshared_key", "description",
                       "endpoint_host", "endpoint_port", "persistent_keepalive" }) do
	local raw = uci0:get("network", victim, opt)
	if raw ~= nil and raw ~= "" then
		posts["cbid.network." .. victim .. "." .. opt] = raw
	end
end
local cai_raw = uci0:get("network", victim, "client_allowed_ips")
posts["cbid.network." .. victim .. ".client_allowed_ips"] = cai_raw or "0.0.0.0/0"
rc, err = run_parse()
check("P3: полный parse без ошибки", rc ~= nil, tostring(err))
check("P3: state — FORM_VALID или FORM_CHANGED (не INVALID)",
	rc == FORM_VALID or rc == FORM_CHANGED, tostring(rc))
check("P3: ошибок валидации нет (map.save = true)", m.save == true)
check("P3: ошибок ключей пира нет",
	o_pkey.error == nil and o_ppriv.error == nil and o_psk.error == nil
	and o_cai.error == nil)
check("P3: uci:save вызван (блок save при self.save)", #rec.saves >= 1)
-- commit_handler вызывается на КАЖДОМ успешном parse (Map.parse, cbi.lua
-- 420–422, внутри «if self.save then»), НЕ зависит от cbi.apply → здесь
-- ожидаются commit + syscalls, а не их отсутствие.
check("P3: commit_handler отработал: commit network",
	#rec.commits >= 1 and rec.commits[#rec.commits] == "network",
	table.concat(rec.commits, ","))
do
	local has_ifdown, has_ifup = false, false
	for _, sc in ipairs(rec.syscalls) do
		if sc:find("/sbin/ifdown") then has_ifdown = true end
		if sc:find("/sbin/ifup") then has_ifup = true end
	end
	check("P3: commit_handler отработал: ifdown интерфейса", has_ifdown,
		table.concat(rec.syscalls, " | "))
	if wg0_disabled ~= "1" then
		check("P3: ifup интерфейса вызван (wg0 не disabled)", has_ifup,
			table.concat(rec.syscalls, " | "))
	else
		check("P3: ifup НЕ вызван (wg0 disabled)", not has_ifup,
			table.concat(rec.syscalls, " | "))
	end
end
check("P3: ubus не вызывался (у wg0 есть public_key — ветка добора пропущена)",
	#rec.ubus == 0)
check("P3: public_key пира цел (44 base64, значение не печатаем)",
	is_wgkey(uci0:get("network", victim, "public_key")))

-- ----- P4: Save & Apply (apply-ветка → commit_handler) -----
reset_posts(); reset_rec()
posts["cbi.apply"] = "1"
posts["cbid.network." .. victim .. ".public_key"] = victim_pub
rc, err = run_parse()
check("P4: apply-parse отработал (не INVALID)", rc ~= FORM_INVALID, tostring(err or rc))
check("P4: commit network вызван (commit_handler)",
	#rec.commits >= 1 and rec.commits[#rec.commits] == "network",
	table.concat(rec.commits, ","))
local has_ifdown, has_ifup = false, false
for _, sc in ipairs(rec.syscalls) do
	if sc:find("/sbin/ifdown") then has_ifdown = true end
	if sc:find("/sbin/ifup") then has_ifup = true end
end
check("P4: ifdown интерфейса вызван (перезапуск родителя wg0)", has_ifdown,
	table.concat(rec.syscalls, " | "))
if wg0_disabled ~= "1" then
	check("P4: ifup интерфейса вызван (wg0 не disabled)", has_ifup,
		table.concat(rec.syscalls, " | "))
else
	check("P4: ifup НЕ вызван (wg0 disabled)", not has_ifup,
		table.concat(rec.syscalls, " | "))
end
check("P4: ubus не вызывался (у wg0 есть public_key — ветка добора пропущена)",
	#rec.ubus == 0)

-- ----- P5: изменение поля без apply -----
reset_posts(); reset_rec()
posts["cbid.network." .. victim .. ".description"] = "Test t012 desc"
posts["cbid.network." .. victim .. ".public_key"] = victim_pub
rc, err = run_parse()
check("P5: изменение description → FORM_CHANGED (или changed=true)",
	rc == FORM_CHANGED or m.changed == true, tostring(rc))
check("P5: запись description в сессию (uci:set)",
	has_set(victim, "description"), table.concat(rec.sets, " | "))
-- commit_handler вызывается на каждом успешном parse (см. комментарий в P3).
check("P5: commit_handler отработал: commit network",
	#rec.commits >= 1 and rec.commits[#rec.commits] == "network",
	table.concat(rec.commits, ","))
do
	local has_ifdown, has_ifup = false, false
	for _, sc in ipairs(rec.syscalls) do
		if sc:find("/sbin/ifdown") then has_ifdown = true end
		if sc:find("/sbin/ifup") then has_ifup = true end
	end
	check("P5: commit_handler отработал: ifdown интерфейса", has_ifdown,
		table.concat(rec.syscalls, " | "))
	if wg0_disabled ~= "1" then
		check("P5: ifup интерфейса вызван (wg0 не disabled)", has_ifup,
			table.concat(rec.syscalls, " | "))
	else
		check("P5: ifup НЕ вызван (wg0 disabled)", not has_ifup,
			table.concat(rec.syscalls, " | "))
	end
end
check("P5: ubus не вызывался (ветка добора пропущена)", #rec.ubus == 0)

-- ===== Ветка «Peer not found» (сообщение БЕЗ формы) =====
local NOTFOUND_MSG = translate("Peer not found")

-- N1: пира нет.
set_args({ SID, "Test_t012_nope" })
local mn1 = load_model()
check("N1: несуществующий пир → pageaction=false", mn1.pageaction == false, tostring(mn1.pageaction))
check("N1: сообщение «Peer not found»", mn1.message == NOTFOUND_MSG, tostring(mn1.message))
check("N1: форма отсутствует (нет секций)", not (mn1.children and next(mn1.children)))
check("N1: обратная ссылка на edit/wg0",
	type(mn1.description) == "string"
	and mn1.description:find("/admin/vpn/wireguard/edit/" .. SID, 1, true) ~= nil)

-- N2: интерфейс не WireGuard (нет proto).
uci0:section("network", "interface", "Test_t012_plain")
set_args({ "Test_t012_plain", "Testpeer" })
local mn2 = load_model()
check("N2: не-WireGuard интерфейс → сообщение «Peer not found»",
	mn2.pageaction == false and mn2.message == NOTFOUND_MSG,
	string.format("pageaction=%s message=%s", tostring(mn2.pageaction), tostring(mn2.message)))
check("N2: форма отсутствует", not (mn2.children and next(mn2.children)))
check("N2: обратная ссылка на edit/Test_t012_plain",
	type(mn2.description) == "string"
	and mn2.description:find("/admin/vpn/wireguard/edit/Test_t012_plain", 1, true) ~= nil)
uci0:delete("network", "Test_t012_plain")

-- N3: секция есть, но чужой тип (не пир этого интерфейса).
uci0:section("network", "wireguard_dummy", "Test_t012_wrong")
set_args({ SID, "Test_t012_wrong" })
local mn3 = load_model()
check("N3: чужой тип секции → сообщение «Peer not found»",
	mn3.pageaction == false and mn3.message == NOTFOUND_MSG,
	string.format("pageaction=%s message=%s", tostring(mn3.pageaction), tostring(mn3.message)))
check("N3: форма отсутствует", not (mn3.children and next(mn3.children)))
uci0:delete("network", "Test_t012_wrong")

-- N4: недопустимое имя пира (символ вне [a-zA-Z0-9_]).
set_args({ SID, "Test!t012" })
local mn4 = load_model()
check("N4: недопустимое имя пира → сообщение «Peer not found»",
	mn4.pageaction == false and mn4.message == NOTFOUND_MSG,
	string.format("pageaction=%s message=%s", tostring(mn4.pageaction), tostring(mn4.message)))

-- N5: пир = имя интерфейса (edit/wg0/wg0): секция wg0 имеет тип interface.
set_args({ SID, SID })
local mn5 = load_model()
check("N5: edit/wg0/wg0 → сообщение «Peer not found»",
	mn5.pageaction == false and mn5.message == NOTFOUND_MSG,
	string.format("pageaction=%s message=%s", tostring(mn5.pageaction), tostring(mn5.message)))
check("N5: wg0 не тронут (тип interface)",
	type(uci0:get_all("network", SID)) == "table"
	and uci0:get("network", SID, "proto") == "wireguard")

-- ===== Регрессия инлайн-страницы edit/wg0 (requestargs = { wg0 }) =====
set_args({ SID })
local mi = load_model()
assert(mi, "инлайн-модель не вернула карту")
check("регрессия: инлайн-страница без сообщения", mi.message == nil, tostring(mi.message))
check("регрессия: заголовок задан", type(mi.title) == "string")
check("регрессия: commit_handler — функция", type(mi.commit_handler) == "function")
local s_peers_i, s_if_i
for _, sec in ipairs(mi.children or {}) do
	if sec.section == SID then s_if_i = sec end
	if sec.sectiontype == PEER_TYPE then s_peers_i = sec end
end
check("регрессия: секция интерфейса и секция пиров найдены", s_if_i ~= nil and s_peers_i ~= nil)
check("регрессия: addremove инлайн-секции пиров сохранён",
	s_peers_i and s_peers_i.addremove == true, tostring(s_peers_i and s_peers_i.addremove))
local ip_pkey = opt_of(s_peers_i, "public_key")
local ip_ai   = opt_of(s_peers_i, "allowed_ips")
local ip_pdis = opt_of(s_peers_i, "disabled")
local ip_cai  = opt_of(s_peers_i, "client_allowed_ips")
local ip_priv = opt_of(s_if_i, "private_key")
check("регрессия: public_key пира rmempty=false + валидатор — функция",
	ip_pkey and ip_pkey.rmempty == false and type(ip_pkey.validate) == "function")
check("регрессия: allowed_ips readonly=true", ip_ai and ip_ai.readonly == true)
check("регрессия: disabled — инверсия Flag",
	ip_pdis and ip_pdis.enabled == "0" and ip_pdis.disabled == "1")
check("регрессия: private_key интерфейса — валидатор хелпера установлен",
	ip_priv and type(ip_priv.validate) == "function")
do
	uci0:section("network", PEER_TYPE, "Test_t012_cv2")
	local cv = ip_cai:cfgvalue("Test_t012_cv2")
	check("регрессия: cfgvalue cai инлайн-секции → {0.0.0.0/0} при пустой опции",
		type(cv) == "table" and cv[1] == "0.0.0.0/0",
		type(cv) == "table" and tostring(cv[1]) or tostring(cv))
	uci0:delete("network", "Test_t012_cv2")
end

-- ===== Очистка =====
-- Все изменения жили в ubus-сессии; rpcd персистит дельту в /tmp/.uci/<config>
-- и libuci подмешивает её при любых чтениях. Откатываем сессию и удаляем дельту.
uci0:revert("network")
uci0:revert("firewall")
os.execute("rm -f /tmp/.uci/network /tmp/.uci/firewall")

local md5_after = io.popen("md5sum /etc/config/network 2>/dev/null"):read("*l")
md5_after = md5_after and md5_after:match("^(%w+)") or "?"
check("файл /etc/config/network не изменён", md5_before == md5_after,
	string.format("%s → %s", md5_before, md5_after))

-- ===== Итог =====
print(string.format("\nИТОГ: %d pass, %d fail", passes, fails))
os.exit(fails > 0 and 1 or 0)