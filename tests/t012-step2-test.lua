-- Тест задачи 012, шаг 2: страница создания пира edit/<iface>/newpeer.
-- Покрывает:
--   * рендер страницы создания (делегирование из wireguard-edit.lua при
--     requestargs = { <iface>, "newpeer" }): SimpleForm, заголовок, Back-
--     ссылка, 12 полей (peer_name + 11 полей хелпера), public_key.rmempty
--     переопределён в true, reset выключен, commit_handler отсутствует;
--     задача 023: при рендере (GET) public_key.default/private_key.default
--     = сгенерированная пара (фейковые ключи заглушки ubus, generateKeyPair
--     вызван ровно один раз); на POST-сабмитах построение формы ключи НЕ
--     генерирует (поэтому «ноль ubus-вызовов при отклонениях» ниже в силе);
--   * прямой вызов модели (require("luci.model.cbi.wireguard-peer-new")(sid))
--     и fallback-чтение requestargs при пустом sid;
--   * отклонения handle(): имя «newpeer» (зарезервировано), недопустимое
--     имя, пустое имя, дубликат существующего пира, только public_key без
--     private_key, BADKEY-ключ (FORM_INVALID на этапе parse) — errmessage
--     установлены, НОЛЬ сайд-эффектов (секций/записей/commit/save/syscalls/
--     redirect);
--   * успешное создание пира: пустые ключи → generateKeyPair (фейковые
--     ключи из заглушки ubus), uci:section тип wireguard_<iface>, запись
--     public_key/private_key/client_allowed_ips/allowed_ips (+ опциональные
--     поля формы, флаг disabled при снятой галочке), save → commit network,
--     ifdown/ifup интерфейса, redirect на /admin/vpn/wireguard/edit/<iface>;
--   * создание с приватным ключом (публичный добирается через ubus
--     getPublicAndPrivateKeyFromPrivate — фейковый ответ) и с обоими ключами
--     из формы (без вызова generateKeyPair);
--   * ветку «Interface not found» (несуществующий интерфейс / не-WireGuard /
--     недопустимое имя) — сообщение БЕЗ формы;
--   * запрет имени «newpeer» в Add-ветке инлайн-страницы edit/wg0
--     (FORM_INVALID + сообщение «reserved»);
--   * регрессию: инлайн-страница edit/wg0 (addremove, поля хелпера) и
--     страница пира edit/wg0/<peer> рендерятся как в шаге 1.
-- Запуск на роутере: /usr/bin/lua /tmp/t012-step2-test.lua
--
-- Безопасность (те же правила, что в t012-step1-test.lua):
--   * реальные приватные/публичные ключи НЕ печатаются (только длина/алфавит;
--     сравнение — без вывода значений); ключи-фикстуры и «фейковые» ключи из
--     заглушки ubus — тестовые (string.rep), не настоящие;
--   * имена реальных пиров НЕ печатаются (находятся динамически);
--   * commit/apply НЕ выполняются: ucimod.commit/save — записывающие заглушки;
--   * sys.call — заглушка (ifdown/ifup не вызываются);
--   * util.ubus — заглушка: «uci» сквозняком, «luci.wireguard» — фейковые
--     ключи (generateKeyPair/getPublicAndPrivateKeyFromPrivate);
--   * set/set_list/delete — заглушки-рекордеры, ВЫЗЫВАЮЩИЕ оригинал:
--     изменения живут только в ubus-сессии rpcd (дельта /tmp/.uci/network);
--     в конце теста revert + rm /tmp/.uci/network + сверка md5 конфига.
--
-- Семантика заглушек HTTP — как в t012-step1-test.lua (сверено с http.uc):
--   formvalue(name)      — posts[name] как есть;
--   formvaluetable(pref) — к префиксу добавляется «.», ключи БЕЗ префикса,
--                           значения tostring(), пустые ВКЛЮЧАЮТСЯ.
-- Сигнатуры заглушек L.http — (self, ...): модуль luci.http перекатывает
-- вызовы как L.http:method(...) (сверено с /usr/lib/lua/luci/http.lua).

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

-- Константы состояний форм (сверено с cbi.lua строки 19–25).
local FORM_NODATA, FORM_PROCEED, FORM_VALID, FORM_DONE = 0, 0, 1, 1
local FORM_INVALID, FORM_CHANGED, FORM_SKIP = -1, 2, 4

-- ===== Ключи-фикстуры (тестовые, НЕ настоящие; значения НЕ печатаются) =====
local TESTKEY_A = string.rep("A", 43) .. "="   -- валидный public_key из формы
local TESTKEY_B = string.rep("B", 43) .. "="   -- валидный private_key из формы
local BADKEY    = string.rep("A", 42) .. "=!"  -- неверный алфавит
-- «Фейковые» ключи, которые возвращает заглушка ubus (не настоящие):
local FAKEPRIV  = string.rep("C", 43) .. "="
local FAKEPUB   = string.rep("D", 43) .. "="
local FAKEPUB2  = string.rep("E", 43) .. "="

-- Ключ «длина 44 + base64-алфавит» (значение НЕ печатаем).
local function is_wgkey(v)
	if type(v) ~= "string" or #v ~= 44 or v:sub(44) ~= "=" then return false end
	return #v:sub(1, 43):gsub("[A-Za-z0-9+/]", "") == 0
end

-- ===== Рекордер побочных эффектов =====
-- Определяется ДО HTTP-заглушки: её closure redirect ссылается на rec.
local rec = { commits = {}, saves = {}, syscalls = {}, sets = {}, setlists = {},
              dels = {}, ubus = {}, redirects = {} }
local function reset_rec()
	rec.commits, rec.saves, rec.syscalls = {}, {}, {}
	rec.sets, rec.setlists, rec.dels, rec.ubus = {}, {}, {}, {}
	rec.redirects = {}
end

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
	redirect = function(self, u)
		rec.redirects[#rec.redirects + 1] = tostring(u)
	end,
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
ucimod.set_list = function(self, config, section, option, ...)
	rec.setlists[#rec.setlists + 1] = tostring(config) .. ":" .. tostring(section) .. ":" .. tostring(option)
	return orig_set_list(self, config, section, option, ...)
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
-- ТОЛЬКО метод "luci.wireguard" (генерация/добор ключей) и возвращает
-- ФЕЙКОВЫЕ ключи-фикстуры (настоящие НЕ вызываются и НЕ печатаются); всё
-- остальное — сквозняком к оригиналу, иначе тест «не видел» бы конфиг.
local orig_ubus = utilmod.ubus
utilmod.ubus = function(host, method, ...)
	if host == "uci" then
		return orig_ubus(host, method, ...)
	end
	rec.ubus[#rec.ubus + 1] = tostring(method)
	if method == "generateKeyPair" then
		return { keys = { priv = FAKEPRIV, pub = FAKEPUB } }
	elseif method == "getPublicAndPrivateKeyFromPrivate" then
		return { keys = { pub = FAKEPUB2 } }
	end
	return nil
end

-- ===== i18n (ДО загрузки моделей: msgstr фиксируются при загрузке) =====
require("luci.i18n").setlanguage("ru")
do
	local tr = require("luci.i18n").translate
	local t = tr("New peer")
	if t ~= "Новый пир" then
		-- Фолбэк: локаль в формате ru_RU (как в t012-step1-test.lua)
		require("luci.i18n").setlanguage("ru_RU")
		t = tr("New peer")
	end
	check("i18n: RU-переводы загружены («Новый пир»)", t == "Новый пир", tostring(t))
end
local translate  = require("luci.i18n").translate
local translatef = require("luci.i18n").translatef
-- Новые msgids шага 2 переводов НЕ имеют (i18n отложен — см. report.2.md):
-- translate/translatef возвращают msgid как есть. Проверяем это явно.
check("i18n: «Interface not found» переведён",
	translate("Interface not found") == "Интерфейс не найден")
check("i18n: новые msgids шага 2 без перевода (i18n отложен)",
	translate("The peer name %s is reserved") == "The peer name %s is reserved"
	and translate("Private key is required when the public key is specified")
		== "Private key is required when the public key is specified"
	and translate("Back to the interface") == "Back to the interface")

-- ===== Базовое состояние UCI =====
local uci0 = require("luci.model.uci").cursor()
local SID = "wg0"
local PEER_TYPE = "wireguard_" .. SID

local md5_before = io.popen("md5sum /etc/config/network 2>/dev/null"):read("*l")
md5_before = md5_before and md5_before:match("^(%w+)") or "?"

-- Реальный пир для регрессии (первый; имя НЕ печатаем).
local victim
uci0:foreach("network", PEER_TYPE, function(s)
	if not victim then victim = s[".name"] end
end)
assert(victim, "нет реального пира для регрессионных сценариев")
local wg0_disabled = uci0:get("network", SID, "disabled")
local wg0_has_pub = (uci0:get("network", SID, "public_key") or "") ~= ""

-- Имена тестовых пиров (не должны существовать до теста).
local NEW1, NEW2, NEW3 = "Test_t012_newpeer", "Test_t012_h8", "Test_t012_h9"
assert(uci0:get_all("network", NEW1) == nil, NEW1 .. " уже существует")
assert(uci0:get_all("network", NEW2) == nil, NEW2 .. " уже существует")
assert(uci0:get_all("network", NEW3) == nil, NEW3 .. " уже существует")

-- Независимый расчёт следующего свободного /32 (копия логики t012-step1-test):
-- для проверки allowed_ips, выдаваемого handle() при создании.
local function next_free_addr()
	local occupied = {}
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
	local base24
	for _, a in ipairs(uci0:get_list("network", SID, "addresses") or {}) do
		local ip = a:match("^([0-9%.]+)%/")
		if ip then base24 = (ip:match("^(.+)%.%d+$") or "") .. "." break end
	end
	if not base24 then return nil end
	for i = 1, 254 do
		local ip = base24 .. i
		if not occupied[ip] then return ip .. "/32" end
	end
	return nil
end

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

-- ===== R1: рендер страницы создания (делегирование edit/wg0/newpeer) =====
set_args({ SID, "newpeer" })
local m = load_model()
assert(m, "модель не вернула карту")

check("R1: модель — SimpleForm (config wireguard-peer-new)", m.config == "wireguard-peer-new",
	tostring(m.config))
check("R1: заголовок содержит «Новый пир» и имя интерфейса",
	type(m.title) == "string" and m.title:find("Новый пир", 1, true) ~= nil
	and m.title:find(SID, 1, true) ~= nil,
	string.format("title тип %s", type(m.title)))
check("R1: description содержит Back-ссылку на edit/wg0",
	type(m.description) == "string"
	and m.description:find("/admin/vpn/wireguard/edit/" .. SID, 1, true) ~= nil,
	"description отсутствует или без ссылки")
check("R1: description содержит msgid «Back to the interface» (i18n отложен)",
	type(m.description) == "string"
	and m.description:find(translate("Back to the interface"), 1, true) ~= nil)
check("R1: сообщение отсутствует (страница отрендерена)", m.message == nil, tostring(m.message))
check("R1: pageaction выключен (SimpleForm по умолчанию)", m.pageaction == false,
	tostring(m.pageaction))
check("R1: reset выключен", m.reset == false, tostring(m.reset))
check("R1: handle — функция", type(m.handle) == "function")
check("R1: commit_handler отсутствует (не Map)", m.commit_handler == nil,
	type(m.commit_handler))

local s_new
for _, sec in ipairs(m.children or {}) do
	if sec.sectiontype == nil then s_new = sec end
end
check("R1: ровно одна секция SimpleSection", s_new ~= nil and #(m.children or {}) == 1)

-- 12 полей: peer_name + 11 полей хелпера.
local o_name  = opt_of(s_new, "peer_name")
local o_pkey  = opt_of(s_new, "public_key")
local o_ppriv = opt_of(s_new, "private_key")
local o_psk   = opt_of(s_new, "preshared_key")
local o_cai   = opt_of(s_new, "client_allowed_ips")
local o_ai    = opt_of(s_new, "allowed_ips")
local o_eh    = opt_of(s_new, "endpoint_host")
local o_ep    = opt_of(s_new, "endpoint_port")
local o_ka    = opt_of(s_new, "persistent_keepalive")
local o_rai   = opt_of(s_new, "route_allowed_ips")
local o_pdis  = opt_of(s_new, "disabled")
local o_pdesc = opt_of(s_new, "description")
check("R1: все 12 полей (peer_name + 11 хелпера) на месте",
	o_name and o_pkey and o_ppriv and o_psk and o_cai and o_ai and o_eh
	and o_ep and o_ka and o_rai and o_pdis and o_pdesc,
	string.format("найдено: name=%s pkey=%s ppriv=%s",
		tostring(o_name ~= nil), tostring(o_pkey ~= nil), tostring(o_ppriv ~= nil)))
check("R1: peer_name — label «Новый пир», datatype НЕ задан (валидация в handle)",
	o_name and o_name.title == "Новый пир" and o_name.datatype == nil,
	string.format("title=%s datatype=%s",
		tostring(o_name and o_name.title), tostring(o_name and o_name.datatype)))
check("R1: public_key rmempty ПЕРЕОПРЕДЕЛЁН в true (ключи необязательны при создании)",
	o_pkey and o_pkey.rmempty == true, tostring(o_pkey and o_pkey.rmempty))

-- Задача 023: при рендере (GET-построение формы) поля ключей получают
-- сгенерированную пару в default-значениях. Значения — фейковые фикстуры
-- заглушки ubus; НЕ печатаем, только сравнение + проверка формата.
check("R1: public_key.default/private_key.default — сгенерированная пара (задача 023)",
	o_pkey and o_pkey.default == FAKEPUB
	and o_ppriv and o_ppriv.default == FAKEPRIV
	and is_wgkey(o_pkey and o_pkey.default) and is_wgkey(o_ppriv and o_ppriv.default))
check("R1: при рендере вызван ровно один ubus generateKeyPair (задача 023)",
	#rec.ubus == 1 and rec.ubus[1] == "generateKeyPair",
	table.concat(rec.ubus, ","))
check("R1: public_key — валидатор хелпера — функция",
	o_pkey and type(o_pkey.validate) == "function")
check("R1: private_key — masked (password), datatype=base64",
	o_ppriv and o_ppriv.password == true and o_ppriv.datatype == "base64")
check("R1: preshared_key — masked (password)", o_psk and o_psk.password == true)
check("R1: client_allowed_ips datatype=ipmask", o_cai and o_cai.datatype == "ipmask")
check("R1: allowed_ips readonly=true", o_ai and o_ai.readonly == true)
check("R1: endpoint_host datatype=host", o_eh and o_eh.datatype == "host")
check("R1: endpoint_port datatype=port, placeholder=51820",
	o_ep and o_ep.datatype == "port" and o_ep.placeholder == "51820")
check("R1: persistent_keepalive datatype=range(0,65535)",
	o_ka and o_ka.datatype == "range(0,65535)")
check("R1: route_allowed_ips — поле есть", o_rai ~= nil)
check("R1: disabled — инверсия Flag (enabled=0, disabled=1, default=0)",
	o_pdis and o_pdis.enabled == "0" and o_pdis.disabled == "1" and o_pdis.default == "0")

-- ===== R2: прямой вызов модели + fallback requestargs =====
local peer_new_mod = require("luci.model.cbi.wireguard-peer-new")
check("R2: модуль возвращает функцию", type(peer_new_mod) == "function")

local m2 = peer_new_mod(SID)
check("R2: прямой вызов с sid — SimpleForm с заголовком и тем же набором полей",
	type(m2) == "table" and m2.config == "wireguard-peer-new"
	and type(m2.title) == "string" and m2.title:find(SID, 1, true) ~= nil
	and type(m2.handle) == "function")
do
	local n = 0
	for _, sec in ipairs(m2.children or {}) do
		for _, o in ipairs(sec.children or {}) do n = n + 1 end
	end
	check("R2: у прямой карты те же 12 полей", n == 12, tostring(n))
end

-- Fallback: sid не передан, имя интерфейса берётся из context.requestargs.
set_args({ SID, "newpeer" })
local m3 = peer_new_mod(nil)
check("R2: fallback — sid=nil читает requestargs[1]",
	type(m3) == "table" and m3.config == "wireguard-peer-new"
	and type(m3.title) == "string" and m3.title:find(SID, 1, true) ~= nil)
local m4 = peer_new_mod("")
check("R2: fallback — sid=\"\" читает requestargs[1]",
	type(m4) == "table" and m4.config == "wireguard-peer-new")

-- ===== Сценарии handle страницы создания =====
local PREFIX = "cbid.wireguard-peer-new.1."
local HIDDEN_DIS = "cbi.cbe.wireguard-peer-new.1.disabled"

local function reset_posts()
	for k in pairs(posts) do posts[k] = nil end
	posts["cbi.submit"] = "1"
end

local function reload_newpeer_form()
	set_args({ SID, "newpeer" })
	local mm = load_model()
	assert(mm, "модель не вернула карту")
	return mm
end

local function run_parse(fm)
	local ok2, rc = pcall(fm.parse, fm)
	if not ok2 then return nil, rc end
	return rc, nil
end

local function has_set(secname, opt)
	for _, s in ipairs(rec.sets) do
		if s == "network:" .. secname .. ":" .. opt then return true end
	end
	return false
end

-- Ноль сайд-эффектов: ни записей, ни commit/save, ни syscalls, ни redirect,
-- ни ubus-вызовов. Возвращает true + описание первого нарушения.
local function no_side_effects()
	if #rec.sets > 0 then return false, "sets: " .. table.concat(rec.sets, " | ") end
	if #rec.setlists > 0 then return false, "setlists" end
	if #rec.dels > 0 then return false, "dels" end
	if #rec.commits > 0 then return false, "commits: " .. table.concat(rec.commits, ",") end
	if #rec.saves > 0 then return false, "saves: " .. table.concat(rec.saves, ",") end
	if #rec.syscalls > 0 then return false, "syscalls: " .. table.concat(rec.syscalls, " | ") end
	if #rec.redirects > 0 then return false, "redirects: " .. table.concat(rec.redirects, ",") end
	if #rec.ubus > 0 then return false, "ubus: " .. table.concat(rec.ubus, ",") end
	return true, nil
end

-- ----- H1: зарезервированное имя «newpeer» -----
do
	reset_posts(); reset_rec()
	posts[PREFIX .. "peer_name"] = "newpeer"
	local fm = reload_newpeer_form()
	local rc, err = run_parse(fm)
	check("H1: reserved-имя — parse отработал (state FORM_VALID, handle вернул true)",
		rc == FORM_VALID, tostring(err or rc))
	check("H1: errmessage — «The peer name %s is reserved» (msgid, i18n отложен)",
		fm.errmessage == translatef("The peer name %s is reserved", "newpeer"),
		tostring(fm.errmessage))
	check("H1: страница перерендерена (dorender=true)", fm.dorender == true,
		tostring(fm.dorender))
	local okk, why = no_side_effects()
	check("H1: ноль сайд-эффектов", okk, why)
	check("H1: секция «newpeer» не создана", uci0:get_all("network", "newpeer") == nil)
end

-- ----- H2: недопустимое имя -----
do
	reset_posts(); reset_rec()
	posts[PREFIX .. "peer_name"] = "Test!t012"
	local fm = reload_newpeer_form()
	local rc, err = run_parse(fm)
	check("H2: недопустимое имя — errmessage «Invalid peer name...»",
		fm.errmessage == translate("Invalid peer name: only Latin letters, digits and underscore"),
		tostring(fm.errmessage))
	local okk, why = no_side_effects()
	check("H2: ноль сайд-эффектов", okk, why)
end

-- ----- H3: дубликат существующего пира -----
do
	reset_posts(); reset_rec()
	posts[PREFIX .. "peer_name"] = victim
	local fm = reload_newpeer_form()
	local rc, err = run_parse(fm)
	check("H3: дубликат — errmessage «Peer with name %s already exists»",
		fm.errmessage == translatef("Peer with name %s already exists", victim),
		"сообщение не совпал (имя пира не печатаем)")
	local okk, why = no_side_effects()
	check("H3: ноль сайд-эффектов", okk, why)
	check("H3: существующий пир не изменён (публичный ключ цел)",
		is_wgkey(uci0:get("network", victim, "public_key")))
end

-- ----- H4: пустое имя -----
do
	reset_posts(); reset_rec()
	posts[PREFIX .. "peer_name"] = ""
	local fm = reload_newpeer_form()
	local rc, err = run_parse(fm)
	check("H4: пустое имя — errmessage «Invalid peer name...»",
		fm.errmessage == translate("Invalid peer name: only Latin letters, digits and underscore"),
		tostring(fm.errmessage))
	local okk, why = no_side_effects()
	check("H4: ноль сайд-эффектов", okk, why)
end

-- ----- H5: только public_key без private_key -----
do
	reset_posts(); reset_rec()
	posts[PREFIX .. "peer_name"] = "Test_t012_h5"
	posts[PREFIX .. "public_key"] = TESTKEY_A
	posts[PREFIX .. "private_key"] = ""
	local fm = reload_newpeer_form()
	local rc, err = run_parse(fm)
	check("H5: pub без priv — errmessage «Private key is required...» (msgid, i18n отложен)",
		fm.errmessage == translate("Private key is required when the public key is specified"),
		tostring(fm.errmessage))
	check("H5: ubus НЕ вызывался (отклонение до генерации ключей)", #rec.ubus == 0,
		table.concat(rec.ubus, ","))
	local okk, why = no_side_effects()
	check("H5: ноль сайд-эффектов", okk, why)
	check("H5: секция не создана", uci0:get_all("network", "Test_t012_h5") == nil)
end

-- ----- H6: BADKEY у public_key — FORM_INVALID на этапе parse -----
do
	reset_posts(); reset_rec()
	posts[PREFIX .. "peer_name"] = "Test_t012_h6"
	posts[PREFIX .. "public_key"] = BADKEY
	local fm = reload_newpeer_form()
	local o6 = opt_of(fm.children and fm.children[1], "public_key")
	local rc, err = run_parse(fm)
	check("H6: BADKEY → FORM_INVALID (валидатор хелпера)", rc == FORM_INVALID,
		tostring(err or rc))
	check("H6: тег invalid у public_key",
		o6 and o6.tag_invalid ~= nil and o6.tag_invalid[1] == true)
	check("H6: errmessage НЕ установлен (handle вышел на state ≠ FORM_VALID)",
		fm.errmessage == nil, tostring(fm.errmessage))
	local okk, why = no_side_effects()
	check("H6: ноль сайд-эффектов", okk, why)
	check("H6: секция не создана", uci0:get_all("network", "Test_t012_h6") == nil)
end

-- ----- H7: успешное создание, ключи генерируются, галочка «Enable peer» снята -----
do
	reset_posts(); reset_rec()
	local expected_addr = next_free_addr()
	check("H7: следующий свободный /32 вычислен", expected_addr ~= nil)
	posts[PREFIX .. "peer_name"] = NEW1
	posts[PREFIX .. "client_allowed_ips"] = "10.88.0.0/24"
	posts[PREFIX .. "endpoint_host"] = "192.0.2.100"
	posts[PREFIX .. "endpoint_port"] = "51821"
	posts[PREFIX .. "persistent_keepalive"] = "25"
	posts[PREFIX .. "description"] = "t012 step2 desc"
	-- Скрытое поле флага есть, cbid пира нет → галочка СНЯТА → disabled="1".
	posts[HIDDEN_DIS] = ""
	local fm = reload_newpeer_form()
	local rc, err = run_parse(fm)
	check("H7: parse успешен (FORM_VALID, handle вернул false — редирект)",
		rc == FORM_VALID, tostring(err or rc))
	check("H7: generateKeyPair вызван ровно один раз",
		#rec.ubus == 1 and rec.ubus[1] == "generateKeyPair",
		table.concat(rec.ubus, ","))
	if wg0_has_pub then
		check("H7: добор public_key интерфейса пропущен (у wg0 есть public_key)", true)
	else
		check("H7: у wg0 нет public_key — добор ожидаем (сценарий изменится)", false,
			"wg0 не имеет public_key")
	end
	check("H7: ключи записаны (public_key/private_key — фейковые фикстуры)",
		has_set(NEW1, "public_key") and has_set(NEW1, "private_key"),
		table.concat(rec.sets, " | "))
	check("H7: client_allowed_ips/allowed_ips записаны",
		has_set(NEW1, "client_allowed_ips") and has_set(NEW1, "allowed_ips"))
	check("H7: опциональные поля записаны (endpoint_host/port, keepalive, description)",
		has_set(NEW1, "endpoint_host") and has_set(NEW1, "endpoint_port")
		and has_set(NEW1, "persistent_keepalive") and has_set(NEW1, "description"))
	check("H7: флаг disabled записан (галочка снята)", has_set(NEW1, "disabled"))
	check("H7: preshared_key/route_allowed_ips НЕ записаны (поля пусты)",
		not has_set(NEW1, "preshared_key") and not has_set(NEW1, "route_allowed_ips"))
	local sec = uci0:get_all("network", NEW1)
	check("H7: секция создана, тип wireguard_" .. SID,
		type(sec) == "table" and sec[".type"] == PEER_TYPE,
		sec and tostring(sec[".type"]) or "секция отсутствует")
	check("H7: public_key == фейковому pub (значение не печатаем)",
		uci0:get("network", NEW1, "public_key") == FAKEPUB)
	check("H7: private_key == фейковому priv (значение не печатаем)",
		uci0:get("network", NEW1, "private_key") == FAKEPRIV)
	check("H7: ключи — валидный формат base64-44",
		is_wgkey(uci0:get("network", NEW1, "public_key"))
		and is_wgkey(uci0:get("network", NEW1, "private_key")))
	-- client_allowed_ips — MultiValue (cast=table): модель пишет таблицей
	-- (как Add-ветка), uci:get возвращает таблицу значений.
	local cai_val = uci0:get("network", NEW1, "client_allowed_ips")
	check("H7: client_allowed_ips == 10.88.0.0/24",
		type(cai_val) == "table" and cai_val[1] == "10.88.0.0/24",
		type(cai_val) == "table" and tostring(cai_val[1]) or tostring(cai_val))
	check("H7: allowed_ips == независимому расчёту следующего /32",
		uci0:get("network", NEW1, "allowed_ips") == expected_addr,
		string.format("получено %s, ожидалось %s",
			tostring(uci0:get("network", NEW1, "allowed_ips")), tostring(expected_addr)))
	check("H7: endpoint_host/port/keepalive/description записаны",
		uci0:get("network", NEW1, "endpoint_host") == "192.0.2.100"
		and uci0:get("network", NEW1, "endpoint_port") == "51821"
		and uci0:get("network", NEW1, "persistent_keepalive") == "25"
		and uci0:get("network", NEW1, "description") == "t012 step2 desc")
	check("H7: disabled == 1 (галочка снята)", uci0:get("network", NEW1, "disabled") == "1",
		tostring(uci0:get("network", NEW1, "disabled")))
	check("H7: save → commit network (порядок: save первым)",
		rec.saves[1] == "network" and rec.commits[1] == "network"
		and #rec.saves == 1 and #rec.commits == 1,
		string.format("saves=[%s] commits=[%s]", table.concat(rec.saves, ","),
			table.concat(rec.commits, ",")))
	check("H7: redirect на /admin/vpn/wireguard/edit/" .. SID .. " (ровно один)",
		#rec.redirects == 1
		and rec.redirects[1] == "/cgi-bin/luci/admin/vpn/wireguard/edit/" .. SID,
		table.concat(rec.redirects, ","))
	do
		local has_ifdown, has_ifup = false, false
		for _, sc in ipairs(rec.syscalls) do
			if sc == "/sbin/ifdown " .. SID then has_ifdown = true end
			if sc == "/sbin/ifup " .. SID then has_ifup = true end
		end
		check("H7: ifdown интерфейса вызван", has_ifdown,
			table.concat(rec.syscalls, " | "))
		if wg0_disabled ~= "1" then
			check("H7: ifup интерфейса вызван (wg0 не disabled)", has_ifup,
				table.concat(rec.syscalls, " | "))
		else
			check("H7: ifup НЕ вызван (wg0 disabled)", not has_ifup,
				table.concat(rec.syscalls, " | "))
		end
	end
	check("H7: после редиректа страница НЕ рендерится (dorender=false)",
		fm.dorender == false, tostring(fm.dorender))
end

-- ----- H8: приватный ключ задан, публичный добирается через ubus -----
do
	reset_posts(); reset_rec()
	local expected_addr = next_free_addr()
	posts[PREFIX .. "peer_name"] = NEW2
	posts[PREFIX .. "private_key"] = TESTKEY_B
	-- public_key НЕ присылается → data.public_key=nil → ветка добора.
	local fm = reload_newpeer_form()
	local rc, err = run_parse(fm)
	check("H8: parse успешен (FORM_VALID, редирект)", rc == FORM_VALID, tostring(err or rc))
	check("H8: getPublicAndPrivateKeyFromPrivate вызван ровно один раз",
		#rec.ubus == 1 and rec.ubus[1] == "getPublicAndPrivateKeyFromPrivate",
		table.concat(rec.ubus, ","))
	check("H8: public_key == добору (фейковый фикстур, значение не печатаем)",
		uci0:get("network", NEW2, "public_key") == FAKEPUB2)
	check("H8: private_key == введённому из формы",
		uci0:get("network", NEW2, "private_key") == TESTKEY_B)
	check("H8: client_allowed_ips — дефолт 0.0.0.0/0 (поле не присылалось)",
		uci0:get("network", NEW2, "client_allowed_ips") == "0.0.0.0/0",
		tostring(uci0:get("network", NEW2, "client_allowed_ips")))
	check("H8: allowed_ips == независимому расчёту следующего /32",
		uci0:get("network", NEW2, "allowed_ips") == expected_addr,
		string.format("получено %s, ожидалось %s",
			tostring(uci0:get("network", NEW2, "allowed_ips")), tostring(expected_addr)))
	check("H8: redirect на edit/" .. SID, #rec.redirects == 1
		and rec.redirects[1] == "/cgi-bin/luci/admin/vpn/wireguard/edit/" .. SID,
		table.concat(rec.redirects, ","))
	check("H8: disabled НЕ записан (скрытое поле флага не присылалось → remove)",
		not has_set(NEW2, "disabled") and uci0:get("network", NEW2, "disabled") == nil,
		tostring(uci0:get("network", NEW2, "disabled")))
end

-- ----- H9: оба ключа из формы (generateKeyPair НЕ вызывается) -----
do
	reset_posts(); reset_rec()
	local expected_addr = next_free_addr()
	posts[PREFIX .. "peer_name"] = NEW3
	posts[PREFIX .. "public_key"] = TESTKEY_A
	posts[PREFIX .. "private_key"] = TESTKEY_B
	posts[PREFIX .. "preshared_key"] = TESTKEY_A
	local fm = reload_newpeer_form()
	local rc, err = run_parse(fm)
	check("H9: parse успешен (FORM_VALID, редирект)", rc == FORM_VALID, tostring(err or rc))
	check("H9: ubus НЕ вызывался (ключи взяты из формы, у wg0 есть public_key)",
		#rec.ubus == 0, table.concat(rec.ubus, ","))
	check("H9: public_key/private_key/preshared_key записаны из формы",
		uci0:get("network", NEW3, "public_key") == TESTKEY_A
		and uci0:get("network", NEW3, "private_key") == TESTKEY_B
		and uci0:get("network", NEW3, "preshared_key") == TESTKEY_A)
	check("H9: allowed_ips — формат адрес/32",
		type(uci0:get("network", NEW3, "allowed_ips")) == "string"
		and uci0:get("network", NEW3, "allowed_ips"):match("^%d+%.%d+%.%d+%.%d+/32$") ~= nil,
		tostring(uci0:get("network", NEW3, "allowed_ips")):match("^%S+%s*"))
	check("H9: redirect на edit/" .. SID, #rec.redirects == 1
		and rec.redirects[1] == "/cgi-bin/luci/admin/vpn/wireguard/edit/" .. SID,
		table.concat(rec.redirects, ","))
end

-- ===== Ветка «Interface not found» (сообщение БЕЗ формы) =====
local NOTFOUND_MSG = translate("Interface not found")

-- N1: интерфейс не существует.
set_args({ "Test_t012_nosuch", "newpeer" })
local mn1 = load_model()
check("N1: несуществующий интерфейс → pageaction=false", mn1.pageaction == false,
	tostring(mn1.pageaction))
check("N1: сообщение «Interface not found»", mn1.message == NOTFOUND_MSG, tostring(mn1.message))
check("N1: форма отсутствует (нет секций)", not (mn1.children and next(mn1.children)))
check("N1: обратная ссылка на /admin/vpn/wireguard + «Back to the list»",
	type(mn1.description) == "string"
	and mn1.description:find("/admin/vpn/wireguard", 1, true) ~= nil
	and mn1.description:find(translate("Back to the list"), 1, true) ~= nil)

-- N2: интерфейс есть, но не WireGuard (тип interface, без proto).
uci0:section("network", "interface", "Test_t012_plain")
set_args({ "Test_t012_plain", "newpeer" })
local mn2 = load_model()
check("N2: не-WireGuard интерфейс → сообщение «Interface not found»",
	mn2.pageaction == false and mn2.message == NOTFOUND_MSG,
	string.format("pageaction=%s message=%s", tostring(mn2.pageaction), tostring(mn2.message)))
check("N2: форма отсутствует", not (mn2.children and next(mn2.children)))
uci0:delete("network", "Test_t012_plain")

-- N3: недопустимое имя интерфейса (символ вне [a-zA-Z0-9_]).
set_args({ "Bad!iface", "newpeer" })
local mn3 = load_model()
check("N3: недопустимый sid → сообщение «Interface not found»",
	mn3.pageaction == false and mn3.message == NOTFOUND_MSG,
	string.format("pageaction=%s message=%s", tostring(mn3.pageaction), tostring(mn3.message)))

-- ===== Регрессии =====
-- REG1: Add-ветка инлайн-страницы отклоняет зарезервированное имя «newpeer».
do
	reset_posts(); reset_rec()
	posts["cbi.cts.network." .. PEER_TYPE .. "."] = "newpeer"
	set_args({ SID })
	local mi = load_model()
	assert(mi, "инлайн-модель не вернула карту")
	local rc = mi:parse(mi)
	check("REG1: Add-ветка «newpeer» → FORM_INVALID", rc == FORM_INVALID, tostring(rc))
	check("REG1: сообщение — «The peer name %s is reserved» (msgid)",
		mi.message == translatef("The peer name %s is reserved", "newpeer"),
		tostring(mi.message))
	local okk, why = no_side_effects()
	check("REG1: ноль сайд-эффектов", okk, why)
	check("REG1: секция «newpeer» не создана", uci0:get_all("network", "newpeer") == nil)
end

-- REG2: инлайн-страница edit/wg0 рендерится как в шаге 1 (addremove, поля).
set_args({ SID })
local mi2 = load_model()
assert(mi2, "инлайн-модель не вернула карту")
check("REG2: инлайн-страница без сообщения", mi2.message == nil, tostring(mi2.message))
check("REG2: commit_handler — функция", type(mi2.commit_handler) == "function")
local s_peers_i
for _, sec in ipairs(mi2.children or {}) do
	if sec.sectiontype == PEER_TYPE then s_peers_i = sec end
end
check("REG2: секция пиров найдена, addremove сохранён",
	s_peers_i ~= nil and s_peers_i.addremove == true,
	string.format("addremove=%s", tostring(s_peers_i and s_peers_i.addremove)))
local ip_pkey = opt_of(s_peers_i, "public_key")
check("REG2: public_key пира rmempty=false + валидатор — функция",
	ip_pkey and ip_pkey.rmempty == false and type(ip_pkey.validate) == "function")

-- REG3: страница пира edit/wg0/<peer> рендерится как в шаге 1.
set_args({ SID, victim })
local mp = load_model()
assert(mp, "модель пира не вернула карту")
check("REG3: страница пира без сообщения", mp.message == nil, tostring(mp.message))
check("REG3: commit_handler — функция", type(mp.commit_handler) == "function")
local s_peer
for _, sec in ipairs(mp.children or {}) do
	if sec.section == victim then s_peer = sec end
end
check("REG3: секция пира найдена, тип wireguard_" .. SID,
	s_peer ~= nil and s_peer.sectiontype == PEER_TYPE,
	string.format("sectiontype=%s", tostring(s_peer and s_peer.sectiontype)))

-- ===== Очистка =====
-- Все изменения жили в ubus-сессии; rpcd персистит дельту в /tmp/.uci/<config>
-- и libuci подмешивает её при любых чтениях. Откатываем сессию и удаляем дельту.
for _, nm in ipairs({ NEW1, NEW2, NEW3, "Test_t012_plain" }) do
	if uci0:get_all("network", nm) then
		uci0:delete("network", nm)
	end
end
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