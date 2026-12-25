-- Тест шага 2 задачи 011: валидация ключей, обязательный public_key,
-- read-only allowed_ips, client_allowed_ips (дефолт 0.0.0.0/0), выдача
-- /32 при создании пира, Add/Delete-обёртка, commit_handler (заглушки).
-- Запуск на роутере: /usr/bin/lua /tmp/step2-test.lua
--
-- Безопасность:
--   * реальные приватные/публичные ключи НЕ печатаются (длина + алфавит);
--   * имена реальных пиров НЕ печатаются в отчётах (используются внутри);
--   * commit/apply НЕ выполняются: ucimod.commit/save — записывающие
--     заглушки (реальный commit записал бы /etc/config/network!);
--   * sys.call — заглушка (ifdown/ifup не вызываются);
--   * set/set_list/delete — заглушки-рекордеры, ВЫЗЫВАЮЩИЕ оригинал:
--     изменения живут только в ubus-сессии rpcd (дельта /tmp/.uci/network);
--     в конце теста revert + rm /tmp/.uci/network + сверка md5 конфига.
--
-- Семантика заглушек HTTP (скопирована из проверенного харнесса задачи 010,
-- сверена с ucode /usr/share/ucode/luci/http.uc):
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

-- ===== Записывающие заглушки (ДО загрузки модели) =====
-- cursor() возвращает таблицу модуля _M (сверено: /usr/lib/lua/luci/model/uci.lua),
-- поэтому подмена полей модуля перехватывает все вызовы модели.
local rec = { commits = {}, saves = {}, syscalls = {}, sets = {}, setlists = {}, dels = {} }
local function reset_rec()
	rec.commits, rec.saves, rec.syscalls = {}, {}, {}
	rec.sets, rec.setlists, rec.dels = {}, {}, {}
end

local ucimod = require("luci.model.uci")
local orig_set, orig_set_list, orig_delete = ucimod.set, ucimod.set_list, ucimod.delete
ucimod.commit = function(self, config)
	rec.commits[#rec.commits + 1] = tostring(config)
	return true  -- НИКОГДА не настоящий commit
end
ucimod.save = function(self, config)
	rec.saves[#rec.saves + 1] = tostring(config)
	return true  -- настоящий save в этой модели — no-op, но фиксируем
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

-- ===== Загрузка модели =====
require("luci.i18n").setlanguage("ru")  -- ДО cbi.load: msgstr валидаторов фиксируются при загрузке
do
	local tr = require("luci.i18n").translate
	local t = tr("Peer deleted")
	if t ~= "Пир удалён" then
		-- Фолбэк: локаль в формате ru_RU (сверено субагентом на роутере)
		require("luci.i18n").setlanguage("ru_RU")
		t = tr("Peer deleted")
	end
	check("i18n: RU-переводы загружены (translate «Peer deleted»)", t == "Пир удалён", tostring(t))
end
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

-- Доступ к полям по option
local function opt_of(section, name)
	for _, o in ipairs(section.children) do
		if o.option == name then return o end
	end
end
local o_pkey  = opt_of(s_peers, "public_key")
local o_ppriv = opt_of(s_peers, "private_key")
local o_psk   = opt_of(s_peers, "preshared_key")
local o_cai   = opt_of(s_peers, "client_allowed_ips")
local o_ai    = opt_of(s_peers, "allowed_ips")
local o_pdesc = opt_of(s_peers, "description")
local o_dis   = opt_of(s_if, "disabled")
local o_addr  = opt_of(s_if, "addresses")
local o_zone  = opt_of(s_if, "fw_zone")
assert(o_pkey and o_ppriv and o_psk and o_cai and o_ai, "поля пира не найдены")

-- ===== Структурные проверки модели (статика) =====
check("public_key пира: rmempty=false", o_pkey.rmempty == false, tostring(o_pkey.rmempty))
check("public_key пира: datatype=base64", o_pkey.datatype == "base64", tostring(o_pkey.datatype))
check("allowed_ips пира: readonly=true", o_ai.readonly == true, tostring(o_ai.readonly))
check("client_allowed_ips: datatype=ipmask", o_cai.datatype == "ipmask", tostring(o_cai.datatype))
check("wg_key_validator установлен у public_key", type(o_pkey.validate) == "function")
check("wg_key_validator установлен у private_key пира", type(o_ppriv.validate) == "function")
check("wg_key_validator установлен у preshared_key", type(o_psk.validate) == "function")
check("wg_key_validator установлен у private_key интерфейса",
	type(opt_of(s_if, "private_key").validate) == "function")

-- Юнит-тест фабрики валидаторов (без parse): пустое + rmempty=false → ошибка required
local vpub = o_pkey.validate
local r1, m1 = vpub(o_pkey, nil)
check("валидатор: пустой public_key → (nil, сообщение)", r1 == nil and type(m1) == "string",
	string.format("r=%s m=%s", tostring(r1), tostring(m1)))
local r2, m2 = vpub(o_pkey, "")
check("валидатор: пустая строка public_key → (nil, сообщение)", r2 == nil and type(m2) == "string")
local r3, m3 = vpub(o_pkey, TESTKEY)
check("валидатор: верный ключ → значение без ошибки", r3 == TESTKEY and m3 == nil,
	string.format("m=%s", tostring(m3)))
local r4, m4 = vpub(o_pkey, BADKEY)
check("валидатор: ключ неверного алфавита → (nil, сообщение)", r4 == nil and type(m4) == "string")
-- Не-обязательное поле: пустое значение проходит (rmempty не false)
local r5, m5 = o_ppriv.validate(o_ppriv, "")
check("валидатор: пустой private_key (rmempty!=false) → без ошибки", r5 == "" and m5 == nil,
	string.format("r=%s m=%s", tostring(r5), tostring(m5)))
local r6, m6 = o_ppriv.validate(o_ppriv, BADKEY)
check("валидатор: private_key неверного алфавита → (nil, сообщение)", r6 == nil and type(m6) == "string")

-- cfgvalue client_allowed_ips: если опция пуста/нет → {"0.0.0.0/0"}
-- (создаём временную секцию в сессии, потом удаляем)
m.uci:section("network", "wireguard_wg0", "Test_cfgval_tmp")
local cv_empty = o_cai:cfgvalue("Test_cfgval_tmp")
check("cfgvalue cai: пустая опция → {0.0.0.0/0}",
	type(cv_empty) == "table" and cv_empty[1] == "0.0.0.0/0",
	type(cv_empty) == "table" and tostring(cv_empty[1]) or tostring(cv_empty))
m.uci:set("network", "Test_cfgval_tmp", "client_allowed_ips", "10.9.0.0/24")
local cv_set = o_cai:cfgvalue("Test_cfgval_tmp")
check("cfgvalue cai: заданная опция → значение из UCI",
	type(cv_set) == "table" and cv_set[1] == "10.9.0.0/24",
	type(cv_set) == "table" and tostring(cv_set[1]) or tostring(cv_set))
m.uci:delete("network", "Test_cfgval_tmp")

-- ===== Базовое состояние =====
local SID = "wg0"
local PEER_TYPE = "wireguard_" .. SID

-- Фикстура приватного ключа интерфейса для S8 (значение НЕ печатаем — только
-- длина). Снимаем с чистой сессии до старта сценариев: parse сценариев S5–S7
-- stage-ит удаление network.wg0.private_key в uci-дельту rpcd (поле не
-- POST-ится, rmempty=true → AbstractValue.parse → remove()), поэтому S8
-- восстанавливает опцию явно (см. блок S8).
local wg0_priv_fixture = m.uci:get("network", SID, "private_key")
assert(type(wg0_priv_fixture) == "string" and #wg0_priv_fixture == 44,
	"нет фикстуры network.wg0.private_key")

local md5_before = io.popen("md5sum /etc/config/network 2>/dev/null"):read("*l")
md5_before = md5_before and md5_before:match("^(%w+)") or "?"

local function count_peers()
	local n = 0
	m.uci:foreach("network", PEER_TYPE, function() n = n + 1 end)
	return n
end
local peer_count_base = count_peers()
check("на роутере есть пиры (базовое состояние)", peer_count_base >= 1, tostring(peer_count_base))

-- Имя пира для сценариев редактирования (берём первый реальный, не печатаем)
local victim
m.uci:foreach("network", PEER_TYPE, function(s)
	if not victim then victim = s[".name"] end
end)
assert(victim, "нет реального пира для сценариев")

-- Занятые /32 (для динамического расчёта ожидаемого следующего адреса)
local occupied = {}
do
	local ifaddrs = m.uci:get_list("network", SID, "addresses") or {}
	for _, a in ipairs(ifaddrs) do
		local ip = a:match("^([0-9%.]+)%/")
		if ip then occupied[ip] = true end
	end
	m.uci:foreach("network", PEER_TYPE, function(sec)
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
local function next_free_addr()
	local base24
	for _, a in ipairs(m.uci:get_list("network", SID, "addresses") or {}) do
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
local expected_new_addr = next_free_addr()
check("рассчитан ожидаемый следующий /32", expected_new_addr ~= nil, tostring(expected_new_addr))

-- ===== Вспомогательные функции сценариев =====

-- Полный сброс «нового запроса»: posts, состояние карты, состояние секций
-- и опций (валидаторы пишут ошибки через add_error; устаревшие tag_* меняют
-- поведение cfgvalue/parse — см. семантику cbi.lua).
local function reset_posts()
	for k in pairs(posts) do posts[k] = nil end
	posts["cbi.submit"] = "1"
	m.state = nil
	m.proceed = false
	m.changed = false
	m.apply_needed = nil
	m.message = nil
	m.save = true
	for _, sec in ipairs(m.children) do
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

local function has_setlist(secname, opt)
	for _, s in ipairs(rec.setlists) do
		if s == "network:" .. secname .. ":" .. opt then return true end
	end
	return false
end

local function has_del(secname, opt)
	for _, s in ipairs(rec.dels) do
		if s == "network:" .. secname .. ":" .. opt then return true end
	end
	return false
end

-- Ключ «длина 44 + base64-алфавит» (значение НЕ печатаем). В паттернах
-- Lua 5.1 нет квантификатора {n}, поэтому проверка вырезанием допустимых
-- символов (та же схема, что в wg_key_valid модели).
local function is_wgkey(v)
	if type(v) ~= "string" or #v ~= 44 or v:sub(44) ~= "=" then return false end
	return #v:sub(1, 43):gsub("[A-Za-z0-9+/]", "") == 0
end

local ADD_NAME = "Test_step3add"
local rc, err

-- ===== Сценарий S1: Add валидного имени (создание пира) =====
reset_posts(); reset_rec()
posts["cbi.cts.network." .. PEER_TYPE .. "."] = ADD_NAME
rc, err = run_parse()
check("S1: Add валидного имени → FORM_PROCEED", rc == FORM_PROCEED, tostring(err or rc))
check("S1: сообщение «Пир добавлен, пара ключей сгенерирована»",
	m.message == "Пир добавлен, пара ключей сгенерирована", tostring(m.message))
check("S1: proceed=true", m.proceed == true)
check("S1: commit НЕ вызывался", #rec.commits == 0)
check("S1: save вызван", #rec.saves >= 1)
check("S1: syscalls нет (no ifdown/ifup)", #rec.syscalls == 0)
check("S1: число пиров +1", count_peers() == peer_count_base + 1, tostring(count_peers()))
local newsec = m.uci:get_all("network", ADD_NAME)
check("S1: секция создана, тип " .. PEER_TYPE,
	type(newsec) == "table" and newsec[".type"] == PEER_TYPE,
	type(newsec) == "table" and tostring(newsec[".type"]) or "nil")
if type(newsec) == "table" then
	check("S1: public_key — 44 base64-символа (значение не печатаем)", is_wgkey(newsec.public_key))
	check("S1: private_key — 44 base64-символа (значение не печатаем)", is_wgkey(newsec.private_key))
	check("S1: client_allowed_ips == 0.0.0.0/0",
		newsec.client_allowed_ips == "0.0.0.0/0", tostring(newsec.client_allowed_ips))
	check("S1: allowed_ips == ожидаемый следующий свободный /32",
		newsec.allowed_ips == expected_new_addr,
		string.format("получено %s, ожидалось %s", tostring(newsec.allowed_ips), tostring(expected_new_addr)))
end
check("S1: sets содержит public_key/private_key/client_allowed_ips/allowed_ips нового пира",
	has_set(ADD_NAME, "public_key") and has_set(ADD_NAME, "private_key")
	and has_set(ADD_NAME, "client_allowed_ips") and has_set(ADD_NAME, "allowed_ips"))

-- ===== Сценарий S2: Add с недопустимым именем =====
reset_posts(); reset_rec()
posts["cbi.cts.network." .. PEER_TYPE .. "."] = "bad name!"
rc, err = run_parse()
check("S2: Add «bad name!» → FORM_INVALID", rc == FORM_INVALID, tostring(err or rc))
check("S2: сообщение «Недопустимое имя пира…»",
	m.message == "Недопустимое имя пира: только латинские буквы, цифры и подчёркивание",
	tostring(m.message))
check("S2: секция не создана", m.uci:get_all("network", "bad name!") == nil)
check("S2: commit/save/syscalls не вызывались",
	#rec.commits == 0 and #rec.saves == 0 and #rec.syscalls == 0)
check("S2: число пиров не изменилось", count_peers() == peer_count_base + 1, tostring(count_peers()))

-- ===== Сценарий S3: Add конфликтующего имени (wg0) =====
reset_posts(); reset_rec()
posts["cbi.cts.network." .. PEER_TYPE .. "."] = "wg0"
rc, err = run_parse()
check("S3: Add «wg0» → FORM_INVALID", rc == FORM_INVALID, tostring(err or rc))
check("S3: сообщение «Пир с именем wg0 уже существует»",
	m.message == "Пир с именем wg0 уже существует", tostring(m.message))
local w = m.uci:get_all("network", "wg0")
check("S3: wg0 не тронут (тип interface)",
	type(w) == "table" and w[".type"] == "interface",
	type(w) == "table" and tostring(w[".type"]) or "nil")
check("S3: delete не вызывался", #rec.dels == 0)
check("S3: commit/save/syscalls не вызывались",
	#rec.commits == 0 and #rec.saves == 0 and #rec.syscalls == 0)

-- ===== Сценарий S4: rts для НЕ-пира (wg0) — защита от подделки =====
reset_posts(); reset_rec()
posts["cbi.rts.network.wg0"] = "Удалить"
rc, err = run_parse()
check("S4: rts для wg0 → FORM_PROCEED (обёртка сработала)", rc == FORM_PROCEED, tostring(err or rc))
check("S4: wg0 НЕ удалён", type(m.uci:get_all("network", "wg0")) == "table")
check("S4: сообщение НЕ «Пир удалён»", m.message ~= "Пир удалён", tostring(m.message))
check("S4: delete НЕ вызывался", #rec.dels == 0)
check("S4: commit/save/syscalls не вызывались",
	#rec.commits == 0 and #rec.saves == 0 and #rec.syscalls == 0)
check("S4: число пиров не изменилось", count_peers() == peer_count_base + 1, tostring(count_peers()))

-- ===== Сценарий S5: Save & Apply пира (полный parse + commit_handler) =====
-- Имитация реального POST браузера при нажатии «Save & Apply» на странице
-- интерфейса. Присылаются ВСЕ поля, у которых есть сырое значение в UCI
-- (иначе AbstractValue.parse с rmempty=true по умолчанию сделал бы remove()
-- и удалил бы значения из сессии). Значения ключей в вывод НЕ печатаются.
-- Пустое Add-поле (ключ cts с конечной точкой, значение "") — чтобы обёртка
-- Add/Delete пропустила запрос в штатный полный parse. readonly allowed_ips
-- никогда не присылается (Value.parse при readonly сразу делает return).
local cur_zone
m.uci:foreach("firewall", "zone", function(z)
	local devs = m.uci:get_list("firewall", z[".name"], "device") or {}
	for _, d in ipairs(devs) do
		if d == SID then cur_zone = z[".name"] end
	end
end)

local victim_pub = m.uci:get("network", victim, "public_key") -- значение НЕ печатаем
check("S5: у пира есть public_key (необходимое условие сценария)",
	victim_pub ~= nil and victim_pub ~= "", "public_key пира отсутствует")

reset_posts(); reset_rec()
posts["cbi.cts.network." .. PEER_TYPE .. "."] = ""
posts["cbi.apply"] = "1"
posts["cbid.network." .. SID .. ".fw_zone"] = cur_zone or ""
posts["cbid.network." .. victim .. ".public_key"] = victim_pub
for _, opt in ipairs({ "private_key", "preshared_key", "description",
                       "endpoint_host", "endpoint_port",
                       "persistent_keepalive" }) do
	local raw = m.uci:get("network", victim, opt)
	if raw ~= nil and raw ~= "" then
		posts["cbid.network." .. victim .. "." .. opt] = raw
	end
end
-- client_allowed_ips присылается ВСЕГДА (как в реальном браузере: поле
-- рендерится из cfgvalue). Для пира до задачи 011 (опции нет в UCI)
-- cfgvalue-переопределение отдаёт дефолт {"0.0.0.0/0"} — при равенстве
-- formvalue и cfgvalue срабатывает быстрый путь AbstractValue.parse:
-- ни записи, ни remove().
local cai_raw = m.uci:get("network", victim, "client_allowed_ips")
posts["cbid.network." .. victim .. ".client_allowed_ips"] = cai_raw or "0.0.0.0/0"

local saves_before = #rec.saves
rc, err = run_parse()
check("S5: полный parse отработал без ошибки", rc ~= nil, tostring(err))
check("S5: state — FORM_VALID или FORM_CHANGED (не INVALID)",
	rc == FORM_VALID or rc == FORM_CHANGED, tostring(rc))
check("S5: ошибок валидации нет (map.save = true)", m.save == true)
check("S5: ошибок ключей пира нет",
	o_pkey.error == nil and o_ppriv.error == nil and o_psk.error == nil
	and o_cai.error == nil,
	string.format("pkey=%s ppriv=%s psk=%s cai=%s",
		tostring(o_pkey.error and o_pkey.error[victim]),
		tostring(o_ppriv.error and o_ppriv.error[victim]),
		tostring(o_psk.error and o_psk.error[victim]),
		tostring(o_cai.error and o_cai.error[victim])))
check("S5: apply-ветка Map.parse выполнена (apply_needed)", m.apply_needed == true)
check("S5: commit вызван (uci:commit network)",
	#rec.commits >= 1 and rec.commits[#rec.commits] == "network",
	table.concat(rec.commits, ","))
check("S5: save вызван (uci:save network)", #rec.saves > saves_before)
local has_ifdown, has_ifup = false, false
for _, sc in ipairs(rec.syscalls) do
	if sc:find("/sbin/ifdown") then has_ifdown = true end
	if sc:find("/sbin/ifup") then has_ifup = true end
end
check("S5: интерфейс перезапущен (ifdown + ifup wg0)", has_ifdown and has_ifup,
	table.concat(rec.syscalls, " | "))
check("S5: структура не изменилась (пиры не создавались/не удалялись)",
	count_peers() == peer_count_base + 1, tostring(count_peers()))
local vsec = m.uci:get_all("network", victim)
check("S5: public_key пира в сессии цел",
	type(vsec) == "table" and vsec.public_key == victim_pub)
check("S5: ключ пира — 44 base64-символа (значение не печатаем)",
	type(vsec) == "table" and is_wgkey(vsec.public_key))
check("S5: allowed_ips пира не удалялся (readonly)", not has_del(victim, "allowed_ips"))
check("S5: public_key пира не удалялся", not has_del(victim, "public_key"))
check("S5: client_allowed_ips не удалялся (если присылался)",
	posts["cbid.network." .. victim .. ".client_allowed_ips"] == nil
	or not has_del(victim, "client_allowed_ips"))

-- ===== Сценарий S6: пустой public_key пира → ошибка обязательности =====
-- Пустая строка при rmempty=false уходит в ветку elseif AbstractValue.parse:
-- validate(nil) → кастомный валидатор возвращает (nil, msg_required) →
-- add_error(section, "missing", msg). Значение из UCI не затирается.
reset_posts(); reset_rec()
posts["cbi.cts.network." .. PEER_TYPE .. "."] = ""
posts["cbid.network." .. SID .. ".fw_zone"] = cur_zone or ""
posts["cbid.network." .. victim .. ".public_key"] = ""
rc, err = run_parse()
check("S6: пустой public_key → FORM_INVALID", rc == FORM_INVALID, tostring(err or rc))
check("S6: map.save = false", m.save == false)
check("S6: сообщение «Публичный ключ обязателен»",
	o_pkey.error ~= nil and o_pkey.error[victim] == "Публичный ключ обязателен",
	o_pkey.error and tostring(o_pkey.error[victim]) or "error=nil")
check("S6: тег missing у public_key",
	o_pkey.tag_missing ~= nil and o_pkey.tag_missing[victim] == true)
check("S6: публичный ключ в сессии не перезаписан",
	m.uci:get("network", victim, "public_key") ~= "")
check("S6: commit/save/syscalls не вызывались",
	#rec.commits == 0 and #rec.saves == 0 and #rec.syscalls == 0)

-- ===== Сценарий S7: ключи неверного формата (BADKEY) — точные сообщения =====
-- Кастомный validate ЗАМЕНяет базовый (datatype не опрашивается), поэтому
-- для каждого поля печатается его собственное сообщение об invalid.
reset_posts(); reset_rec()
posts["cbi.cts.network." .. PEER_TYPE .. "."] = ""
posts["cbid.network." .. SID .. ".fw_zone"] = cur_zone or ""
posts["cbid.network." .. victim .. ".public_key"]    = BADKEY
posts["cbid.network." .. victim .. ".private_key"]   = BADKEY
posts["cbid.network." .. victim .. ".preshared_key"] = BADKEY
rc, err = run_parse()
check("S7: BADKEY-ключи → FORM_INVALID", rc == FORM_INVALID, tostring(err or rc))
check("S7: map.save = false", m.save == false)
check("S7: публичный ключ — точное сообщение",
	o_pkey.error ~= nil and o_pkey.error[victim] ==
	"Неверный формат публичного ключа пира (ожидается 44 символа base64)",
	o_pkey.error and tostring(o_pkey.error[victim]) or "error=nil")
check("S7: приватный ключ пира — точное сообщение",
	o_ppriv.error ~= nil and o_ppriv.error[victim] ==
	"Неверный формат приватного ключа пира (ожидается 44 символа base64)",
	o_ppriv.error and tostring(o_ppriv.error[victim]) or "error=nil")
check("S7: preshared key — точное сообщение",
	o_psk.error ~= nil and o_psk.error[victim] ==
	"Неверный формат дополнительного ключа (ожидается 44 символа base64)",
	o_psk.error and tostring(o_psk.error[victim]) or "error=nil")
check("S7: теги invalid у всех трёх полей",
	o_pkey.tag_invalid[victim] == true and o_ppriv.tag_invalid[victim] == true
	and o_psk.tag_invalid[victim] == true)
check("S7: BADKEY не записан в сессию",
	m.uci:get("network", victim, "public_key") ~= BADKEY
	and m.uci:get("network", victim, "private_key") ~= BADKEY)
check("S7: commit/save/syscalls не вызывались",
	#rec.commits == 0 and #rec.saves == 0 and #rec.syscalls == 0)

-- ===== Сценарий S8: BADKEY у приватного ключа интерфейса (wg0) =====
-- Кастомный валидатор интерфейсного private_key: пустое значение допустимо
-- (rmempty по умолчанию true), неверный формат — ошибка с собственным
-- сообщением. Значение из UCI не затирается.
local o_ipriv = opt_of(s_if, "private_key")
check("S8: объектное поле private_key интерфейса найдено", o_ipriv ~= nil)
reset_posts(); reset_rec()
-- Восстанавливаем ключ интерфейса в сессии ПЕРЕД parse: парсы S5–S7 stage-или
-- удаление network.wg0.private_key в uci-дельту rpcd (поле не POST-ится,
-- rmempty=true по умолчанию — AbstractValue.parse, ветка else → remove()).
-- В реальном LuCI на каждый HTTP-запрос новая сессия, поэтому здесь артефакт
-- среды харнесса, а не баг модели. Значение НЕ печатаем (длина проверена
-- ассертом при снимке фикстуры).
m.uci:set("network", SID, "private_key", wg0_priv_fixture)
posts["cbi.cts.network." .. PEER_TYPE .. "."] = ""
posts["cbid.network." .. SID .. ".private_key"] = BADKEY
rc, err = run_parse()
check("S8: BADKEY интерфейсного ключа → FORM_INVALID", rc == FORM_INVALID, tostring(err or rc))
check("S8: map.save = false", m.save == false)
check("S8: точное сообщение про ключ интерфейса",
	o_ipriv ~= nil and o_ipriv.error ~= nil
	and o_ipriv.error[SID] == "Неверный формат приватного ключа интерфейса (ожидается 44 символа base64)",
	o_ipriv and o_ipriv.error and tostring(o_ipriv.error[SID]) or "error=nil")
check("S8: тег invalid у ключа интерфейса",
	o_ipriv ~= nil and o_ipriv.tag_invalid[SID] == true)
local priv_now = m.uci:get("network", SID, "private_key")
check("S8: ключ интерфейса в сессии не перезаписан",
	priv_now ~= BADKEY and is_wgkey(priv_now))
check("S8: commit/save/syscalls не вызывались",
	#rec.commits == 0 and #rec.saves == 0 and #rec.syscalls == 0)

-- ===== Сценарий S9: невалидное значение client_allowed_ips =====
-- DynamicList без кастомного validate: базовый validate проверяет каждый
-- элемент через datatype ipmask; «bogus» не проходит → add_error "invalid".
-- Значение из UCI не пишется (опция у пира отсутствует).
reset_posts(); reset_rec()
posts["cbi.cts.network." .. PEER_TYPE .. "."] = ""
posts["cbid.network." .. SID .. ".fw_zone"] = cur_zone or ""
posts["cbid.network." .. victim .. ".client_allowed_ips"] = "bogus"
rc, err = run_parse()
check("S9: невалидный client_allowed_ips → FORM_INVALID", rc == FORM_INVALID, tostring(err or rc))
check("S9: map.save = false", m.save == false)
check("S9: ошибка у client_allowed_ips ( datatype ipmask отклонил значение )",
	o_cai.error ~= nil and o_cai.error[victim] == "invalid",
	o_cai.error and tostring(o_cai.error[victim]) or "error=nil")
check("S9: тег invalid у client_allowed_ips",
	o_cai.tag_invalid ~= nil and o_cai.tag_invalid[victim] == true)
check("S9: «bogus» не записан в сессию",
	m.uci:get("network", victim, "client_allowed_ips") ~= "bogus")
check("S9: commit/save/syscalls не вызывались",
	#rec.commits == 0 and #rec.saves == 0 and #rec.syscalls == 0)

-- ===== Сценарий S10: Delete пира (выполняется ПОСЛЕДНИМ) =====
-- Кнопка «Удалить» у секции пира: POST cbi.rts.network.<имя>. Обёртка
-- Add/Delete перехватывает запрос до полного parse: удаляет секцию,
-- сохраняет, возвращает FORM_PROCEED. commit/syscalls не вызываются.
reset_posts(); reset_rec()
posts["cbi.cts.network." .. PEER_TYPE .. "."] = ""
posts["cbi.rts.network." .. victim] = "Удалить"
rc, err = run_parse()
check("S10: Delete возвращает FORM_PROCEED", rc == FORM_PROCEED, tostring(err or rc))
check("S10: сообщение «Пир удалён»", m.message == "Пир удалён", tostring(m.message))
check("S10: proceed=true", m.proceed == true)
check("S10: секция пира удалена", m.uci:get_all("network", victim) == nil)
check("S10: интерфейс wg0 не тронут", m.uci:get("network", SID, "proto") == "wireguard")
check("S10: тестовый пир S1 на месте", m.uci:get_all("network", ADD_NAME) ~= nil)
check("S10: число пиров вернулось к базовому",
	count_peers() == peer_count_base,
	string.format("base=%d now=%d", peer_count_base, count_peers()))
check("S10: commit НЕ вызывался", #rec.commits == 0, table.concat(rec.commits, ","))
check("S10: syscalls нет (no ifdown/ifup)", #rec.syscalls == 0, table.concat(rec.syscalls, " | "))
check("S10: uci:save вызывался", #rec.saves >= 1)
check("S10: единственное удаление — секция пира",
	#rec.dels == 1 and rec.dels[1] == "network:" .. victim .. ":nil",
	table.concat(rec.dels, " | "))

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