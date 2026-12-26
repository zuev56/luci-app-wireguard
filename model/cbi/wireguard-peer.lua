-- Задача 012, шаг 1: общий модуль определений полей пира WireGuard.
-- Используется двумя CBI-моделями:
--   * wireguard-edit.lua      — инлайн-секция пиров на странице интерфейса;
--   * wireguard-peer-edit.lua — отдельная страница правки пира.
-- Дублирования определений полей между моделями быть не должно: все поля,
-- валидаторы ключей и выдача tunnel-адреса живут здесь (перенесены из
-- wireguard-edit.lua дословно, поведение не меняется).
--
-- МЕХАНИЗМ ЗАГРУЗКИ (проверено эмпирически на роутере):
-- cbi.load (luci/cbi.lua) делает loadfile(model) + setfenv со средой
-- {translate=i18n.translate, translatef=i18n.translatef, arg={...}} и
-- метатаблицей __index = rawget(env) or _M (таблица модуля luci.cbi) or _G.
-- Поэтому внутри CBI-модели (wireguard-edit.lua) глобальный require доступен
-- через фолбэк на _G и хелпер подключается обычным
-- require("luci.model.cbi.wireguard-peer"). САМ хелпер загружается через
--require как обычный модуль (не через cbi.load), поэтому классов CBI в его
-- лексическом окружении НЕТ — они берутся из require("luci.cbi")
-- (module("luci.cbi", package.seeall) экспортирует все классы в таблицу
-- модуля): cbi.Value, cbi.Flag, cbi.DynamicList и т.д. translate/translatef —
-- те же функции объекта i18n, что и в среде cbi.load, поэтому сообщения
-- локализуются одинаково (i18n.setlanguage вызывается до загрузки моделей).

local uci     = require("luci.model.uci").cursor()
local cbi     = require("luci.cbi")
local i18n    = require("luci.i18n")

local translate  = i18n.translate
local translatef = i18n.translatef

local _M = { _VERSION = "1.0" }

-- Дословная реплика wireguard-edit.lua (строка 323): оригинал
-- DynamicList.cfgvalue захватывается при загрузке модуля, чтобы
-- o_cai.cfgvalue ниже мог вызвать его без рекурсии.
local dynlist_cfgvalue_orig = cbi.DynamicList.cfgvalue

-- ==================== Валидация ключей (задача 011, шаг 2) =================

-- Формат ключа WireGuard: base64 из 44 символов (32 байта). Общая проверка
-- для публичного/приватного/preshared ключа пира и приватного ключа
-- интерфейса.
function _M.wg_key_valid(value)
	if type(value) ~= "string" or #value ~= 44 then
		return false
	end
	-- В паттернах Lua 5.1 НЕТ квантификатора {n} («{43» и «}» — литеральные
	-- символы, шаблон никогда бы не совпал), поэтому проверка иная:
	-- последний символ обязан быть «=», а после вырезания допустимых base64-
	-- символов из первых 43 символов ничего остаться не должно.
	local stripped = value:sub(1, 43):gsub("[A-Za-z0-9+/]", "")
	return value:sub(44) == "=" and #stripped == 0
end

-- Фабрика кастомных валидаторов полей-ключей. Без кастомного validate LuCI
-- показывает только общие фразы «missing»/«invalid» без указания поля,
-- поэтому каждое ключевое поле получает своё внятное сообщение — оно
-- печатается дословно в блоке ошибок секции (cbi/ucisection.htm →
-- self.error[section]). Семантика AbstractValue.validate: (value, nil) —
-- успех; (nil, сообщение) — ошибка. Пустое значение допустимо, если поле
-- не обязательное (rmempty не false); пустое обязательное поле — ошибка.
-- Клиентская валидация (validation.js) типа base64 не знает — подсказки в
-- браузере для этих полей не будет, проверка серверная.
function _M.wg_key_validator(msg_required, msg_invalid)
	return function(self, value)
		if not value or value == "" then
			if self.rmempty == false then
				return nil, msg_required
			end
			return value
		end
		if not _M.wg_key_valid(value) then
			return nil, msg_invalid
		end
		return value
	end
end

-- ==================== Адрес туннеля (задача 011, вариант 1) =================

-- Выдача адреса пира в туннеле: первый свободный IPv4-адрес первого /24
-- интерфейса sid, не занятый ни адресом интерфейса, ни allowed_ips
-- существующих пиров типа peer_type. Возвращает адрес вида "10.0.0.X/32"
-- либо nil + сообщение об ошибке. Вызывается ТОЛЬКО при создании пира
-- и только если allowed_ips ещё не задан (один раз, без переназначения
-- при последующих сохранениях).
function _M.assign_tunnel_address(sid, peer_type)
	local occupied = { }
	local base24   -- начало первого /24 интерфейса, напр. "10.0.0."
	local ifaddrs = uci:get_list("network", sid, "addresses") or { }
	for _, a in ipairs(ifaddrs) do
		-- только IPv4 (адреса вида адрес/префикс); IPv6 — nil, пропускается
		local ip = a:match("^([0-9%.]+)%/")
		if ip then
			occupied[ip] = true
			base24 = base24 or (ip:match("^(.+)%.%d+$") .. ".")
		end
	end
	uci:foreach("network", peer_type, function(sec)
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
	if not base24 then
		return nil, translate("Cannot assign a tunnel address: the interface has no IPv4 address")
	end
	for i = 1, 254 do
		local ip = base24 .. i
		if not occupied[ip] then
			return ip .. "/32"
		end
	end
	return nil, translatef("No free tunnel address in subnet %s.0/24", base24:sub(1, #base24 - 1))
end

-- ==================== Поля пира =================

-- Определяет поля пира в заданной CBI-секции (дословная реплика инлайн-
-- секции s_peers в wireguard-edit.lua). section — CBI-секция (TypedSection
-- на странице интерфейса или NamedSection на странице правки пира);
-- sid/peer_type в определениях полей не используются — параметры оставлены
-- в сигнатуре по брифу и на будущее (шаг 2: форма создания пира newpeer).
-- Возвращает таблицу созданных option-объектов (удобно для тестов).
function _M.define_peer_options(section, sid, peer_type)
	local o = {}

	o.public_key = section:option(cbi.Value, "public_key", translate("Public key"),
		translate("Peer public key (required field)."))
	o.public_key.datatype    = "base64"
	o.public_key.rmempty     = false
	o.public_key.size        = 60
	o.public_key.validate    = _M.wg_key_validator(
		translate("Public key is required"),
		translate("Invalid peer public key format (expected 44 base64 characters)"))

	-- Приватный ключ пира (пп.1/3 задачи 010): masked-поле (password), значение
	-- берётся из UCI, поле редактируемо (можно заменить ключ вручную). При
	-- создании пира через блок Add пара ключей генерируется автоматически —
	-- см. обёртку m.parse в wireguard-edit.lua.
	o.private_key = section:option(cbi.Value, "private_key", translate("Private key"),
		translate("Peer private key (for configuring the client device)."))
	o.private_key.password = true
	o.private_key.datatype = "base64"
	o.private_key.size     = 60
	o.private_key.validate = _M.wg_key_validator(nil,
		translate("Invalid peer private key format (expected 44 base64 characters)"))

	o.preshared_key = section:option(cbi.Value, "preshared_key", translate("Preshared key"),
		translate("Optional additional (symmetric) key of the peer."))
	o.preshared_key.password = true
	o.preshared_key.datatype = "base64"
	o.preshared_key.size     = 60
	o.preshared_key.validate = _M.wg_key_validator(nil,
		translate("Invalid preshared key format (expected 44 base64 characters)"))

	-- Маршруты клиентского конфига (задача 011, вариант 1): значение поля
	-- «AllowedIPs» в UI уходит в генерируемый клиентский .conf (кнопка
	-- скачивания, шаг 3). В UCI — кастомная опция client_allowed_ips; netifd
	-- (/lib/netifd/proto/wireguard.sh) читает фиксированный список опций пира
	-- и неизвестные игнорирует (проверено в задаче 010), на туннель опция не
	-- влияет. По умолчанию 0.0.0.0/0: ставится при создании пира (обработчик
	-- Add в wireguard-edit.lua); cfgvalue подставляет дефолт, если опция
	-- пуста/отсутствует — при равенстве formvalue и cfgvalue запись в UCI не
	-- происходит (AbstractValue.parse), опция не «замусоривается».
	o.client_allowed_ips = section:option(cbi.DynamicList, "client_allowed_ips",
		translate("AllowedIPs (client routes)"),
		translate("IP routes for the client configuration file (peer download button). The value 0.0.0.0/0 — the entire internet through the tunnel. Does not affect the tunnel itself."))
	o.client_allowed_ips.datatype = "ipmask"
	-- Дефолт отображения 0.0.0.0/0, если опция в UCI пуста/отсутствует (пиры,
	-- созданные до задачи 011). Запись в UCI при этом не происходит: при
	-- равенстве formvalue и cfgvalue AbstractValue.parse пропускает write
	-- (сверка таблиц в начале parse + `not (fvalue == cvalue)`).
	function o.client_allowed_ips.cfgvalue(self, section)
		local v = dynlist_cfgvalue_orig(self, section)
		if not v or #v == 0 then
			return { "0.0.0.0/0" }
		end
		return v
	end

	-- Адрес пира в туннеле (/32) — системный (задача 011, вариант 1): выдаётся
	-- один раз при создании пира (следующий свободный 10.0.0.X/32, см.
	-- assign_tunnel_address) и не переназначается при последующих сохранениях.
	-- Поле только для отображения: readonly=true — Value.parse на роутере
	-- сразу делает return при readonly (строка `if self.readonly then return
	-- end`), поэтому форма никогда не перезапишет и не удалит allowed_ips
	-- в UCI.
	o.allowed_ips = section:option(cbi.Value, "allowed_ips",
		translate("Tunnel address (assigned automatically)"),
		translate("Peer address inside the tunnel (/32). Assigned once when the peer is created and never changed afterwards; used in the generated client configuration."))
	o.allowed_ips.readonly = true

	o.endpoint_host = section:option(cbi.Value, "endpoint_host", translate("Endpoint host"),
		translate("Address or hostname for outgoing connections to the peer (optional)."))
	o.endpoint_host.datatype = "host"

	o.endpoint_port = section:option(cbi.Value, "endpoint_port", translate("Endpoint port"),
		translate("UDP port of the peer. Default 51820."))
	o.endpoint_port.datatype    = "port"
	o.endpoint_port.placeholder = "51820"

	o.persistent_keepalive = section:option(cbi.Value, "persistent_keepalive",
		translate("Keepalive interval"),
		translate("Keepalive packet interval in seconds (0 — disabled)."))
	o.persistent_keepalive.datatype = "range(0,65535)"

	o.route_allowed_ips = section:option(cbi.Flag, "route_allowed_ips",
		translate("Routes to allowed addresses"),
		translate("Automatically add routes to the peer's allowed addresses in the system routing table."))

	-- Инверсия Flag (п.6 задачи 010): галочка = пир ВКЛЮЧЁН (та же схема,
	-- что у флага «Enable interface» на странице интерфейса). Семантика
	-- опции UCI не меняется — только соответствие галочки в форме.
	o.disabled = section:option(cbi.Flag, "disabled", translate("Enable peer"))
	o.disabled.enabled  = "0"
	o.disabled.disabled = "1"
	o.disabled.default  = "0"

	o.description = section:option(cbi.Value, "description", translate("Description"))

	return o
end

return _M