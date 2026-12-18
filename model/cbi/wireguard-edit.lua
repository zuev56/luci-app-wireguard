-- Страница правки интерфейса WireGuard (задача 007, шаг 2).
-- Данные — штатный UCI /etc/config/network (protocol wireguard).
-- Имя интерфейса передаётся сегментом пути URL (edit/<sid>): action форм CBI
-- (REQUEST_URI) строится из пути и не сохраняет query-строку, поэтому sid
-- в query терялся бы при любом POST (добавление пира, сохранение).
-- Применение: commit_handler сам коммитит network/firewall и перезапускает
-- интерфейс (ifdown + ifup; ifup внутри делает network reload).

local uci        = require("luci.model.uci").cursor()
local http       = require("luci.http")
local util       = require("luci.util")
local sys        = require("luci.sys")
local dispatcher = require("luci.dispatcher")

-- leaf-записи диспетчер помечает wildcard: хвостовой сегмент пути попадает
-- в context.requestargs. formvalue("sid") оставлен как запасной вариант.
local req_args = dispatcher.context.requestargs
local sid = (type(req_args) == "table" and req_args[1])
	or http.formvalue("sid") or ""

local m = Map("network", translate("Интерфейс WireGuard"))

-- Текущая firewall-зона, в которую входит интерфейс (nil, если не входит)
local function iface_zone()
	local found
	uci:foreach("firewall", "zone", function(z)
		local devs = uci:get_list("firewall", z[".name"], "device") or {}
		for _, d in ipairs(devs) do
			if d == sid then
				found = z[".name"]
			end
		end
	end)
	return found
end

-- Невалидный sid или не WireGuard-интерфейс — показываем сообщение, без формы
if not sid:match("^[a-zA-Z0-9_]+$")
   or uci:get("network", sid, "proto") ~= "wireguard" then
	m.pageaction  = false
	m.message     = translate("Интерфейс не найден")
	m.description = translate("Интерфейс WireGuard с таким именем не найден. ") ..
		'<a href="' .. dispatcher.build_url("admin", "vpn", "wireguard") .. '">' ..
		translate("Вернуться к списку") .. '</a>'
	return m
end

local title = translate("Интерфейс WireGuard")
local if_desc = uci:get("network", sid, "description")
if if_desc and if_desc ~= "" then
	title = title .. " — " .. if_desc
end
m.title = title

-- ==================== Параметры интерфейса ====================

local s_if = m:section(NamedSection, sid, "interface",
	translate("Параметры интерфейса"),
	translate("Настройки самого интерфейса WireGuard. Приватный ключ можно оставить пустым — пара ключей будет сгенерирована автоматически при первом запуске интерфейса."))

local o_desc = s_if:option(Value, "description", translate("Описание"))
o_desc.placeholder = translate("Например: VPN для ноутбуков")

local o_dis = s_if:option(Flag, "disabled", translate("Выключить интерфейс"),
	translate("Если галочка снята, интерфейс будет запущен (включён)."))

local o_port = s_if:option(Value, "listen_port", translate("Порт прослушивания"),
	translate("UDP-порт для приёма подключений. Пустое значение — порт будет назначен автоматически при каждом запуске."))
o_port.datatype    = "port"
o_port.placeholder = "51820"

local o_priv = s_if:option(Value, "private_key", translate("Приватный ключ"),
	translate("Приватный ключ интерфейса. Оставьте поле пустым, чтобы ключ был сгенерирован автоматически при первом запуске."))
o_priv.password = true
o_priv.datatype = "base64"
o_priv.size     = 60

local o_pub = s_if:option(DummyValue, "public_key", translate("Публичный ключ"),
	translate("Публичный ключ, вычисленный из приватного (только для просмотра)."))
function o_pub.cfgvalue(self, section)
	local pub = uci:get("network", sid, "public_key")
	if pub and pub ~= "" then
		return pub
	end
	local priv = uci:get("network", sid, "private_key")
	if priv and priv ~= "" then
		local rv = util.ubus("luci.wireguard",
			"getPublicAndPrivateKeyFromPrivate", { privkey = priv })
		if type(rv) == "table" and type(rv.keys) == "table" and rv.keys.pub then
			return rv.keys.pub
		end
	end
	return translate("(будет сгенерирован при первом запуске)")
end

local o_genkey = s_if:option(DummyValue, "genkey", translate("Генерация ключей"))
o_genkey.rawhtml = true
function o_genkey.cfgvalue(self, section)
	local url = dispatcher.build_url("admin", "vpn", "wireguard", "genkey", sid)
	local msg = translate("Сгенерировать новую пару ключей? Несохранённые изменения на странице будут потеряны, интерфейс будет перезапущен.")
	return '<a class="btn cbi-button" href="' .. url ..
		'" onclick="return confirm(\'' .. msg .. '\')">' ..
		translate("Сгенерировать пару ключей") .. '</a>'
end

local o_addr = s_if:option(DynamicList, "addresses", translate("IP-адреса интерфейса"),
	translate("Адреса интерфейса в формате адрес/префикс, например 10.0.0.1/24."))
o_addr.datatype = "ipmask"

local o_mtu = s_if:option(Value, "mtu", translate("MTU"),
	translate("Максимальный размер единичного пакета. Пустое значение — не менять."))
o_mtu.datatype    = "range(0,8940)"
o_mtu.placeholder = translate("пусто — без изменений")

local o_nohost = s_if:option(Flag, "nohostroute", translate("Не добавлять маршруты до пиров"),
	translate("Отключает автоматическое добавление маршрутов к адресам пиров в системную таблицу маршрутизации."))

-- Выбор firewall-зоны: в UCI network не пишется (write — no-op),
-- синхронизация списка устройств зон выполняется в commit_handler.
local cur_zone = iface_zone()

local o_zone = s_if:option(ListValue, "fw_zone", translate("Зона межсетевого экрана"),
	translate("Зона межсетевого экрана, к которой будет добавлен интерфейс. Управляется только с этой страницы."))
o_zone:value("", translate("(не назначена)"))
uci:foreach("firewall", "zone", function(z)
	if z.name and z.name ~= "" then
		o_zone:value(z.name, z.name)
	end
end)
function o_zone.cfgvalue(self, section)
	return cur_zone or ""
end
function o_zone.write(self, section, value)
	-- намеренно пусто: зона обрабатывается в commit_handler
end

-- ==================== Пиры ====================

local s_peers = m:section(TypedSection, "wireguard_" .. sid,
	translate("Пиры"),
	translate("Ключи пиров и разрешённые IP-адреса. Для каждого пира укажите его публичный ключ и IP-адреса, которые он сможет достигать через туннель."))
s_peers.addremove = true

local o_pkey = s_peers:option(Value, "public_key", translate("Публичный ключ"),
	translate("Публичный ключ пира (обязательное поле)."))
o_pkey.datatype    = "base64"
o_pkey.rmempty     = false
o_pkey.size        = 60

local o_psk = s_peers:option(Value, "preshared_key", translate("Дополнительный ключ"),
	translate("Необязательный дополнительный (симметричный) ключ пира."))
o_psk.password = true
o_psk.datatype = "base64"
o_psk.size     = 60

local o_ai = s_peers:option(DynamicList, "allowed_ips", translate("Разрешённые IP-адреса"),
	translate("Разрешённые IP-адреса пира в формате адрес/префикс, например 10.0.0.2/32. Значение 0.0.0.0/0 — весь интернет через туннель."))
o_ai.datatype = "ipmask"

local o_eh = s_peers:option(Value, "endpoint_host", translate("Хост конечной точки"),
	translate("Адрес или имя хоста для исходящих подключений к пиру (необязательно)."))
o_eh.datatype = "host"

local o_ep = s_peers:option(Value, "endpoint_port", translate("Порт конечной точки"),
	translate("UDP-порт пира. По умолчанию 51820."))
o_ep.datatype    = "port"
o_ep.placeholder = "51820"

local o_ka = s_peers:option(Value, "persistent_keepalive", translate("Интервал keepalive"),
	translate("Интервал keepalive-пакетов в секундах (0 — отключено)."))
o_ka.datatype = "range(0,65535)"

local o_rai = s_peers:option(Flag, "route_allowed_ips", translate("Маршруты до разрешённых адресов"),
	translate("Автоматически добавлять маршруты до разрешённых адресов пира в системную таблицу маршрутизации."))

local o_pdis = s_peers:option(Flag, "disabled", translate("Выключить пира"))

local o_pdesc = s_peers:option(Value, "description", translate("Описание"))

-- ==================== Применение ====================

function m.commit_handler(self_map, state)
	-- 1. Синхронизация firewall-зоны: интерфейс должен входить ровно
	--    в выбранную зону (пустая зона — ни в одну).
	local new_zone = http.formvalue("cbid.network." .. sid .. ".fw_zone") or ""
	local fw_changed = false
	uci:foreach("firewall", "zone", function(z)
		local zsec = z[".name"]
		local devs = uci:get_list("firewall", zsec, "device") or {}
		local has, rest = false, {}
		for _, d in ipairs(devs) do
			if d == sid then
				has = true
			else
				rest[#rest + 1] = d
			end
		end
		if zsec == new_zone then
			if not has then
				rest[#rest + 1] = sid
				uci:set_list("firewall", zsec, "device", rest)
				fw_changed = true
			end
		elseif has then
			uci:set_list("firewall", zsec, "device", rest)
			fw_changed = true
		end
	end)
	if fw_changed then
		uci:commit("firewall")
	end

	-- 2. Сохранение конфигурации сети (commit триггерит перезагрузку
	--    конфигурации netifd через procd-триггер пакета network).
	uci:commit("network")

	-- 3. Если задан приватный ключ, но публичный отсутствует — вычислить
	--    и дописать его.
	local priv = uci:get("network", sid, "private_key")
	local pub  = uci:get("network", sid, "public_key")
	if priv and priv ~= "" and (not pub or pub == "") then
		local rv = util.ubus("luci.wireguard",
			"getPublicAndPrivateKeyFromPrivate", { privkey = priv })
		if type(rv) == "table" and type(rv.keys) == "table" and rv.keys.pub then
			uci:set("network", sid, "public_key", rv.keys.pub)
			uci:commit("network")
		end
	end

	-- 4. Перезапуск интерфейса: ifup внутри выполняет network reload,
	--    down и up уже с новой конфигурацией.
	sys.call("/sbin/ifdown " .. sid)
	if uci:get("network", sid, "disabled") ~= "1" then
		sys.call("/sbin/ifup " .. sid)
	end
end

return m