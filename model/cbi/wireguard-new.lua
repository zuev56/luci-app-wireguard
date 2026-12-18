-- Страница создания нового интерфейса WireGuard (задача 007, шаг 2).
-- SimpleForm: логика создания в f.handle(); при успехе интерфейсу
-- генерируется ключ при первом поднятии (ensure_key_is_generated в
-- /lib/netifd/proto/wireguard.sh) и выполняется редирект на страницу правки.

local uci        = require("luci.model.uci").cursor()
local sys        = require("luci.sys")
local http       = require("luci.http")
local dispatcher = require("luci.dispatcher")

local f = SimpleForm("wireguard-new",
	translate("Создание интерфейса WireGuard"),
	translate("Интерфейс добавляется в штатную конфигурацию сети (protocol wireguard). " ..
		"Если приватный ключ не указан, пара ключей будет автоматически сгенерирована " ..
		"при первом запуске интерфейса."))

f.reset = false

local s = f:section(SimpleSection)

local o_sid = s:option(Value, "sid", translate("Имя интерфейса"),
	translate("Уникальное имя нового интерфейса: латинские буквы, цифры и подчёркивание. " ..
		"Оно используется как имя сетевого устройства в конфигурации."))
o_sid.datatype = "uciname"
o_sid.rmempty  = false

local o_desc = s:option(Value, "description", translate("Описание"))
-- ВАЖНО: не задаём optional=true. В SimpleForm (без UCI-секции и вкладок)
-- AbstractValue.render скрывает optional-поле, если у него нет значения
-- (cfgvalue=nil, вкладок нет) — поле просто не отрисуется. Пустое значение
-- здесь и так разрешено: rmempty по умолчанию true.

local o_port = s:option(Value, "listen_port", translate("Порт прослушивания"),
	translate("UDP-порт для приёма подключений. Оставьте пустым для автоматического назначения."))
o_port.datatype    = "port"
o_port.placeholder = "51820"

function f.handle(self, state, data)
	if state ~= FORM_VALID then
		return true
	end

	local sid = data.sid
	if not sid or sid == "" or not sid:match("^[a-zA-Z0-9_]+$") then
		self.errmessage = translate("Недопустимое имя интерфейса")
		return true
	end

	if uci:get("network", sid) ~= nil then
		self.errmessage = translatef("Интерфейс %s уже существует", sid)
		return true
	end

	local ok, err = uci:set("network", sid, "interface")
	if not ok then
		self.errmessage = translate("Не удалось создать интерфейс") ..
			(err and (": " .. err) or "")
		return true
	end

	uci:set("network", sid, "proto", "wireguard")

	if data.description and data.description ~= "" then
		uci:set("network", sid, "description", data.description)
	end

	if data.listen_port and data.listen_port ~= "" then
		uci:set("network", sid, "listen_port", data.listen_port)
	end

	uci:commit("network")

	-- Применение: commit уже триггерит перечитывание конфигурации netifd
	-- (procd-триггер пакета network), явный ifup подстрахует на случай гонки.
	sys.call("/sbin/ifup " .. sid)

	http.redirect(dispatcher.build_url("admin", "vpn", "wireguard", "edit", sid))
	return false
end

return f