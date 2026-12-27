-- Страница создания нового интерфейса WireGuard (задача 007, шаг 2).
-- SimpleForm: логика создания в f.handle(); при успехе интерфейсу
-- генерируется ключ при первом поднятии (ensure_key_is_generated в
-- /lib/netifd/proto/wireguard.sh) и выполняется редирект на страницу правки.

local uci        = require("luci.model.uci").cursor()
local sys        = require("luci.sys")
local http       = require("luci.http")
local dispatcher = require("luci.dispatcher")

local f = SimpleForm("wireguard-new",
	translate("Creating WireGuard interface"),
	translate("The interface is added to the standard network configuration (protocol wireguard). If no private key is specified, a key pair will be generated automatically on the first interface start."))

f.reset = false

-- Задача 016, шаг 2 (дефект 1 аудита): view-обёртка cbi/simpleform с CSS,
-- скрывающим <br /> из штатного cbi/full_valuefooter.htm перед
-- .cbi-value-description (+18 px к эталонным 3 px; эталон LuCI 25.12 без br).
-- Только отображение — логика SimpleForm/handle() не затрагивается.
f.template = "wireguard-new/form"

-- Задача 015, шаг 2 (дефекты A2-1/A2-2): на странице СОЗДАНИЯ сущности
-- подпись единственной кнопки — «Создать интерфейс» вместо дефолтного
-- «Submit» («Применить»); строка уже есть в каталоге приложения, новых
-- UI-строк не добавляем. Возврат к списку интерфейсов — штатная кнопка
-- «Назад к обзору» из cbi/simpleform.htm (msgid базового LuCI, перевод есть
-- в base.ru.lmo).
f.submit   = translate("Create interface")
f.redirect = dispatcher.build_url("admin", "vpn", "wireguard")

-- Страница вызывается form()-диспетчем (invoke_form_action), который зовёт
-- render() БЕЗ scope — переменная `redirect` в cbi/simpleform.htm (включающая
-- кнопку «Назад к обзору») из f.redirect не подхватывается. Прокидываем её
-- через scope обёртки render. Только отображение: переменная используется
-- шаблоном лишь для рендера кнопки и не влияет на обработку формы/handle().
local orig_render = f.render
f.render = function(self, scope)
	scope = scope or {}
	scope.redirect = self.redirect
	return orig_render(self, scope)
end

local s = f:section(SimpleSection)

local o_sid = s:option(Value, "sid", translate("Interface name"),
	translate("Unique name of the new interface: Latin letters, digits and underscore. It is used as the network device name in the configuration."))
o_sid.datatype = "uciname"
o_sid.rmempty  = false

local o_desc = s:option(Value, "description", translate("Description"))
-- ВАЖНО: не задаём optional=true. В SimpleForm (без UCI-секции и вкладок)
-- AbstractValue.render скрывает optional-поле, если у него нет значения
-- (cfgvalue=nil, вкладок нет) — поле просто не отрисуется. Пустое значение
-- здесь и так разрешено: rmempty по умолчанию true.

local o_port = s:option(Value, "listen_port", translate("Listen port"),
	translate("UDP port for accepting connections. Leave empty for automatic assignment."))
o_port.datatype    = "port"
o_port.placeholder = "51820"

function f.handle(self, state, data)
	if state ~= FORM_VALID then
		return true
	end

	local sid = data.sid
	if not sid or sid == "" or not sid:match("^[a-zA-Z0-9_]+$") then
		self.errmessage = translate("Invalid interface name")
		return true
	end

	if uci:get("network", sid) ~= nil then
		self.errmessage = translatef("Interface %s already exists", sid)
		return true
	end

	local ok, err = uci:set("network", sid, "interface")
	if not ok then
		self.errmessage = translate("Failed to create interface") ..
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