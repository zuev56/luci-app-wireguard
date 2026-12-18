-- Список интерфейсов WireGuard (задача 007, шаг 2).
-- Только отображение: создание — на странице new, правка — edit/<sid>,
-- удаление — del/<sid>. Имя интерфейса передаётся сегментом пути, а не
-- query-параметром: action форм CBI (REQUEST_URI) не сохраняет query-строку.

local uci        = require("luci.model.uci").cursor()
local dispatcher = require("luci.dispatcher")

local new_url = dispatcher.build_url("admin", "vpn", "wireguard", "new")

local m = Map("network", translate("WireGuard"),
	translate("Интерфейсы WireGuard. ") ..
	'<a class="cbi-button cbi-button-add" href="' .. new_url .. '">' ..
	translate("Создать интерфейс") .. '</a>')

m.pageaction = false

-- Собираем интерфейсы с protocol wireguard
local ifaces = {}
uci:foreach("network", "interface", function(s)
	if s.proto == "wireguard" then
		local addrs = s.addresses
		if type(addrs) == "table" then
			addrs = table.concat(addrs, " ")
		end
		ifaces[s[".name"]] = {
			description = s.description,
			listen_port = s.listen_port,
			addresses   = addrs,
			disabled    = s.disabled
		}
	end
end)

local s = m:section(Table, ifaces, translate("Интерфейсы WireGuard"),
	translate("Кнопка «Изменить» открывает настройки интерфейса, «Удалить» — полностью удаляет интерфейс и его пиров."))

local o_name = s:option(DummyValue, "name", translate("Имя"))
function o_name.cfgvalue(self, section)
	return section
end

s:option(DummyValue, "description", translate("Описание"))
s:option(DummyValue, "listen_port", translate("Порт"))

local o_addr = s:option(DummyValue, "addresses", translate("Адреса"))
function o_addr.cfgvalue(self, section)
	local v = self.map:get(section, "addresses")
	return (v ~= nil and v ~= "") and v or "—"
end

local o_state = s:option(DummyValue, "state", translate("Состояние"))
function o_state.cfgvalue(self, section)
	-- netifd учитывает только опцию disabled (enabled игнорируется)
	local d = self.map:get(section, "disabled")
	return (d == "1") and translate("выключен") or translate("включён")
end

local o_del = s:option(DummyValue, "del", translate("Удаление"))
o_del.rawhtml = true
function o_del.cfgvalue(self, section)
	local del_url = dispatcher.build_url("admin", "vpn", "wireguard", "del", section)
	local msg = translate("Удалить интерфейс") .. ' "' .. section .. '" и все его пиры?'
	return '<a class="btn cbi-button cbi-button-remove" href="' .. del_url ..
		'" onclick="return confirm(\'' .. msg .. '\')">' ..
		translate("Удалить") .. '</a>'
end

s.extedit = dispatcher.build_url("admin", "vpn", "wireguard", "edit") .. "/%s"

return m
