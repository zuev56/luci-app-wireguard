-- Кастомное меню WireGuard для LuCI (задача 007, шаг 2).
-- Данные хранятся в штатном UCI /etc/config/network (protocol wireguard);
-- штатные страницы Network -> Interfaces и Status -> WireGuard не затрагиваются.

module("luci.controller.wireguard", package.seeall)

function index()
	local e_list   = entry({"admin", "vpn", "wireguard"}, cbi("wireguard"), _("WireGuard"), 9998)
	local e_new    = entry({"admin", "vpn", "wireguard", "new"}, form("wireguard-new"), nil)
	local e_edit   = entry({"admin", "vpn", "wireguard", "edit"}, cbi("wireguard-edit"), nil)
	local e_del    = entry({"admin", "vpn", "wireguard", "del"}, call("wg_del"))
	local e_genkey = entry({"admin", "vpn", "wireguard", "genkey"}, call("wg_genkey"))

	e_new.leaf  = true
	e_edit.leaf = true
	e_del.leaf  = true
	e_genkey.leaf = true

	for _, e in ipairs({ e_list, e_new, e_edit, e_del, e_genkey }) do
		e.acl_depends = { "luci-custom-wireguard" }
	end
end

-- Валидация имени интерфейса перед использованием в uci/shell/URL.
local function valid_sid(sid)
	return (type(sid) == "string") and sid:match("^[a-zA-Z0-9_]+$") ~= nil
end

-- Имя интерфейса берётся из сегмента пути URL
-- (/admin/vpn/wireguard/<страница>/<sid>); leaf-записи диспетчер помечает
-- wildcard, и хвостовые сегменты попадают в context.requestargs. Это важно:
-- action форм CBI = REQUEST_URI, который строится ИЗ ПУТИ запроса и НЕ
-- содержит query-строку — sid в query терялся бы при любом POST (добавление
-- пира, сохранение). formvalue("sid") оставлен как запасной вариант.
local function get_sid(http, dispatcher)
	local args = dispatcher.context.requestargs
	if type(args) == "table" and args[1] then
		return args[1]
	end
	return http.formvalue("sid") or ""
end

-- Удаление интерфейса WireGuard и всех его пиров.
function wg_del()
	local http       = require("luci.http")
	local sys        = require("luci.sys")
	local dispatcher = require("luci.dispatcher")
	local uci        = require("luci.model.uci").cursor()

	local sid = get_sid(http, dispatcher)
	if not valid_sid(sid) or uci:get("network", sid, "proto") ~= "wireguard" then
		http.status(400, "Bad Request")
		http.write("Invalid interface")
		return
	end

	-- Останавливаем интерфейс до удаления конфигурации
	sys.call("/sbin/ifdown " .. sid)

	-- Удаляем всех пиров и сам интерфейс
	uci:delete_all("network", "wireguard_" .. sid, function() return true end)
	uci:delete("network", sid)

	-- Убираем интерфейс из списка устройств всех firewall-зон
	uci:foreach("firewall", "zone", function(z)
		local zname = z[".name"]
		local devs  = uci:get_list("firewall", zname, "device")
		local found, rest = false, {}
		for _, dev in ipairs(devs) do
			if dev == sid then
				found = true
			else
				rest[#rest + 1] = dev
			end
		end
		if found then
			uci:set_list("firewall", zname, "device", rest)
		end
	end)

	uci:commit("firewall")
	uci:commit("network")

	http.redirect(dispatcher.build_url("admin", "vpn", "wireguard"))
end

-- Генерация пары ключей для интерфейса и запись их в UCI.
function wg_genkey()
	local http       = require("luci.http")
	local util       = require("luci.util")
	local sys        = require("luci.sys")
	local dispatcher = require("luci.dispatcher")
	local uci        = require("luci.model.uci").cursor()

	local sid = get_sid(http, dispatcher)
	if not valid_sid(sid) or uci:get("network", sid, "proto") ~= "wireguard" then
		http.status(400, "Bad Request")
		http.write("Invalid interface")
		return
	end

	local rv = util.ubus("luci.wireguard", "generateKeyPair", {})
	if type(rv) ~= "table" or type(rv.keys) ~= "table"
	   or not rv.keys.priv or not rv.keys.pub then
		http.status(500, "Key generation failed")
		return
	end

	uci:set("network", sid, "private_key", rv.keys.priv)
	uci:set("network", sid, "public_key", rv.keys.pub)
	uci:commit("network")

	-- Перезапускаем интерфейс, чтобы новые ключи вступили в силу сразу
	sys.call("/sbin/ifdown " .. sid)
	if uci:get("network", sid, "disabled") ~= "1" then
		sys.call("/sbin/ifup " .. sid)
	end

	http.redirect(dispatcher.build_url("admin", "vpn", "wireguard", "edit", sid))
end
