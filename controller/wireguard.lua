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
	local e_conf   = entry({"admin", "vpn", "wireguard", "getconf"}, call("wg_getconf"))

	e_new.leaf  = true
	e_edit.leaf = true
	e_del.leaf  = true
	e_genkey.leaf = true
	e_conf.leaf = true

	for _, e in ipairs({ e_list, e_new, e_edit, e_del, e_genkey, e_conf }) do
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

-- Скачивание .conf-файла пира (задача 011, шаг 3).
-- URL: /admin/vpn/wireguard/getconf/<имя_пира> (GET; отдаётся как вложение
-- Content-Disposition: attachment). Имя интерфейса определяется из типа
-- секции пира (wireguard_<sid>). Ключи в логи/файлы НЕ печатаются.
function wg_getconf()
	local http       = require("luci.http")
	local sys        = require("luci.sys")
	local dispatcher = require("luci.dispatcher")
	local uci        = require("luci.model.uci").cursor()

	-- Имя пира: хвостовой сегмент URL (leaf-запись помечена wildcard, как
	-- sid на странице правки); formvalue — запасной вариант
	local args = dispatcher.context.requestargs
	local peer = (type(args) == "table" and args[1]) or http.formvalue("peer") or ""
	if not valid_sid(peer) then
		http.status(400, "Bad Request")
		http.write("Invalid peer")
		return
	end

	-- Секция пира должна существовать и быть пиром WireGuard.
	-- ВАЖНО: в этой версии LuCI uci:get(config, section, ".type") в ubus-ветке
	-- возвращает false («Invalid argument») — опции с ведущей точкой не
	-- поддерживаются. Тип секции берём как uci:get(config, section): первый
	-- возврат — .type (проверено эмпирически на роутере, задача 011).
	-- На несуществующей секции возврат nil → 400 ниже.
	local ptype = uci:get("network", peer)
	if not ptype or not ptype:find("^wireguard_") then
		http.status(400, "Bad Request")
		http.write("Invalid peer")
		return
	end

	local sid = ptype:sub(11) -- «wireguard_» — 10 символов
	if not valid_sid(sid) then
		http.status(400, "Bad Request")
		http.write("Invalid peer")
		return
	end

	local translate = require("luci.i18n").translate

	local privkey = uci:get("network", peer, "private_key")
	local address = uci:get("network", peer, "allowed_ips")
	local pubkey  = uci:get("network", sid, "public_key")

	-- Старый пир (создан до появления потока сохранения пары ключей):
	-- приватный ключ существует только на устройстве клиента, на роутере
	-- хранится лишь public_key. Возвращаем 409 с внятным объяснением вместо
	-- generic-ошибки 500 (задача 017); JS модалки показывают текст ответа.
	if not privkey and pubkey and address then
		http.status(409, "Private key is not stored on the router")
		http.write(translate("The private key for this peer is not stored on the router: the keys were generated on the client device. To download a .conf file, save the key pair on the peer's edit page."))
		return
	end

	if not privkey or not address or not pubkey then
		http.status(500, "Peer or interface keys are not configured")
		http.write(translate("Peer or interface keys are not configured"))
		return
	end

	-- WAN IPv4 определяется в момент генерации: сначала адрес WAN-интерфейса,
	-- запасной вариант — source-адрес маршрута по умолчанию
	local wan_ip
	local wan_if = uci:get("network", "wan", "ifname")
	if wan_if and wan_if ~= "" then
		local out = sys.exec("ip -4 -o addr show dev " .. wan_if .. " 2>/dev/null")
		wan_ip = out and out:match("%s+inet (%d+%.%d+%.%d+%.%d+)/")
	end
	if not wan_ip then
		local out = sys.exec("ip route get 1.1.1.1 2>/dev/null")
		wan_ip = out and out:match("src (%d+%.%d+%.%d+%.%d+)")
	end
	if not wan_ip then
		http.status(500, "Unable to determine WAN address")
		http.write(translate("Unable to determine WAN address"))
		return
	end

	-- Порт сервера: штатная опция протокола wireguard — listen_port;
	-- «port» оставлено фолбэком на старые конфиги (задача 017).
	local port = uci:get("network", sid, "listen_port")
	          or uci:get("network", sid, "port") or "51820"

	-- AllowedIPs клиента: опция client_allowed_ips пира (список или строка);
	-- пусто → 0.0.0.0/0 (тот же дефолт, что в форме)
	local client_ips = uci:get_list("network", peer, "client_allowed_ips")
	if not client_ips or #client_ips == 0 then
		client_ips = { "0.0.0.0/0" }
	end

	local keepalive = uci:get("network", peer, "persistent_keepalive")

	local conf = {
		"[Interface]",
		"PrivateKey = " .. privkey,
		"Address = " .. address,
		"",
		"[Peer]",
		"PublicKey = " .. pubkey,
		"Endpoint = " .. wan_ip .. ":" .. port,
		"AllowedIPs = " .. table.concat(client_ips, ", "),
	}
	if keepalive and keepalive ~= "" then
		conf[#conf + 1] = "PersistentKeepalive = " .. keepalive
	end
	conf[#conf + 1] = ""

	-- Имя файла безопасно: peer/sid уже проверены на [a-zA-Z0-9_]+
	http.header("Content-Disposition",
		'attachment; filename="' .. sid .. "-" .. peer .. '.conf"')
	http.prepare_content("text/plain; charset=utf-8")
	http.write(table.concat(conf, "\n"))
end
