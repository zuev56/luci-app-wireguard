-- Задача 012, шаг 1: страница правки пира WireGuard edit/<iface>/<peer>.
-- Загружается делегированием из wireguard-edit.lua (ветвление там же, в
-- начале файла): для пути edit/<iface>/<peer> context.requestargs =
-- { "<iface>", "<peer>" }, wireguard-edit.lua передаёт их сюда и ранний
-- return отдаёт полученную карту. Ветвление в контроллере index() невозможно
-- (дерево меню кэшируется, index() не выполняется на каждый запрос), поэтому
-- маршрутом cbi-модели служит именно этот файл.
--
-- ВАЖНО (механизм загрузки): модуль подключается обычным require (не через
-- cbi.load), поэтому среды CBI (Map/Value/NamedSection/...) в лексическом
-- окружении НЕТ — классы берутся из require("luci.cbi") (module("luci.cbi",
-- package.seeall) экспортирует их в таблицу модуля), translate/translatef —
-- из require("luci.i18n") (те же функции объекта, что и в среде cbi.load).
-- Поля пира — из общего хелпера wireguard-peer.lua; дублирования нет.
--
-- Модуль возвращает функцию (sid, peer) -> Map, а не готовую карту: sid и
-- peer вычисляются в wireguard-edit.lua. Запасной вариант (на случай
-- прямой загрузки cbi("wireguard-peer-edit")) — чтение requestargs ниже.

local cbi        = require("luci.cbi")
local uci        = require("luci.model.uci").cursor()
local http       = require("luci.http")
local util       = require("luci.util")
local sys        = require("luci.sys")
local dispatcher = require("luci.dispatcher")
local i18n       = require("luci.i18n")
local peer_helper = require("luci.model.cbi.wireguard-peer")

local translate  = i18n.translate
local translatef = i18n.translatef

return function(sid, peer)
	-- Запасное чтение сегментов URL (прямая загрузка модели): хвост пути
	-- leaf-записи лежит в context.requestargs (см. controller/wireguard.lua).
	if not sid or sid == "" then
		local args = dispatcher.context.requestargs
		sid = (type(args) == "table" and args[1]) or http.formvalue("sid") or ""
	end
	if not peer or peer == "" then
		local args = dispatcher.context.requestargs
		peer = (type(args) == "table" and args[2]) or http.formvalue("peer") or ""
	end

	local m = cbi.Map("network", translate("WireGuard peer"))

	-- ==================== Валидация пира =================
	-- Секция пира должна существовать, быть пиром именно этого интерфейса
	-- (её UCI-тип == "wireguard_" .. <iface из пути>; родитель в пути
	-- обязан совпадать) и сам интерфейс должен быть WireGuard. Имя пира и
	-- имя интерфейса — только [a-zA-Z0-9_]+ (те же проверки, что в
	-- контроллере; защищают uci/shell/URL). Иначе — сообщение БЕЗ формы по
	-- образцу ветки «Interface not found» в wireguard-edit.lua.
	-- ВАЖНО: в этой версии LuCI uci:get(config, sec, ".type") в ubus-ветке
	-- отклоняет опции с ведущей точкой → тип секции берём как первый возврат
	-- uci:get(config, sec) (проверено эмпирически, задачи 011/012).
	local ptype = uci:get("network", peer)
	if not sid:match("^[a-zA-Z0-9_]+$")
	   or not peer:match("^[a-zA-Z0-9_]+$")
	   or uci:get("network", sid, "proto") ~= "wireguard"
	   or not ptype
	   or ptype ~= "wireguard_" .. sid then
		m.pageaction  = false
		m.message     = translate("Peer not found")
		m.description = translate("WireGuard peer with this name not found. ") ..
			'<a href="' .. dispatcher.build_url("admin", "vpn", "wireguard", "edit", sid) .. '">' ..
			translate("Back to the interface") .. '</a>'
		return m
	end

	-- ==================== Заголовок =================
	-- Задача 015, шаг 4 (дефект A4-1): короткий заголовок — только имя пира
	-- (образец: простой h2 эталона LuCI 25.12, как «DHCP» на dhcp-странице).
	-- Прежний заголовок «<пир> — Интерфейс WireGuard: <iface> — <описание>»
	-- дублировал контекст и имя интерфейса-родителя; контекст даёт описание
	-- карты (строка ниже с Back-ссылкой на интерфейс).
	m.title = peer

	-- Задача 015, шаг 4 (дефекты A4-2/A4-3): подавить штатные page-actions
	-- футера (устаревшие <input>-кнопки, view/cbi/footer.htm) и эмулировать
	-- эталонный блок .cbi-page-actions + CSS-фикс мобильного nowrap в шаблоне
	-- wireguard-peer-edit/map.htm — по образцу шага 3 (wireguard-edit.lua;
	-- dispatcher.lua: pageaction == false отключает кнопки футера).
	-- Семантика не меняется: дропдаун → cbi_submit(this,'cbi.apply') → штатная
	-- ветка commit+apply ядра (cbi.lua); Save → submit формы без cbi.apply;
	-- Reset → location.href на текущую страницу (REQUEST_URI).
	-- Присваиваются ПОСЛЕ раннего возврата «Peer not found»: страница ошибки
	-- остаётся на штатном шаблоне cbi/map (pageaction=false уже там).
	m.pageaction = false
	m.template   = "wireguard-peer-edit/map"

	-- Ссылка Back на страницу интерфейса edit/<iface> (в description карты).
	m.description = translate("Peer settings of the WireGuard interface. ") ..
		'<a href="' .. dispatcher.build_url("admin", "vpn", "wireguard", "edit", sid) .. '">' ..
		translate("Back to the interface") .. '</a>'

	-- ==================== Секция пира =================
	-- NamedSection (фиксированная секция, не список): addremove не ставится —
	-- страница НЕ содержит ни Add, ни Delete пира (удаление — только с
	-- инлайн-страницы интерфейса; создание — шаг 2, edit/<iface>/newpeer).
	-- Поля — из общего хелпера (дословно как в инлайн-секции s_peers).
	local peer_type = "wireguard_" .. sid
	local s_peer = m:section(cbi.NamedSection, peer, peer_type,
		translate("Peer settings"),
		translate("Peer keys and allowed IP addresses."))

	peer_helper.define_peer_options(s_peer, sid, peer_type)

	-- ==================== Применение =================
	-- Образец — commit_handler wireguard-edit.lua БЕЗ синхронизации
	-- firewall-зоны: зона принадлежит интерфейсу, а не пиру, и на этой
	-- странице не редактируется. Семантика применения та же: commit network
	-- (триггерит перезагрузку конфигурации netifd) → при необходимости добор
	-- публичного ключа интерфейса → перезапуск интерфейса (ifup внутри
	-- делает network reload).
	function m.commit_handler(self_map, state)
		-- 1. Сохранение конфигурации сети (commit триггерит перезагрузку
		--    конфигурации netifd через procd-триггер пакета network).
		uci:commit("network")

		-- 2. Если задан приватный ключ, но публичный отсутствует — вычислить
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

		-- 3. Перезапуск интерфейса: ifup внутри выполняет network reload,
		--    down и up уже с новой конфигурацией.
		sys.call("/sbin/ifdown " .. sid)
		if uci:get("network", sid, "disabled") ~= "1" then
			sys.call("/sbin/ifup " .. sid)
		end
	end

	return m
end