-- Задача 012, шаг 2: страница создания пира WireGuard edit/<iface>/newpeer.
-- Загружается делегированием из wireguard-edit.lua (ветвление там же, в
-- начале файла): для пути edit/<iface>/newpeer context.requestargs =
-- { "<iface>", "newpeer" }, wireguard-edit.lua передаёт сюда sid и ранний
-- return отдаёт полученную карту. Имя «newpeer» зарезервировано маршрутом,
-- поэтому и валидация имён (здесь и в Add-ветке wireguard-edit.lua) его
-- отклоняет.
--
-- ВАЖНО (механизм загрузки): модуль подключается обычным require (не через
-- cbi.load), поэтому среды CBI (SimpleForm/SimpleSection/Value/...) в
-- лексическом окружении НЕТ — классы и константы берутся из
-- require("luci.cbi") (module("luci.cbi", package.seeall) экспортирует их в
-- таблицу модуля, включая FORM_VALID), translate/translatef — из
-- require("luci.i18n"). Поля пира — из общего хелпера wireguard-peer.lua
-- (define_peer_options); дублирования нет.
--
-- Архитектура (решение по брифу): ОТДЕЛЬНАЯ модель SimpleForm по образцу
-- wireguard-new.lua (создание интерфейса), а не расширение
-- wireguard-peer-edit.lua: та — Map поверх существующей UCI-секции с
-- commit_handler, тогда как создание — это SimpleForm без секции и с
-- собственной логикой в f.handle (валидация имени, генерация ключей,
-- uci:section, выдача tunnel-адреса, commit + перезапуск + redirect).
-- Логика создания повторяет Add-ветку m.parse wireguard-edit.lua
-- (generateKeyPair → uci:section → ключи → client_allowed_ips=0.0.0.0/0 →
-- assign_tunnel_address → save), применение — по образцу commit_handler
-- wireguard-peer-edit.lua (commit network → добор public_key интерфейса →
-- ifdown/ifup), затем redirect на edit/<iface> (паттерн wireguard-new.lua).
--
-- Модуль возвращает функцию (sid) -> SimpleForm, а не готовую карту: sid
-- вычисляется в wireguard-edit.lua. Запасной вариант (на случай прямой
-- загрузки cbi("wireguard-peer-new")) — чтение requestargs ниже.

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

return function(sid)
	-- Запасное чтение сегмента URL (прямая загрузка модели): имя интерфейса
	-- лежит в context.requestargs[1] (см. controller/wireguard.lua).
	if not sid or sid == "" then
		local args = dispatcher.context.requestargs
		sid = (type(args) == "table" and args[1]) or http.formvalue("sid") or ""
	end

	-- ==================== Интерфейс не найден =================
	-- <iface> обязан существовать и быть WireGuard (proto == "wireguard");
	-- иначе — сообщение БЕЗ формы по образцу ветки «Interface not found» в
	-- wireguard-edit.lua (все msgids — существующие, переведены в wireguard.ru.po).
	if not sid:match("^[a-zA-Z0-9_]+$")
	   or uci:get("network", sid, "proto") ~= "wireguard" then
		local f = cbi.SimpleForm("wireguard-peer-new",
			translate("Interface not found"))
		f.pageaction  = false
		f.message     = translate("Interface not found")
		f.description = translate("WireGuard interface with this name not found. ") ..
			'<a href="' .. dispatcher.build_url("admin", "vpn", "wireguard") .. '">' ..
			translate("Back to the list") .. '</a>'
		return f
	end

	local peer_type = "wireguard_" .. sid

	-- ==================== Форма создания =================
	-- SimpleForm (как wireguard-new.lua): Back-ссылка на edit/<iface> в
	-- description; f.reset выключен (кнопка Reset не нужна); Delete на
	-- странице нет по построению SimpleForm. Поля: имя пира + те же поля
	-- пира, что на странице правки (хелпер define_peer_options — 11 полей
	-- дословно как в инлайн-секции).
	-- Заголовок (задача 015, шаг 4, дефект A5-1): «Новый пир — <iface>» —
	-- короткий (образец: простой h2 эталона LuCI 25.12); из прежнего
	-- «Новый пир — Интерфейс WireGuard: <iface>» убран дублирующий контекст;
	-- имя интерфейса-родителя сохранено (создаваемый пир ещё без имени).
	local f = cbi.SimpleForm("wireguard-peer-new",
		translate("New peer") .. " — " .. sid,
		translate("Peer settings of the WireGuard interface. ") ..
		'<a href="' .. dispatcher.build_url("admin", "vpn", "wireguard", "edit", sid) .. '">' ..
		translate("Back to the interface") .. '</a>')

	f.reset = false

	-- Задача 024: ВКЛЮЧЁННЫЙ режим встраивания формы (embedded). Страница
	-- диспетчеризуется через cbi() (делегирование из wireguard-edit.lua →
	-- invoke_cbi_action), который БЕЗУСЛОВНО включает cbi/header — тот
	-- открывает <form name="cbi"> со скрытыми token и cbi.submit, а
	-- cbi/footer закрывает </form> (расчёт на Map, который сам <form> не
	-- рендерит). SimpleForm с embedded≠true рендерит ЕЩЁ ОДИН <form> +
	-- token + cbi.submit → в HTML получаются ВЛОЖЕННЫЕ формы (невалидный
	-- HTML): браузер отбрасывает тег внутренней формы и склеивает всё в
	-- одну — в сабмит попадают ДВА поля token; серверная formvalue("token")
	-- при дубле не совпадает с токеном сессии, и КАЖДЫЙ сабмит отбивается
	-- 403-страницей csrftoken («маркер безопасности») — создать пира
	-- невозможно. Проверено: curl с дублем token → 403, с одним token →
	-- проходит; воспроизведено браузерным сабмитом (Playwright).
	-- Штатный механизм LuCI для SimpleForm под cbi()-диспетчеризацией —
	-- флаг embedded (класс Form в cbi.lua = SimpleForm c embedded=true):
	-- cbi/simpleform.htm тогда НЕ рендерит собственный <form>/token/
	-- cbi.submit (их даёт внешний header-форма) и НЕ рендерит page-actions
	-- — их шаблон-обёртка рендерит сама (pageaction остаётся false: кнопки
	-- cbi/footer не нужны, подпись «Создать пира» сохраняется). Предупреждение
	-- Lua-моста «Model ... returns SimpleForm but is dispatched via cbi()»
	-- (stderr) остаётся косметическим.
	f.embedded = true

	-- Задача 015, шаг 4 (дефект A5-2): подпись единственной кнопки —
	-- «Создать пира» (msgid «Create peer» уже в каталоге приложения, новых
	-- UI-строк не добавляем) вместо дефолтного «Применить» (Submit) —
	-- аналогично шагу 2 (wireguard-new.lua: «Создать интерфейс»). Возврат к
	-- списку пиров интерфейса — штатная кнопка «Назад к обзору» из
	-- cbi/simpleform.htm (msgid базового LuCI). Страница диспетчеризуется
	-- через cbi() (делегирование из wireguard-edit.lua): диспетчер читает
	-- res.redirect и прокидывает его в scope рендера, поэтому обёртка над
	-- render (как в wireguard-new.lua, где form()-диспетч без scope) здесь
	-- не нужна. Только отображение: обработка формы/handle() не меняется.
	f.submit   = translate("Create peer")
	f.redirect = dispatcher.build_url("admin", "vpn", "wireguard", "edit", sid)

	-- Задача 015, шаг 4 (дефект A5-3): мобильный layout — обёртка-шаблон с
	-- CSS-фиксом nowrap для password-полей хелпера (та же механика, что
	-- A3-2/A4-3). Присваивается ПОСЛЕ раннего возврата «Interface not
	-- found»: страница ошибки остаётся на штатном cbi/simpleform.
	f.template = "wireguard-peer-new/form"

	local s = f:section(cbi.SimpleSection)

	-- Имя нового пира. datatype НЕ задаётся: имя валидируется в handle() с
	-- теми же сообщениями, что в Add-ветке wireguard-edit.lua (включая
	-- зарезервированное имя «newpeer» и проверку дубликата через uci:get_all).
	local o_name = s:option(cbi.Value, "peer_name", translate("New peer"),
		translate("Unique name of the new peer: Latin letters, digits and underscore. The name is used as the UCI section name and in URLs."))

	-- Поля пира — из общего хелпера (дословно как на странице правки).
	local o = peer_helper.define_peer_options(s, sid, peer_type)

	-- На странице создания ключи НЕ обязательны: если оба поля ключей пусты —
	-- генерируется пара (поведение Add-обработчика). define_peer_options
	-- ставит public_key.rmempty=false (обязательное поле на странице правки) —
	-- здесь переопределяем. Кастомный валидатор хелпера смотрит на rmempty в
	-- момент вызова, поэтому переопределение достаточно.
	o.public_key.rmempty = true

	-- Задача 023: автосоздание пары ключей при РЕНДЕРЕ страницы (GET) —
	-- поля public_key/private_key сразу заполнены сгенерированной парой.
	-- Метод ubus luci.wireguard generateKeyPair (rpcd-mod-wireguard)
	-- stateless: UCI/сервисы не трогает. Механика подстановки: cbi/value.htm
	-- отдаёт виджету `self:cfgvalue(section) or self.default`, а SimpleForm.get
	-- на GET возвращает nil (self.data пуст) — в поля попадает default. При
	-- сабмите ключи уходят обратно через форму (ветка handle «заданы оба»);
	-- AbstractValue.write → SimpleForm.set пишет только в self.data — UCI не
	-- засоряется. Сбой ubus → поля остаются пустыми → прежний фолбэк: пара
	-- генерируется в handle() при сабмите (код handle не меняется).
	-- На POST-сабмитах генерацию при построении формы пропускаем (http.formvalue
	-- «cbi.submit» есть в каждом CBI-сабмите): при повторном рендере после
	-- FORM_INVALID поля показывают введённые значения (cfgvalue → formvalue),
	-- новый default там не нужен, а тесты «ноль ubus-вызовов при отклонениях»
	-- (t012-step2, H1–H9) остаются в силе.
	if not http.formvalue("cbi.submit") then
		local rv = util.ubus("luci.wireguard", "generateKeyPair", {})
		if type(rv) == "table" and type(rv.keys) == "table"
		   and rv.keys.pub and rv.keys.priv then
			o.public_key.default = rv.keys.pub
			o.private_key.default = rv.keys.priv
		end
	end

	-- ==================== Обработка отправки =================
	function f.handle(self, state, data)
		if state ~= cbi.FORM_VALID then
			return true
		end

		-- ===== Имя пира (те же проверки, что в Add-ветке) =====
		-- Снимаем случайные пробелы по краям: на мобильных клавиатурах в
		-- имени часто остаётся скрытый пробел (автокомплит/автозамена,
		-- случайное нажатие), из-за чего корректное на вид имя (буквы,
		-- цифры, подчёркивания) отвергалось с «Invalid peer name».
		-- Проверка ^[a-zA-Z0-9_]+$ остаётся — защита от некорректных имён.
		local name = data.peer_name
		if name then
			name = name:gsub("^%s+", ""):gsub("%s+$", "")
		end
		if not name or name == "" or not name:match("^[a-zA-Z0-9_]+$") then
			self.errmessage = translate("Invalid peer name: only Latin letters, digits and underscore")
			return true
		end
		if name == "newpeer" then
			-- Зарезервированное имя: на него смаршрутизирована страница
			-- создания, пир с таким именем сделал бы маршрут неоднозначным.
			self.errmessage = translatef("The peer name %s is reserved", name)
			return true
		end
		if uci:get_all("network", name) then
			self.errmessage = translatef("Peer with name %s already exists", name)
			return true
		end

		-- ===== Ключи =====
		-- Оба поля пусты — генерируем пару (как Add-обработчик); задан
		-- приватный — вычисляем публичный (метод добора из commit_handler
		-- wireguard-peer-edit.lua); задан только публичный — приватный
		-- отсутствует, пару достроить нечем, отклоняем; заданы оба — берём
		-- из формы (валидность
		-- формата уже проверена CBI-валидаторами хелпера на этапе parse).
		local pub  = data.public_key
		local priv = data.private_key
		if (not pub or pub == "") and (not priv or priv == "") then
			local rv = util.ubus("luci.wireguard", "generateKeyPair", {})
			if type(rv) ~= "table" or type(rv.keys) ~= "table"
			   or not rv.keys.priv or not rv.keys.pub then
				self.errmessage = translate("Failed to generate key pair")
				return true
			end
			pub, priv = rv.keys.pub, rv.keys.priv
		elseif (not priv or priv == "") then
			self.errmessage = translate("Private key is required when the public key is specified")
			return true
		elseif (not pub or pub == "") then
			local rv = util.ubus("luci.wireguard",
				"getPublicAndPrivateKeyFromPrivate", { privkey = priv })
			if type(rv) ~= "table" or type(rv.keys) ~= "table" or not rv.keys.pub then
				self.errmessage = translate("Failed to create peer")
				return true
			end
			pub = rv.keys.pub
		end

		-- ===== Создание секции (дословно Add-ветка wireguard-edit.lua) =====
		local sname, serr = uci:section("network", peer_type, name)
		if not sname then
			self.errmessage = translate("Failed to create peer") ..
				(serr and (": " .. serr) or "")
			return true
		end
		uci:set("network", name, "public_key", pub)
		uci:set("network", name, "private_key", priv)

		-- Клиентские маршруты: значение из формы (поле с дефолтом 0.0.0.0/0
		-- через cfgvalue-override хелпера); если пусто — дефолт как в Add.
		local cai = data.client_allowed_ips
		if type(cai) == "table" and #cai > 0 then
			uci:set("network", name, "client_allowed_ips", cai)
		else
			uci:set("network", name, "client_allowed_ips", "0.0.0.0/0")
		end

		-- Адрес в туннеле выдаётся один раз при создании (вариант 1 задачи
		-- 011): allowed_ips на форме readonly и у нового пира не задан.
		local addr, aerr = peer_helper.assign_tunnel_address(sid, peer_type)
		if not addr then
			-- не оставляем незавершённую секцию: удаляем созданную
			uci:delete("network", name)
			uci:save("network")
			self.errmessage = aerr
			return true
		end
		uci:set("network", name, "allowed_ips", addr)

		-- ===== Остальные поля формы =====
		if data.preshared_key and data.preshared_key ~= "" then
			uci:set("network", name, "preshared_key", data.preshared_key)
		end
		if data.endpoint_host and data.endpoint_host ~= "" then
			uci:set("network", name, "endpoint_host", data.endpoint_host)
		end
		if data.endpoint_port and data.endpoint_port ~= "" then
			uci:set("network", name, "endpoint_port", data.endpoint_port)
		end
		if data.persistent_keepalive and data.persistent_keepalive ~= "" then
			uci:set("network", name, "persistent_keepalive", data.persistent_keepalive)
		end
		if data.route_allowed_ips and data.route_allowed_ips ~= "" then
			uci:set("network", name, "route_allowed_ips", data.route_allowed_ips)
		end
		-- Инверсия Flag (п.6 задачи 010): «0» = галочка «Enable peer» стоит
		-- (пир включён — ничего не пишем), «1»/nil-иное = пир выключен.
		if data.disabled and data.disabled ~= "0" then
			uci:set("network", name, "disabled", data.disabled)
		end
		if data.description and data.description ~= "" then
			uci:set("network", name, "description", data.description)
		end

		uci:save("network")

		-- ===== Применение (образец — commit_handler wireguard-peer-edit.lua) =====
		-- 1. commit network (триггерит перезагрузку конфигурации netifd
		--    через procd-триггер пакета network).
		uci:commit("network")

		-- 2. Если у интерфейса задан приватный ключ, но публичный отсутствует
		--    — вычислить и дописать его.
		local ifpriv = uci:get("network", sid, "private_key")
		local ifpub  = uci:get("network", sid, "public_key")
		if ifpriv and ifpriv ~= "" and (not ifpub or ifpub == "") then
			local rv = util.ubus("luci.wireguard",
				"getPublicAndPrivateKeyFromPrivate", { privkey = ifpriv })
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

		-- 4. Редирект на страницу интерфейса edit/<iface> (бриф шага 2; в
		--    plan.md указан редирект на edit/<iface>/<peer> — расхождение
		--    зафиксировано в report.2.md).
		http.redirect(dispatcher.build_url("admin", "vpn", "wireguard", "edit", sid))
		return false
	end

	return f
end