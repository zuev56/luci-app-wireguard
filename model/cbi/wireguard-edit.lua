-- Страница правки интерфейса WireGuard (задача 007, шаг 2; задача 012, шаг 3).
-- Данные — штатный UCI /etc/config/network (protocol wireguard).
-- Имя интерфейса передаётся сегментом пути URL (edit/<sid>): action форм CBI
-- (REQUEST_URI) строится из пути и не сохраняет query-строку, поэтому sid
-- в query терялся бы при любом POST (сохранение).
-- Применение: commit_handler сам коммитит network/firewall и перезапускает
-- интерфейс (ifdown + ifup; ifup внутри делает network reload).
-- Задача 012, шаг 3: инлайн-формы пиров заменены табличным списком
-- (Table-секция, образец — главная страница model/cbi/wireguard.lua):
-- колонки Name / Description / Tunnel address / Client routes / State /
-- Download .conf / Deletion + штатная кнопка Edit (extedit); создание пира —
-- на отдельной странице edit/<iface>/newpeer (кнопка «Создать пира» в
-- description секции); удаление — raw-сабмит cbi.rts.network.<peer> из
-- строки таблицы (переиспользует Delete-ветку m.parse); модалка .conf —
-- шаблон wireguard-edit/confmodal.htm, подключается обёрткой
-- wireguard-edit/map.htm (m.template).
-- Задача 015, шаг 3А: UI страницы приведён к эталону LuCI 25.12 (дефекты
-- аудита A3-1/A3-2/A3-3): page-actions — эмулированный эталонный блок
-- .cbi-page-actions в шаблоне map.htm (m.pageaction=false); инлайн-CSS
-- описания карты удалён; «Создать пира» — эталонный блок .cbi-section-create
-- под таблицей; Delete-кнопки строк — эталонные <button> внутри
-- td.cbi-section-actions; мобильный nowrap-фикс — точечный CSS в map.htm.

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

-- Задача 012, шаг 1: общий хелпер определений полей пира (поля, валидаторы
-- ключей, выдача tunnel-адреса). Подключается обычным require: среда cbi.load
-- имеет фолбэк __index на _G, где доступен require (см. комментарии в хелпере).
-- На этой странице используется только wg_key_validator (приватный ключ
-- интерфейса); поля пира и выдача адреса — на странице правки/создания пира.
local peer_helper = require("luci.model.cbi.wireguard-peer")

-- Ветвление edit/<iface>/<peer> (задача 012, шаг 1): хвост URL у leaf-записи
-- (wildcard) попадает в context.requestargs — для edit/wg0/<peer> это
-- { "wg0", "<peer>" }. Если задан второй сегмент — рендерим страницу правки
-- пира моделью wireguard-peer-edit (маршрут cbi-модели — как в плане).
-- Ветвление в контроллере index() невозможно: дерево меню кэшируется
-- (/tmp/luci-indexcache.*.json) и index() выполняется только при построении
-- кэша, а не на каждый запрос; wildcardaction/arcombine тоже не подходят —
-- они не различают 1 и 2 аргумента. Ветвление стоит ДО валидации sid, поэтому
-- в шаге 2 зарезервированное имя «newpeer» (страница создания пира)
-- добавляется в эту же цепочку одним elif без перестройки.
local peer = (type(req_args) == "table" and req_args[2]) or nil
if peer then
	if peer == "newpeer" then
		-- Зарезервированное имя «newpeer» — страница создания пира
		-- (задача 012, шаг 2). ДО делегирования peer-edit: иначе поиск
		-- несуществующего пира «newpeer» дал бы «Peer not found».
		return require("luci.model.cbi.wireguard-peer-new")(sid)
	end
	return require("luci.model.cbi.wireguard-peer-edit")(sid, peer)
end

local m = Map("network", translate("WireGuard interface"))

-- Задача 015, шаг 3А (дефект A3-1): подавить штатные page-actions футера —
-- view/cbi/footer.htm рисует устаревшие <input>-кнопки; эталонный блок
-- LuCI 25.12 (.cbi-page-actions: дропдаун «Сохранить и применить»
-- .important + <button> Save/Reset) эмулируется в шаблоне map.htm
-- (dispatcher.lua: pageaction == false отключает кнопки футера).
-- Семантика не меняется: дропдаун → cbi_submit(this,'cbi.apply') → штатная
-- ветка commit+apply ядра (cbi.lua); Save → submit формы без cbi.apply;
-- Reset → location.href на текущую страницу (тот же механизм, что
-- location.href='<%=REQUEST_URI%>' в footer.htm).
m.pageaction = false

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
	m.message     = translate("Interface not found")
	m.description = translate("WireGuard interface with this name not found. ") ..
		'<a href="' .. dispatcher.build_url("admin", "vpn", "wireguard") .. '">' ..
		translate("Back to the list") .. '</a>'
	return m
end

-- Обёртка штатного шаблона карты (задача 012, шаг 3): view/wireguard-edit/map.htm
-- рендерит cbi/map, добавляет модалку конфигурации пира
-- (view/wireguard-edit/confmodal.htm — CSS и JS кнопки «Download .conf») и
-- эмулированные эталонные page-actions (задача 015, шаг 3А, дефект A3-1).
-- Присваивается ПОСЛЕ раннего возврата: страница ошибки «Interface not found»
-- остаётся на штатном шаблоне cbi/map с pageaction=false — без модалки и без
-- эмулированных кнопок.
m.template = "wireguard-edit/map"

-- Задача 015, шаг 3А (дефект A3-3): инлайн-блок <style> с переопределениями
-- отступов подсказок (наследие задач 010–012) удалён — страница использует
-- эталонные значения cascade.css: .cbi-value-description{margin:.25em 0 0 1.25em}.
-- <br /> из штатного cbi/full_valuefooter.htm (даёт +18 px перед
-- description; в эталоне LuCI 25.12 его нет) скрыт CSS-правилом
-- .cbi-value-field > br{display:none} в шаблоне wireguard-edit/map.htm
-- (задача 016, шаг 2). Мобильный nowrap-фикс
-- (дефект A3-2) — точечный CSS в шаблоне map.htm (класс nowrap проставляется
-- штатным cbi/full_valueheader.htm для password-полей, снять его нельзя —
-- только перенаправить white-space для описания).

-- Тип UCI-секции пира на этой странице (используется списком и обёрткой parse)
local peer_type = "wireguard_" .. sid

local title = translate("WireGuard interface")
local if_desc = uci:get("network", sid, "description")
if if_desc and if_desc ~= "" then
	title = title .. " — " .. if_desc
end
m.title = title

-- ==================== Валидация ключей =================
-- wg_key_valid/wg_key_validator перенесены в общий хелпер
-- model/cbi/wireguard-peer.lua (задача 012, шаг 1): ими пользуются
-- инлайн-поле «Приватный ключ» интерфейса ниже и страница правки пира
-- wireguard-peer-edit.lua. Дублирования определений нет.

-- ==================== Параметры интерфейса =================

local s_if = m:section(NamedSection, sid, "interface",
	translate("Interface settings"),
	translate("Settings of the WireGuard interface itself. The private key may be left empty — a key pair will be generated automatically on the first interface start."))

local o_desc = s_if:option(Value, "description", translate("Description"))
o_desc.placeholder = translate("Example: VPN for laptops")

-- Инверсия Flag (п.5 задачи 010): галочка = интерфейс ВКЛЮЧЁН.
-- Значения enabled/disabled у Флага произвольные строки — совмещаем их со
-- значениями опции UCI «disabled»: enabled="0" (опция отсутствует или "0" —
-- интерфейс включён, галочка стоит), disabled="1" (галочка снята).
-- default="0" — у нового интерфейса галочка стоит по умолчанию. Flag.parse
-- при этом работает штатно: галочка → fvalue == default → remove (опция
-- удаляется из UCI); снятие галочки → write("1") → disabled="1".
-- Условие commit_handler (disabled ~= "1") остаётся валидным и не меняется.
local o_dis = s_if:option(Flag, "disabled", translate("Enable interface"),
	translate("If unchecked, the interface will be disabled."))
o_dis.enabled  = "0"
o_dis.disabled = "1"
o_dis.default  = "0"

local o_port = s_if:option(Value, "listen_port", translate("Listen port"),
	translate("UDP port for accepting connections. Empty value — the port will be assigned automatically on every start."))
o_port.datatype    = "port"
o_port.placeholder = "51820"

local o_priv = s_if:option(Value, "private_key", translate("Private key"),
	translate("Interface private key. Leave the field empty to have the key generated automatically on first start."))
o_priv.password = true
o_priv.datatype = "base64"
o_priv.size     = 60
o_priv.validate = peer_helper.wg_key_validator(nil,
	translate("Invalid interface private key format (expected 44 base64 characters)"))

local o_pub = s_if:option(DummyValue, "public_key", translate("Public key"),
	translate("Public key computed from the private key (view only)."))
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
	return translate("(will be generated on first start)")
end

local o_genkey = s_if:option(DummyValue, "genkey", translate("Key generation"))
o_genkey.rawhtml = true
function o_genkey.cfgvalue(self, section)
	local url = dispatcher.build_url("admin", "vpn", "wireguard", "genkey", sid)
	local msg = translate("Generate a new key pair? Unsaved changes on the page will be lost and the interface will be restarted.")
	return '<a class="btn cbi-button" href="' .. url ..
		'" onclick="return confirm(\'' .. msg .. '\')">' ..
		translate("Generate key pair") .. '</a>'
end

local o_addr = s_if:option(DynamicList, "addresses", translate("Interface IP addresses"),
	translate("Interface addresses in address/prefix format, e.g. 10.0.0.1/24."))
o_addr.datatype = "ipmask"

local o_mtu = s_if:option(Value, "mtu", translate("MTU"),
	translate("Maximum size of a single packet. Empty value — do not change."))
o_mtu.datatype    = "range(0,8940)"
o_mtu.placeholder = translate("empty — no change")

local o_nohost = s_if:option(Flag, "nohostroute", translate("Do not add routes to peers"),
	translate("Disables automatic addition of routes to peer addresses in the system routing table."))

-- Выбор firewall-зоны: в UCI network не пишется (write — no-op),
-- синхронизация списка устройств зон выполняется в commit_handler.
local cur_zone = iface_zone()

local o_zone = s_if:option(ListValue, "fw_zone", translate("Firewall zone"),
	translate("Firewall zone the interface will be added to. Managed only from this page."))
o_zone:value("", translate("(not assigned)"))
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

-- ==================== Пиры (табличный список, задача 012, шаг 3) ==========
-- Инлайн-формы пиров (TypedSection + wireguard-edit/tsection.htm) заменены
-- Table-секцией по образцу списка интерфейсов (model/cbi/wireguard.lua):
-- данные собираются вручную через uci:foreach, каждая колонка — DummyValue;
-- кнопка Edit — штатная (extedit, view/cbi/tblsection.htm рисует её в
-- колонке действий каждой строки); «Создать пира» — эталонный блок
-- .cbi-section-create под таблицей (задача 015, шаг 3А; образец —
-- «Create interface» на главной странице); Delete — raw-сабмит
-- cbi.rts.network.<peer> из колонки Deletion (переиспользует Delete-ветку
-- m.parse ниже); «Download .conf» — rawhtml-кнопка + JS-модалка
-- (view/wireguard-edit/confmodal.htm).

local conf_url = dispatcher.build_url("admin", "vpn", "wireguard", "getconf")
local newpeer_url = dispatcher.build_url("admin", "vpn", "wireguard", "edit", sid, "newpeer")

-- Снапшот данных Table-секции. ВАЖНО: диспетчер после parse перерендеривает
-- ТУ ЖЕ карту (invoke_cbi_action → res:render()), поэтому Delete-ветка
-- m.parse удаляет удалённого пира и из этой таблицы (peers[peer] = nil) —
-- иначе перерендеренный список показывал бы удалённую строку.
local peers = {}
uci:foreach("network", peer_type, function(s)
	-- allowed_ips/client_allowed_ips могут быть списками (uci:foreach
	-- возвращает list-опции таблицами) — для колонки склеиваем в строку
	local ai = s.allowed_ips
	if type(ai) == "table" then
		ai = table.concat(ai, " ")
	end
	local cr = s.client_allowed_ips
	if type(cr) == "table" then
		cr = table.concat(cr, " ")
	end
	peers[s[".name"]] = {
		description        = s.description,
		allowed_ips        = ai,
		client_allowed_ips = cr,
		disabled           = s.disabled
	}
end)

-- Задача 015, шаг 3А: ссылка «Создать пира» из description убрана —
-- вместо неё эталонный блок .cbi-section-create под таблицей (обёртка
-- render секции ниже).
local s_peers = m:section(Table, peers, translate("Peers"),
	translate("Peers of this interface. The \"Edit\" button opens the peer settings; \"Download .conf\" shows the client configuration; \"Delete\" removes the peer."))

-- Кнопка Edit в колонке действий каждой строки → edit/<iface>/<peer>
-- (страница правки пира, делегирование в начале файла). ВАЖНО: build_url
-- включает сегмент sid — иначе URL был бы edit/<peer>, и модель приняла бы
-- имя пира за имя интерфейса («Interface not found»).
s_peers.extedit = dispatcher.build_url("admin", "vpn", "wireguard", "edit", sid) .. "/%s"

-- Кнопка «Создать пира» (задача 015, шаг 3А): эталонный блок
-- .cbi-section-create под таблицей — тот же паттерн, что у списка
-- интерфейсов (model/cbi/wireguard.lua): блок дописывается обёрткой вокруг
-- render секции, сразу за закрывающим </div> секции, внутри .cbi-map
-- (CSS-правила .cbi-section-create классозависимы, от родителя не зависят).
-- URL и метка — те же, что у прежней ссылки в description секции.
-- type="button": страница обёрнута в CBI-форму, <button> без типа
-- отправил бы её; переход — location.href (submit не формирует).
local s_peers_orig_render = s_peers.render
s_peers.render = function(self, ...)
	s_peers_orig_render(self, ...)
	http.write('<div class="cbi-section-create cbi-tblsection-create">' ..
		'<button type="button" class="cbi-button cbi-button-add" title="' ..
		translate("Create peer") .. '" onclick="location.href=\'' ..
		newpeer_url .. '\'">' .. translate("Create peer") .. '</button></div>')
end

-- Сортировка списка пиров (п.8 задачи 010) — только отображение: имя
-- UCI-секции и есть имя пира в колонке Name. Физический порядок секций
-- в UCI не меняется. Table.cfgsections сортирует ключи kspairs (по байтам),
-- поэтому сортировка переопределена по верхнему регистру — как раньше:
-- иначе «WG0_...» (заглавная W) встанет перед «abc_...».
local cfgsections_orig = s_peers.cfgsections
function s_peers.cfgsections(self)
	local sections = cfgsections_orig(self)
	table.sort(sections, function(a, b) return a:upper() < b:upper() end)
	return sections
end

-- Колонки таблицы (порядок — дизайн-раздел plan.md)

local o_name = s_peers:option(DummyValue, "name", translate("Name"))
function o_name.cfgvalue(self, section)
	return section
end

s_peers:option(DummyValue, "description", translate("Description"))

local o_taddr = s_peers:option(DummyValue, "allowed_ips", translate("Tunnel address"))
function o_taddr.cfgvalue(self, section)
	local v = self.map:get(section, "allowed_ips")
	return (v ~= nil and v ~= "") and v or "—"
end

local o_croutes = s_peers:option(DummyValue, "client_allowed_ips", translate("Client routes"))
function o_croutes.cfgvalue(self, section)
	local v = self.map:get(section, "client_allowed_ips")
	return (v ~= nil and v ~= "") and v or "—"
end

local o_state = s_peers:option(DummyValue, "state", translate("State"))
function o_state.cfgvalue(self, section)
	-- netifd учитывает только опцию disabled (enabled игнорируется) —
	-- как в списке интерфейсов (model/cbi/wireguard.lua)
	local d = self.map:get(section, "disabled")
	return (d == "1") and translate("disabled") or translate("enabled")
end

-- Экранирование значения для вставки в HTML-атрибут (имена пиров —
-- [a-zA-Z0-9_]+ и безопасны, но переводы строк и текст confirm содержат
-- кавычки; gsub по & первым — иначе удвоились бы амперсанды)
local function attr_escape(s)
	return tostring(s)
		:gsub("&", "&amp;")
		:gsub("<", "&lt;")
		:gsub(">", "&gt;")
		:gsub('"', "&quot;")
end

-- «Download .conf»: кнопка модального окна (JS в wireguard-edit/confmodal.htm;
-- все надписи — из data-* атрибутов, переводятся шаблоном/моделью из
-- wireguard.ru.po). Dirty-tracking НЕ нужен: список пиров находится вне
-- форм ввода (поля пира — на отдельной странице edit/<iface>/<peer>),
-- .conf всегда соответствует сохранённой конфигурации — кнопка активна
-- всегда (решение зафиксировано в report.3.md).
-- Задача 016, шаг 2 (дефект 3): title обнулён — колонка действий рендерит
-- пустой <th></th>, как в эталонных таблицах LuCI 25.12 и как в
-- wireguard.lua:74; надпись есть на самой кнопке (ниже).
local o_conf = s_peers:option(DummyValue, "conf", "")
o_conf.rawhtml = true
function o_conf.cfgvalue(self, section)
	return '<button type="button" class="btn cbi-button wg-conf-btn"' ..
		' data-peer="' .. section .. '"' ..
		' data-url="' .. conf_url .. '"' ..
		' data-title="' .. attr_escape(translate("Peer configuration")) .. '"' ..
		' data-hint="' .. attr_escape(translate("Scan the QR code with your WireGuard app or download the configuration file")) .. '"' ..
		' data-download="' .. attr_escape(translate("Download .conf")) .. '"' ..
		' data-close="' .. attr_escape(translate("Close")) .. '"' ..
		' data-error="' .. attr_escape(translate("Failed to load the peer configuration")) .. '"' ..
		' data-qr-fail="' .. attr_escape(translate("QR code could not be rendered")) .. '"' ..
		'>' .. translate("Download .conf") .. '</button>'
end

-- «Delete»: raw-сабмит в той же CBI-форме страницы (форму открывает
-- view/cbi/header.htm) — name="cbi.rts.network.<peer>" попадает в POST
-- только при нажатии кнопки, Delete-ветка m.parse ниже удаляет секцию
-- (вариант «переиспользовать существующую ветку» из plan.md; запасной
-- call-маршрут delpeer не понадобился). cbi_state='del-section' — как у
-- штатной кнопки Delete в view/cbi/tblsection.htm; confirm — перед удалением.
-- Задача 015, шаг 3А (дефект A3-1, кнопки действий строк): разметка
-- приведена к эталону LuCI 25.12 — <button> с title внутри
-- <td class="td cbi-section-table-cell nowrap cbi-section-actions"> (тот же
-- паттерн, что у колонки действий в model/cbi/wireguard.lua, и тот же td,
-- что штатно рисует view/cbi/tblsection.htm для кнопки Edit). Заменяет
-- <input type="submit"> и двойную скрытую копию значения (rawhtml-рендер
-- cbi/dvalue.htm). Семантика POST не меняется: скрытый cbi.submit=1
-- (cbi/header.htm) + name кнопки + cbi_state='del-section' через onclick →
-- существующая Delete-ветка m.parse (uci:delete + uci:save, без commit).
-- Задача 016, шаг 2 (дефект 4): title обнулён — пустой <th></th>, как в
-- эталоне; надпись «Удалить» есть на самой кнопке (render ниже).
local o_del = s_peers:option(DummyValue, "del", "")
function o_del:render(section, scope)
	local msg = attr_escape(translatef("Delete peer \"%s\"?", section))
	http.write('<td class="td cbi-section-table-cell nowrap cbi-section-actions"><div>' ..
		'<button type="submit" name="cbi.rts.network.' .. section .. '"' ..
		' title="' .. attr_escape(translate("Delete")) .. '"' ..
		' onclick="if(!confirm(\'' .. msg .. '\')) return false;' ..
		' this.form.cbi_state=\'del-section\'; return true"' ..
		' class="btn cbi-button cbi-button-remove">' ..
		attr_escape(translate("Delete")) .. '</button>' ..
		'</div></td>')
end

-- ==================== Применение =================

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

-- ==================== Структурный submit Delete (п.4 задачи 010; шаг 3) ====
-- В штатном CBI Delete отправляет форму ЦЕЛИКОМ (кнопка — type="submit",
-- плюс скрытое поле cbi.submit=1 из cbi/header.htm), поэтому обычный
-- Map.parse сохранял ВСЕ поля страницы и запускал commit_handler
-- (uci:commit + ifdown/ifup интерфейса). Здесь разбор submit'а
-- перехватывается: структурный submit выполняет только удаление пиров
-- (uci:delete + save) — без сохранения чужих полей, без commit/apply,
-- без перезапуска интерфейса и без синхронизации zone.
-- Все прочие submit'ы (Save, Save & Apply) идут через обычный полный
-- parse → save → commit_handler, как раньше.
-- Задача 012, шаг 3: Add-ветка удалена — создание пира переехало на
-- отдельную страницу edit/<iface>/newpeer (модель wireguard-peer-new,
-- SimpleForm со своим create_handler); кнопка «Создать пира» на этой
-- странице (задача 015, шаг 3А — блок .cbi-section-create под таблицей) —
-- переход по location.href, submit не формирует.

local map_parse_orig = m.parse

function m.parse(self, readinput, ...)
	if self.save and http.formvalue("cbi.submit")
	   and not http.formvalue("cbi.skip") then
		-- Delete: submit-кнопка с name попадает в POST только при нажатии,
		-- поэтому ключи cbi.rts.network.<имя> присутствуют лишь у нажатых
		-- кнопок Delete (в шаге 3 их рисует колонка Deletion таблицы).
		-- Семантика formvaluetable: к префиксу добавляется «.», ключи
		-- возвращаются без префикса (ucode /usr/share/ucode/luci/http.uc).
		-- Ветка работает на чистом HTTP-уровне и не зависит от контекста
		-- рендера секции (проверено харнессом t012-step3-table-test.lua).
		local rts = http.formvaluetable("cbi.rts.network")
		if next(rts) ~= nil then
			local removed = false
			for peer in pairs(rts) do
				-- Удаляем только секции типа пиров этого интерфейса
				local sec = uci:get_all("network", peer)
				if type(sec) == "table" and sec[".type"] == peer_type then
					uci:delete("network", peer)
					-- Убираем пира из снапшота Table-секции: диспетчер
					-- перерендеривает ту же карту, иначе удалённая строка
					-- осталась бы в списке
					peers[peer] = nil
					removed = true
				end
			end
			if removed then
				uci:save("network")
				self.message = translate("Peer deleted")
			end
			self.proceed = true
			return FORM_PROCEED
		end
	end
	return map_parse_orig(self, readinput, ...)
end

return m