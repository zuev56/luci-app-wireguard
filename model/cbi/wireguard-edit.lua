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

-- Задача 012, шаг 1: общий хелпер определений полей пира (поля, валидаторы
-- ключей, выдача tunnel-адреса). Подключается обычным require: среда cbi.load
-- имеет фолбэк __index на _G, где доступен require (см. комментарии в хелпере).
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

-- Точечный CSS страницы (п.7 и подгонка пп.2/3 задачи 010). Рендерится
-- как сырой HTML в .cbi-map-descr (view/cbi/map.htm); scope — #cbi-network
-- (id карты в cbi/map.htm), поэтому правки действуют только на этой странице.
--   * <br /> перед подсказкой (выводит cbi/full_valuefooter.htm) убирается,
--     верхний отступ подсказки обнуляется — подсказки под чекбоксами
--     остаются вплотную к полям;
--   * подсказки текстовых/парольных полей и комбобоксов (select): margin-top
--     4px — небольшой зазор, чтобы подсказка не прилипала к полю;
--   * подсказка интерфейсного «Публичный ключ» (DummyValue — значение
--     рисуется как простой текст, видимого поля нет): тот же зазор 4px;
--   * .wg-peer-del — блок кнопки Delete внизу блока пира (после его полей),
--     выровнен по левому краю колонки полей: начало кнопки Delete по X
--     совпадает с текстбоксом (padding-left 200px = заголовок темы 180px +
--     margin-left поля 20px); при device-width ≤ 600px (мобильная раскладка —
--     блок max-device-width: 600px в mobile.css) поля на всю ширину, отступ
--     снимается — кнопка у левого края;
--   * .wg-create-sep / .wg-create-field — отделительная линия и выравнивание
--     блока создания пира в правой колонке (п.2); поле ввода «New peer»
--     не растягивается (flex:0 0 auto), а сохраняет ширину темы 210px — как
--     остальные текстовые контролы (правило input{width:210px} в cascade.css);
--     flex-wrap:wrap — на узких экранах (mobile.css задаёт полю width:100%)
--     кнопка Add переносится на следующую строку, без горизонтального
--     переполнения страницы;
--   * .wg-peer-actions — блок кнопки «Download .conf» (задача 011, шаг 3)
--     ПЕРЕД блоком Delete: та же выравнивающая колонка, что и у Delete
--     (padding-left 200px, мобильное снятие отступа); display:flex + gap —
--     на случай нескольких кнопок в блоке в будущем;
--   * .wg-conf-* — модальное окно конфигурации пира (задача 011, шаг 3):
--     оверлей position:fixed поверх страницы (z-index выше штатных модальных
--     окон LuCI), карточка с фоном/текстом темы (var(--background-color-high)/
--     var(--text-color) с фолбэками), QR на белом подкладе (контраст для
--     сканера), кнопки — штатные классы темы .btn .cbi-button. Селекторы НЕ
--     под #cbi-network: окно докладывается в body скриптом шаблона.
m.description = [[
<style>
#cbi-network .cbi-value-field > br{display:none}
#cbi-network .cbi-value-description{margin-top:0}
#cbi-network .cbi-value-field:has(input[type="text"]) .cbi-value-description,
#cbi-network .cbi-value-field:has(input[type="password"]) .cbi-value-description,
#cbi-network .cbi-value-field:has(select) .cbi-value-description{margin-top:4px}
#cbi-network .cbi-value[id$="-public_key"] .cbi-value-description{margin-top:4px}
#cbi-network .wg-peer-del{text-align:left;margin-top:8px;padding-left:200px}
@media screen and (max-device-width: 600px){#cbi-network .wg-peer-del{padding-left:0}}
#cbi-network .wg-peer-actions{display:flex;align-items:center;gap:10px;margin-top:8px;padding-left:200px}
@media screen and (max-device-width: 600px){#cbi-network .wg-peer-actions{padding-left:0}}
.wg-conf-modal-overlay{position:fixed;top:0;right:0;bottom:0;left:0;background:rgba(0,0,0,.55);display:flex;align-items:center;justify-content:center;z-index:10001}
.wg-conf-modal{background:var(--background-color-high,#fff);color:var(--text-color,#000);border-radius:8px;padding:16px 20px;max-width:92vw;box-shadow:0 4px 24px rgba(0,0,0,.4)}
.wg-conf-modal h3{margin:0 0 12px}
.wg-conf-qr{background:#fff;padding:10px;text-align:center;border-radius:4px}
.wg-conf-qr svg{width:100%;max-width:320px;height:auto}
.wg-conf-hint{margin:12px 0}
.wg-conf-actions{display:flex;justify-content:flex-end;gap:10px}
#cbi-network .wg-create-sep{border-top:1px solid var(--border-color-low);margin-top:4px;padding-top:12px}
#cbi-network .wg-create-field{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
#cbi-network .wg-create-field input[type="text"]{flex:0 0 auto}
#cbi-network .cbi-value.nowrap{white-space:normal}
</style>
]]

-- Тип UCI-секции пира на этой странице (используется формой и обёрткой parse)
local peer_type = "wireguard_" .. sid

local title = translate("WireGuard interface")
local if_desc = uci:get("network", sid, "description")
if if_desc and if_desc ~= "" then
	title = title .. " — " .. if_desc
end
m.title = title

-- ==================== Валидация ключей =================
-- wg_key_valid/wg_key_validator перенесены в общий хелпер
-- model/cbi/wireguard-peer.lua (задача 012, шаг 1): ими пользуются и
-- инлайн-форма ниже (приватный ключ интерфейса), и страница правки пира
-- wireguard-peer-edit.lua. Дублирования определений нет.

-- ==================== Параметры интерфейса ====================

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

-- ==================== Пиры ====================

local s_peers = m:section(TypedSection, peer_type,
	translate("Peers"),
	translate("Peer keys and allowed IP addresses. For each peer specify its public key and the IP addresses it will be able to reach through the tunnel."))
s_peers.addremove = true
-- Шаблон секции пиров (задача 010, шаг 3): вёрстка блока Delete внизу пира
-- и блока создания — в work/root/usr/lib/lua/luci/view/wireguard-edit/tsection.htm
-- (копия cbi/tsection.htm с правками пп.2/3; имена полей Add/Delete
-- сохранены — их использует обёртка m.parse ниже).
s_peers.template = "wireguard-edit/tsection"

-- Сортировка списка пиров (п.8 задачи 010) — только отображение: имя
-- UCI-секции и есть заголовок пира на странице (section:upper() в
-- cbi/tsection.htm). Физический порядок секций в UCI не меняется.
local cfgsections_orig = s_peers.cfgsections
function s_peers.cfgsections(self)
	local sections = cfgsections_orig(self)
	-- Без учёта регистра: заголовок пира на странице — section:upper()
	-- (шаблон cbi/tsection.htm), поэтому и сортировать надо по верхнему
	-- регистру, иначе «WG0_...» (заглавная W) встанет перед «abc_...».
	table.sort(sections, function(a, b) return a:upper() < b:upper() end)
	return sections
end

-- Поля пира определяются общим хелпером define_peer_options (задача 012,
-- шаг 1, model/cbi/wireguard-peer.lua) — те же определения, что и на
-- странице правки пира wireguard-peer-edit.lua; дублирования кода нет.
-- Порядок полей и их свойства (datatype, валидаторы, дефолты, readonly,
-- инверсия Flag «disabled») — дословно как в хелпере.
peer_helper.define_peer_options(s_peers, sid, peer_type)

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

-- ==================== Структурные submit'ы Add/Delete (п.4 задачи 010) ====
-- В штатном CBI и Add, и Delete отправляют форму ЦЕЛИКОМ (кнопки —
-- type="submit", плюс скрытое поле cbi.submit=1 из cbi/header.htm), поэтому
-- обычный Map.parse сохранял ВСЕ поля страницы и запускал commit_handler
-- (uci:commit + ifdown/ifup интерфейса). Здесь разбор submit'а
-- перехватывается: структурный submit выполняет только само действие над
-- списком пиров (uci add/delete + save) — без сохранения чужих полей, без
-- commit/apply, без перезапуска интерфейса и без синхронизации zone.
-- Все прочие submit'ы (Save, Save & Apply) идут через обычный полный
-- parse → save → commit_handler, как раньше.

-- Выдача адреса туннеля (assign_tunnel_address) перенесена в общий хелпер
-- model/cbi/wireguard-peer.lua (задача 012, шаг 1) — вызывается ниже в
-- обработчике Add: peer_helper.assign_tunnel_address(sid, peer_type).

local map_parse_orig = m.parse

function m.parse(self, readinput, ...)
	if self.save and http.formvalue("cbi.submit")
	   and not http.formvalue("cbi.skip") then
		-- Delete: submit-кнопка с name попадает в POST только при нажатии,
		-- поэтому ключи cbi.rts.network.<имя> присутствуют лишь у нажатых
		-- кнопок Delete. Семантика formvaluetable: к префиксу добавляется
		-- «.», ключи возвращаются без префикса (ucode
		-- /usr/share/ucode/luci/http.uc).
		local rts = http.formvaluetable("cbi.rts.network")
		if next(rts) ~= nil then
			local removed = false
			for peer in pairs(rts) do
				-- Удаляем только секции типа пиров этого интерфейса
				local sec = uci:get_all("network", peer)
				if type(sec) == "table" and sec[".type"] == peer_type then
					uci:delete("network", peer)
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

		-- Add: текстовое поле имени cbi.cts.network.<тип>. (с кончающей
		-- точкой) присутствует в каждом POST; непустое значение = введено
		-- имя и нажата кнопка Add.
		local name = http.formvaluetable("cbi.cts.network." .. peer_type)[""]
		if name and name ~= "" then
			if not name:match("^[a-zA-Z0-9_]+$") then
				self.message = translate("Invalid peer name: only Latin letters, digits and underscore")
				return FORM_INVALID
			end
			if name == "newpeer" then
				-- Зарезервированное имя (задача 012, шаг 2): на edit/<iface>/newpeer
				-- смаршрутизирована страница создания пира.
				self.message = translatef("The peer name %s is reserved", name)
				return FORM_INVALID
			end
			if uci:get_all("network", name) then
				self.message = translatef("Peer with name %s already exists", name)
				return FORM_INVALID
			end
			local rv = util.ubus("luci.wireguard", "generateKeyPair", {})
			if type(rv) ~= "table" or type(rv.keys) ~= "table"
			   or not rv.keys.priv or not rv.keys.pub then
				self.message = translate("Failed to generate key pair")
				return FORM_INVALID
			end
			local sname, serr = uci:section("network", peer_type, name)
			if not sname then
				self.message = translate("Failed to create peer") ..
					(serr and (": " .. serr) or "")
				return FORM_INVALID
			end
			uci:set("network", name, "public_key", rv.keys.pub)
			uci:set("network", name, "private_key", rv.keys.priv)
			-- Клиентские маршруты по умолчанию (задача 011): 0.0.0.0/0
			uci:set("network", name, "client_allowed_ips", "0.0.0.0/0")
			-- Адрес в туннеле выдаётся один раз при создании (вариант 1):
			-- только если allowed_ips ещё не задан
			if not uci:get("network", name, "allowed_ips") then
				local addr, aerr = peer_helper.assign_tunnel_address(sid, peer_type)
				if not addr then
					-- не оставляем полуфабрикат: удаляем созданную секцию
					uci:delete("network", name)
					uci:save("network")
					self.message = aerr
					return FORM_INVALID
				end
				uci:set("network", name, "allowed_ips", addr)
			end
			uci:save("network")
			self.message = translate("Peer added, key pair generated")
			self.proceed = true
			return FORM_PROCEED
		end
	end
	return map_parse_orig(self, readinput, ...)
end

return m