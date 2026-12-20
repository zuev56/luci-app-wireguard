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

-- Точечный CSS страницы (п.7 и подгонка пп.2/3 задачи 010). Рендерится
-- как сырой HTML в .cbi-map-descr (view/cbi/map.htm); scope — #cbi-network
-- (id карты в cbi/map.htm), поэтому правки действуют только на этой странице.
--   * <br /> перед подсказкой (выводит cbi/full_valuefooter.htm) убирается,
--     верхний отступ подсказки обнуляется — подсказки везде вплотную
--     к полям, единообразно для всех полей страницы;
--   * .wg-peer-head — голова пира: имя и кнопка Delete на одной линии (п.3);
--   * .wg-create-sep / .wg-create-field — отделительная линия и выравнивание
--     блока создания пира в правой колонке (п.2).
m.description = [[
<style>
#cbi-network .cbi-value-field > br{display:none}
#cbi-network .cbi-value-description{margin-top:0}
#cbi-network .wg-peer-head{display:flex;align-items:center;justify-content:space-between;gap:10px}
#cbi-network .wg-create-sep{border-top:1px solid var(--border-color-low);margin-top:4px;padding-top:12px}
#cbi-network .wg-create-field{display:flex;align-items:center;gap:10px}
#cbi-network .wg-create-field input[type="text"]{flex:1 1 auto;min-width:120px}
#cbi-network .cbi-value.nowrap{white-space:normal}
</style>
]]

-- Тип UCI-секции пира на этой странице (используется формой и обёрткой parse)
local peer_type = "wireguard_" .. sid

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

-- Инверсия Flag (п.5 задачи 010): галочка = интерфейс ВКЛЮЧЁН.
-- Значения enabled/disabled у Флага произвольные строки — совмещаем их со
-- значениями опции UCI «disabled»: enabled="0" (опция отсутствует или "0" —
-- интерфейс включён, галочка стоит), disabled="1" (галочка снята).
-- default="0" — у нового интерфейса галочка стоит по умолчанию. Flag.parse
-- при этом работает штатно: галочка → fvalue == default → remove (опция
-- удаляется из UCI); снятие галочки → write("1") → disabled="1".
-- Условие commit_handler (disabled ~= "1") остаётся валидным и не меняется.
local o_dis = s_if:option(Flag, "disabled", translate("Включить интерфейс"),
	translate("Если галочка снята, интерфейс будет выключен."))
o_dis.enabled  = "0"
o_dis.disabled = "1"
o_dis.default  = "0"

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

local s_peers = m:section(TypedSection, peer_type,
	translate("Пиры"),
	translate("Ключи пиров и разрешённые IP-адреса. Для каждого пира укажите его публичный ключ и IP-адреса, которые он сможет достигать через туннель."))
s_peers.addremove = true
-- Шаблон секции пиров (задача 010, шаг 3): вёрстка головы пира и блока
-- создания — в work/root/usr/lib/lua/luci/view/wireguard-edit/tsection.htm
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

local o_pkey = s_peers:option(Value, "public_key", translate("Публичный ключ"),
	translate("Публичный ключ пира (обязательное поле)."))
o_pkey.datatype    = "base64"
o_pkey.rmempty     = false
o_pkey.size        = 60

-- Приватный ключ пира (пп.1/3 задачи 010): masked-поле (password), значение
-- берётся из UCI, поле редактируемо (можно заменить ключ вручную). При
-- создании пира через блок Add пара ключей генерируется автоматически —
-- см. обёртку m.parse ниже.
local o_ppriv = s_peers:option(Value, "private_key", translate("Приватный ключ"),
	translate("Приватный ключ пира (для настройки клиентского устройства)."))
o_ppriv.password = true
o_ppriv.datatype = "base64"
o_ppriv.size     = 60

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

-- Инверсия Flag (п.6 задачи 010): галочка = пир ВКЛЮЧЁН (см. o_dis выше).
-- Семантика опции UCI не меняется — только соответствие галочки в форме.
local o_pdis = s_peers:option(Flag, "disabled", translate("Включить пира"))
o_pdis.enabled  = "0"
o_pdis.disabled = "1"
o_pdis.default  = "0"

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
				self.message = translate("Пир удалён")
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
				self.message = translate("Недопустимое имя пира: только латинские буквы, цифры и подчёркивание")
				return FORM_INVALID
			end
			if uci:get_all("network", name) then
				self.message = translatef("Пир с именем %s уже существует", name)
				return FORM_INVALID
			end
			local rv = util.ubus("luci.wireguard", "generateKeyPair", {})
			if type(rv) ~= "table" or type(rv.keys) ~= "table"
			   or not rv.keys.priv or not rv.keys.pub then
				self.message = translate("Не удалось сгенерировать пару ключей")
				return FORM_INVALID
			end
			local sname, serr = uci:section("network", peer_type, name)
			if not sname then
				self.message = translate("Не удалось создать пира") ..
					(serr and (": " .. serr) or "")
				return FORM_INVALID
			end
			uci:set("network", name, "public_key", rv.keys.pub)
			uci:set("network", name, "private_key", rv.keys.priv)
			uci:save("network")
			self.message = translate("Пир добавлен, пара ключей сгенерирована")
			self.proceed = true
			return FORM_PROCEED
		end
	end
	return map_parse_orig(self, readinput, ...)
end

return m