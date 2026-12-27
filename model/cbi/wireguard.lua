-- Список интерфейсов WireGuard (задача 007, шаг 2).
-- Только отображение: создание — на странице new, правка — edit/<sid>,
-- удаление — del/<sid>. Имя интерфейса передаётся сегментом пути, а не
-- query-параметром: action форм CBI (REQUEST_URI) не сохраняет query-строку.

local uci        = require("luci.model.uci").cursor()
local dispatcher = require("luci.dispatcher")
local http       = require("luci.http")

local new_url = dispatcher.build_url("admin", "vpn", "wireguard", "new")

-- Задача 015, шаг 2 (дефект A1-1): кнопка создания интерфейса убрана из
-- описания карты; штатный блок .cbi-section-create добавляется под таблицей
-- (см. обёртку s.render ниже).
local m = Map("network", translate("WireGuard"), translate("WireGuard interfaces. "))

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

local s = m:section(Table, ifaces, translate("WireGuard interfaces"),
	translate("The \"Edit\" button opens the interface settings; \"Delete\" removes the interface and its peers."))

local o_name = s:option(DummyValue, "name", translate("Name"))
function o_name.cfgvalue(self, section)
	return section
end

s:option(DummyValue, "description", translate("Description"))
s:option(DummyValue, "listen_port", translate("Port"))

local o_addr = s:option(DummyValue, "addresses", translate("Addresses"))
function o_addr.cfgvalue(self, section)
	local v = self.map:get(section, "addresses")
	return (v ~= nil and v ~= "") and v or "—"
end

local o_state = s:option(DummyValue, "state", translate("State"))
function o_state.cfgvalue(self, section)
	-- netifd учитывает только опцию disabled (enabled игнорируется)
	local d = self.map:get(section, "disabled")
	return (d == "1") and translate("disabled") or translate("enabled")
end

-- Колонка действий строки (задача 015, шаг 2, дефекты A1-2/A1-3): кнопки
-- «Изменить» и «Удалить» в эталонной разметке LuCI 25.12 — <button> с
-- title внутри <td class="... cbi-section-actions">. Штатный конвейер
-- рендерит кнопку правки через s.extedit жёстко как <input>, а нативная
-- колонка действий появляется только при sortable/extedit/addremove
-- (addremove добавил бы в каждую строку remove-сабмит — недопустимо:
-- удаление идёт через GET del/<sid>), поэтому колонка рендерится
-- собственным render опции в эталонном виде: пустой заголовок + <div>
-- с кнопками внутри td с классом cbi-section-actions (от этого класса
-- зависят стили ячеек действий, в т.ч. мобильная раскладка).
-- type="button" обязателен: страница списка обёрнута в CBI-форму
-- (<form name="cbi">), и <button> без типа отправил бы её (POST запрещён).
-- Кавычки в сообщении confirm экранируются как &quot; (в сообщении есть
-- " вокруг имени интерфейса — без экранирования ломается onclick-атрибут).
local o_actions = s:option(DummyValue, "actions", "")
function o_actions:render(section, scope)
	local edit_url = dispatcher.build_url("admin", "vpn", "wireguard", "edit", section)
	local del_url  = dispatcher.build_url("admin", "vpn", "wireguard", "del", section)
	local msg = (translatef("Delete interface \"%s\" and all its peers?", section))
		:gsub('"', "&quot;")
	http.write('<td class="td cbi-section-table-cell nowrap cbi-section-actions"><div>' ..
		'<button type="button" title="' .. translate("Edit") ..
		'" class="btn cbi-button cbi-button-edit" onclick="location.href=\'' ..
		edit_url .. '\'">' .. translate("Edit") .. '</button> ' ..
		'<button type="button" title="' .. translate("Delete") ..
		'" class="btn cbi-button cbi-button-remove" onclick="if(confirm(\'' ..
		msg .. '\')) location.href=\'' .. del_url .. '\'">' ..
		translate("Delete") .. '</button>' ..
		'</div></td>')
end

-- Кнопка создания под таблицей (задача 015, шаг 2, дефект A1-1): штатный
-- блок .cbi-section-create.cbi-tblsection-create. Шаблон cbi/tblsection.htm
-- рендерит его только при addremove=true, но addremove добавил бы в каждую
-- строку remove-сабмит (недопустимо: удаление идёт через GET del/<sid>),
-- поэтому блок дописывается обёрткой вокруг render секции — сразу за
-- </div> секции, внутри .cbi-map. CSS-правила .cbi-section-create
-- классозависимы и от родителя не зависят. URL тот же, что у прежней
-- ссылки в описании карты.
local orig_render = s.render
s.render = function(self, ...)
	orig_render(self, ...)
	http.write('<div class="cbi-section-create cbi-tblsection-create">' ..
		'<button type="button" class="cbi-button cbi-button-add" title="' ..
		translate("Create interface") .. '" onclick="location.href=\'' ..
		new_url .. '\'">' .. translate("Create interface") .. '</button></div>')
end

return m
