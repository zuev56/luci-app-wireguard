-- Тест шага 3 задачи 011: кнопка «Download .conf», data-* атрибуты строк,
-- inline-JS и CSS модального окна в рендере страницы правки WireGuard.
-- Запуск на роутере: lua /tmp/step3-conf-btn-test.lua
--
-- Безопасность:
--   * HTML-вывод НЕ печатается — только результаты проверок (счётчики);
--   * реальные ключи не фигурируют в рендере шаблона секции пиров;
--   * рендер ничего не записывает: commit/save/sys.call — под заглушками;
--   * в конце дельта ubus-сессии откатывается и удаляется.
-- Структура повторяет tests/step3-render-test.lua задачи 010 (та же
-- подстановка HTTP-окружения и те же заглушки).

local fails, passes = 0, 0
local function check(name, cond, extra)
	if cond then
		passes = passes + 1
		print("PASS: " .. name)
	else
		fails = fails + 1
		print("FAIL: " .. name .. (extra and (" — " .. tostring(extra)) or ""))
	end
end

-- ===== Подстановка HTTP-окружения (та же, что в step2-test.lua) =====
local posts = {}

_G.L = _G.L or {}
_G.L.http = {
	formvalue = function(self, name) return posts[name] end,
	formvaluetable = function(self, prefix)
		local t = {}
		prefix = (prefix or "") .. "."
		for k, v in pairs(posts) do
			if k:sub(1, #prefix) == prefix then
				t[k:sub(#prefix + 1)] = tostring(v)
			end
		end
		return t
	end,
	getenv = function(self, name) return nil end,
	content = function(self) return "" end,
	prepare_content = function(self, mime) end,
	write = function(self, s) end,
	status = function(self, c, m) end,
	redirect = function(self, u) end,
	close = function(self) end,
	setfilehandler = function(self, cb) end
}
_G.L.ctx = {
	request_path = { "admin", "vpn", "wireguard", "edit", "wg0" },
	request_args = { "wg0" }
}
_G.L.dispatcher = {
	build_url = function(...)
		local t, s = { ... }, "/cgi-bin/luci"
		for _, x in ipairs(t) do s = s .. "/" .. x end
		return s
	end,
	is_authenticated = function() return nil end
}
package.loaded["luci.dispatcher"] = {
	context = {
		request = { "admin", "vpn", "wireguard", "edit", "wg0" },
		requestargs = { "wg0" },
		request_path = { "admin", "vpn", "wireguard", "edit", "wg0" },
		path = "admin/vpn/wireguard/edit/wg0"
	},
	build_url = _G.L.dispatcher.build_url,
	is_authenticated = _G.L.dispatcher.is_authenticated,
	node = function() return {} end
}
_G.L.config = { main = { resourcebase = "/luci-static" } }
_G.L.media = "bootstrap"

-- Захват вывода шаблонов: скомпилированный шаблон вызывает глобальную
-- write(); окружение шаблона резолвит её как _G[key] or L[key] (template.lua).
local out = {}
_G.write = function(s) out[#out + 1] = tostring(s) end

-- ===== Записывающие заглушки (рендер не должен ничего записывать) =====
local ucimod = require("luci.model.uci")
local commits, saves = {}, {}
ucimod.commit = function(self, config)
	commits[#commits + 1] = tostring(config)
	return true
end
ucimod.save = function(self, config)
	saves[#saves + 1] = tostring(config)
	return true
end
local sysmod = require("luci.sys")
local syscalls = {}
sysmod.call = function(...)
	syscalls[#syscalls + 1] = table.concat({ ... }, " ")
	return 0
end

-- ===== Загрузка модели =====
local cbi = require "luci.cbi"
local ok, maps = pcall(cbi.load, "wireguard-edit")
if not ok then
	print("FATAL: не удалось загрузить модель: " .. tostring(maps))
	os.execute("rm -f /tmp/.uci/network /tmp/.uci/firewall")
	os.exit(2)
end

local m = maps[1]
assert(m, "модель не вернула карту")

local md5_before = io.popen("md5sum /etc/config/network 2>/dev/null"):read("*l")
md5_before = md5_before and md5_before:match("^(%w+)") or "?"

local s_peers
for _, sec in ipairs(m.children) do
	if sec.sectiontype == "wireguard_wg0" then s_peers = sec end
end
assert(s_peers, "секция пиров не найдена")

-- ===== Рендер страницы =====
local rendered, rerr = pcall(function()
	m:render({ readable = true, writable = true, firstmap = true, messages = {} })
end)
check("рендер страницы без ошибок", rendered, rerr)
if not rendered then
	os.execute("rm -f /tmp/.uci/network /tmp/.uci/firewall")
	print(string.format("\nИТОГ: %d pass, %d fail", passes, fails))
	os.exit(2)
end

local html = table.concat(out)

local function count(sub)
	local n, pos = 0, 1
	while true do
		local s, e = html:find(sub, pos, true)
		if not s then return n end
		n = n + 1
		pos = e + 1
	end
end

local raw_names = s_peers:cfgsections()
check("секций пиров > 0", #raw_names > 0, #raw_names)

-- ===== П.1: блок и кнопка «Download .conf» =====
check("блок wg-peer-actions — по одному на пира",
	count('<div class="wg-peer-actions">') == #raw_names,
	string.format("%d / %d", count('<div class="wg-peer-actions">'), #raw_names))
check("кнопка wg-conf-btn type=button — по одной на пира",
	count('class="btn cbi-button wg-conf-btn"') == #raw_names,
	count('class="btn cbi-button wg-conf-btn"'))
check("кнопка не submit (не ломает отправку формы)",
	count('type="button" class="btn cbi-button wg-conf-btn"') == #raw_names,
	count('type="button" class="btn cbi-button wg-conf-btn"'))

-- data-peer = имя секции каждого пира
local dp_ok = true
for _, name in ipairs(raw_names) do
	if count('data-peer="' .. name .. '"') ~= 1 then dp_ok = false end
end
check("data-peer — ровно по одному на каждого пира", dp_ok)

-- data-url — адрес контроллера getconf
local expected_url = "/cgi-bin/luci/admin/vpn/wireguard/getconf"
check("data-url = .../admin/vpn/wireguard/getconf — по одному на пира",
	count('data-url="' .. expected_url .. '"') == #raw_names,
	count('data-url="' .. expected_url .. '"'))

-- data-* атрибуты строк модального окна (переводятся <%: %>)
local data_attrs = {
	'data-title=', 'data-hint=', 'data-download=', 'data-close=',
	'data-error=', 'data-qr-fail='
}
local da_ok = true
for _, a in ipairs(data_attrs) do
	if count(a) ~= #raw_names then da_ok = false end
end
check("data-* атрибуты строк (title/hint/download/close/error/qr-fail)", da_ok)

-- Видимая надпись кнопки: msgid «Download .conf» или перевод «Скачать .conf»
local btn_label = count(">Download .conf</button>") + count(">Скачать .conf</button>")
check("видимая надпись кнопки («Download .conf»/«Скачать .conf») — по одной на пира",
	btn_label == #raw_names, btn_label)

-- ===== П.2: кнопка ПЕРЕД блоком Delete =====
local n_before_del = 0
for _ in html:gmatch('<div class="wg%-peer%-actions">.-wg%-conf%-btn.-</div>%s*<div class="cbi%-section%-remove wg%-peer%-del"') do
	n_before_del = n_before_del + 1
end
check("блок кнопки идёт сразу перед блоком Delete", n_before_del == #raw_names, n_before_del)

-- ===== П.3: inline-JS =====
local script = html:match('<script>(.*)</script>')
check("inline-<script> на странице присутствует", script ~= nil)
if script then
	check("JS: выбор кнопок .wg-conf-btn", script:find(".wg-conf-btn", 1, true) ~= nil)
	check("JS: dirty-tracking (input/change на блоке пира)",
		script:find("addEventListener('input'", 1, true) ~= nil
		and script:find("addEventListener('change'", 1, true) ~= nil)
	check("JS: id блока пира cbi-network-<peer>",
		script:find("'cbi-network-'", 1, true) ~= nil)
	check("JS: загрузка uqr ТОЛЬКО через L.require (без createElement('script'))",
		script:find("L.require('uqr')", 1, true) ~= nil
		and script:find("createElement('script')", 1, true) == nil)
	check("JS: L.require(...).then (Promise, не колбэк-второй аргумент)",
		script:find("L.require('uqr').then(function(uqr)", 1, true) ~= nil)
	check("JS: вызов uqr.renderSVG", script:find("renderSVG", 1, true) ~= nil)
	check("JS: fetch с credentials same-origin",
		script:find("credentials: 'same-origin'", 1, true) ~= nil)
	check("JS: разбор Content-Disposition", script:find("Content-Disposition", 1, true) ~= nil)
	check("JS: Blob-скачивание (createObjectURL + a.download)",
		script:find("createObjectURL", 1, true) ~= nil
		and script:find("a.download", 1, true) ~= nil)
	check("JS: закрытие по Escape и клику по затемнению",
		script:find("'Escape'", 1, true) ~= nil
		and script:find("ev.target === overlay", 1, true) ~= nil)
	check("JS: защита от двойного навешивания (data-wired)",
		script:find("data-wired", 1, true) ~= nil)
	check("JS: ошибки через alert с data-error",
		script:find("window.alert", 1, true) ~= nil
		and script:find("data-error", 1, true) ~= nil)
end

-- ===== П.4: CSS (m.description) =====
check("CSS: .wg-peer-actions — flex + отступ колонки полей",
	html:find("#cbi-network .wg-peer-actions{display:flex", 1, true) ~= nil)
check("CSS: .wg-peer-actions — мобильное снятие отступа",
	html:find("@media screen and (max-device-width: 600px){#cbi-network .wg-peer-actions{padding-left:0}}", 1, true) ~= nil)
local modal_css = {
	".wg-conf-modal-overlay{position:fixed",
	".wg-conf-modal{background:var(--background-color-high",
	".wg-conf-qr{background:#fff",
	".wg-conf-hint{",
	".wg-conf-actions{display:flex"
}
local mc_ok = true
for _, c in ipairs(modal_css) do
	if html:find(c, 1, true) == nil then mc_ok = false end
end
check("CSS: классы модального окна .wg-conf-*", mc_ok)

-- ===== Осанность: остальная страница на месте =====
check("поля интерфейса отрисованы (cbid.network.wg0.*)",
	count("cbid.network.wg0.") > 0, count("cbid.network.wg0."))
check("кнопки Delete cbi.rts.network.* — по числу пиров",
	count('name="cbi.rts.network.') == #raw_names, count('name="cbi.rts.network.'))
check("блок создания пира на месте (wg-create-sep)",
	count('<div class="wg-create-sep">') == 1, count('<div class="wg-create-sep">'))

-- ===== Рендер ничего не записал =====
check("commit НЕ вызывался", #commits == 0, #commits)
check("save НЕ вызывался", #saves == 0, #saves)
check("sys.call НЕ вызывался", #syscalls == 0, #syscalls)

-- ===== Очистка =====
m.uci:revert("network")
m.uci:revert("firewall")
os.execute("rm -f /tmp/.uci/network /tmp/.uci/firewall")

local md5_after = io.popen("md5sum /etc/config/network 2>/dev/null"):read("*l")
md5_after = md5_after and md5_after:match("^(%w+)") or "?"
check("файл /etc/config/network не изменён", md5_before == md5_after,
	string.format("%s → %s", md5_before, md5_after))

-- ===== Итог =====
print(string.format("\nИТОГ: %d pass, %d fail", passes, fails))
os.exit(fails == 0 and 0 or 1)
