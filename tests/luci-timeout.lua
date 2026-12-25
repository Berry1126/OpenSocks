-- Lua 5.1, with the CGI and local daemon replaced by test doubles.
local calls, result, reply = {}, nil, "CURL_EXIT=28"
local cursor = {get = function(_, section) if section == "uhttpd" then return "60" end return false, "Entry not found" end}
luci = {
    model = {uci = {cursor = function() return cursor end}},
    jsonc = {parse = function() return {} end, stringify = function() return "{}" end},
    sys = {exec = function(cmd)
        table.insert(calls, tonumber(cmd:match(" %-m (%d+) ")))
        return reply
    end},
    http = {prepare_content = function() end, content = function() return "" end,
            getenv = function() return "GET" end,
            write_json = function(data) result = data end}
}
dofile("openwrt/luci-app-opensocks/luasrc/controller/opensocks.lua")
local c = luci.controller.opensocks
for _, fn in ipairs({c.action_setup, c.action_speed_run, c.action_speedcn_run, c.action_connect}) do
    fn()
    assert(calls[#calls] == 55 and result.error:match("timed out"))
end
reply = "{}"
c.action_settings()
assert(calls[#calls] + calls[#calls-1] <= 55)
luci.http.getenv = function() return "POST" end
local previous = #calls
c.action_settings()
assert(result.error and #calls == previous, "invalid settings POST fell through to pairing")
luci.http.content = function() return "{}" end
c.action_settings()
assert(#calls == previous+1 and calls[#calls] == 55)
print("LuCI CGI timeout budget passed")
