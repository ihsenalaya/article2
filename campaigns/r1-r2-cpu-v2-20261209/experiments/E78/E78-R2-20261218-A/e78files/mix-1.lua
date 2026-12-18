-- wrk script, mix 1. Status and body length of every response are checked.
local paths = {"/s.bin", "/m.bin", "/l.bin"}
local weights = {40, 40, 20}
local seed = 2
local threads = {}
bad = 0
total = 0
function setup(thread)
  thread:set("id", #threads + 1)
  table.insert(threads, thread)
end
function init(args)
  math.randomseed(seed * 100 + id)
end
function request()
  local r = math.random(100)
  local p = paths[3]
  if r <= weights[1] then p = paths[1] elseif r <= weights[1] + weights[2] then p = paths[2] end
  return wrk.format("GET", p)
end
function response(status, headers, body)
  total = total + 1
  local n = #body
  if status ~= 200 or (n ~= 1024 and n ~= 16384 and n ~= 131072) or tonumber(headers["Content-Length"]) ~= n then bad = bad + 1 end
end
function done(summary, latency, requests)
  local t, b = 0, 0
  for _, th in ipairs(threads) do t = t + th:get("total"); b = b + th:get("bad") end
  io.write(string.format("E5_CHECK total=%d bad=%d\n", t, b))
end
