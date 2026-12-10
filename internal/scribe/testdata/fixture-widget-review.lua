-- Neutral test fixture. It mirrors the output shape of a manifest-driven
-- patch-review module: no findings and no patch_review_candidate flag, only
-- verdict plus data = {cve, checks, confidence = {detection, stack}, summary}.
-- Every name, header and marker is invented for tests.
local HTTP_SERVICES = {
  ["http"] = true, ["https"] = true, ["http-alt"] = true,
  ["https-alt"] = true, ["ssl/http"] = true, ["http-proxy"] = true,
}
local FALLBACK_PORTS = {
  [80] = true, [443] = true, [8080] = true, [8443] = true, [8530] = true, [8531] = true,
}

local function first(values)
  if values == nil then return nil end
  return values[1]
end

return {
  api_version = 1,
  rule = function(target, args)
    if target.protocol ~= "tcp" or target.port == nil or target.port <= 0 then
      return false
    end
    if target.state == "closed" then
      return false
    end
    local service = string.lower(target.service or "")
    if service == "" or service == "unknown" then
      return FALLBACK_PORTS[target.port] == true
    end
    return HTTP_SERVICES[service] == true
  end,
  action = function(target, args)
    local response = sirius.call("http.get", "/fixture-widget/status")
    local build = first(response.headers["x-fixture-widget-build"])
    local channel = first(response.headers["x-fixture-widget-channel"])
    local marker = string.find(response.body or "", "fixture-widget-console", 1, true) ~= nil
    local detection = 0
    if marker then detection = detection + 1 end
    if build ~= nil then detection = detection + 1 end
    local stack = 0
    if channel == "legacy" then stack = 3 elseif channel == "current" then stack = 1 end
    local data = {
      cve = "CVE-2099-0042",
      checks = { status = response.status, console_marker = marker, build_header = build ~= nil },
      confidence = {
        detection = { score = detection, basis = "console marker and build header" },
        stack = { score = stack, basis = "release channel header" },
      },
      summary = "Fixture widget build " .. tostring(build) .. " on channel " .. tostring(channel) .. ".",
    }
    if detection == 0 then
      return { verdict = "not_vulnerable", data = data }
    end
    if build == "fixed-2" then
      return { verdict = "not_vulnerable", data = data }
    end
    if build == "broken-1" then
      return { verdict = "vulnerable", data = data }
    end
    return { verdict = "unknown", data = data }
  end,
}
