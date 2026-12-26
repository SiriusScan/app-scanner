-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["udp"]}}

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
}

local ALLOWED_STATES = {
  [""] = true,
  open = true,
  unfiltered = true,
  ["open|filtered"] = true,
}

local function validate_target_and_args(target, args)
  if type(target) ~= "table" or type(args) ~= "table" then
    return false
  end
  for key in pairs(args) do
    if not allowed_args[key] then
      return false
    end
  end
  if target.protocol ~= "udp" then
    return false
  end
  local state = type(target.state) == "string" and target.state:lower() or ""
  if not ALLOWED_STATES[state] then
    return false
  end
  if type(target.ip) ~= "string" or target.ip == "" then
    return false
  end
  if type(args.endpoint_ip) ~= "string" or args.endpoint_ip == "" or target.ip ~= args.endpoint_ip then
    return false
  end
  if type(args.endpoint_port) ~= "number"
    or args.endpoint_port < 1
    or args.endpoint_port > 65535
    or math.floor(args.endpoint_port) ~= args.endpoint_port
    or target.port ~= args.endpoint_port then
    return false
  end
  return true
end

local function unknown_result(reason, extra)
  local data = {
    outcome = "inconclusive",
    reason = reason,
    observation_complete = false,
  }
  if type(extra) == "table" then
    for k, v in pairs(extra) do
      data[k] = v
    end
  end
  return {
    verdict = "unknown",
    data = data,
  }
end

local function rule(target, args)
  return validate_target_and_args(target, args)
end

local function action(target, args)
  if not validate_target_and_args(target, args) then
    return unknown_result("invalid_target_or_args")
  end

  local ok, res = pcall(sirius.call, "dtls.wire_probe")
  if not ok then
    return unknown_result("dtls_probe_unavailable")
  end
  if type(res) ~= "table" or res.complete ~= true then
    return unknown_result("dtls_probe_incomplete")
  end

  local protocol_version = type(res.protocol_version) == "string" and res.protocol_version or ""
  local protocol_code = type(res.protocol_code) == "number" and res.protocol_code or 0
  local cookie_verified = res.cookie_verified == true
  local alert_received = res.alert_received == true
  local alert_description = type(res.alert_description) == "number" and res.alert_description or 0

  local data = {
    dtls_version = protocol_version,
    protocol_version = protocol_version,
    protocol_code = protocol_code,
    cookie_verified = cookie_verified,
    alert_received = alert_received,
    alert_description = alert_description,
    observation_complete = true,
  }

  if res.accepted == true and protocol_version == "DTLS 1.0" then
    local cookie_note = cookie_verified and " after HelloVerifyRequest cookie exchange" or ""
    local findings = {
      {
        id = "dtls10",
        title = "Datagram TLS 1.0 accepted",
        severity = "medium",
        evidence = string.format(
          "UDP datagram listener completed a DTLS 1.0 (0xfeff) ServerHello negotiation%s.",
          cookie_note
        ),
        references = {
          "https://www.rfc-editor.org/rfc/rfc8996.html",
        },
        metadata = {
          condition_id = "SCRIBE-DTLS-NEGOTIATION-DTLS10",
          evidence_class = "observed",
          dtls_version = "DTLS 1.0",
          protocol_version = "DTLS 1.0",
          protocol_code = protocol_code,
          cookie_verified = cookie_verified,
          observation_complete = true,
        },
      },
    }
    data.outcome = "matched"
    data.finding_count = 1
    return {
      verdict = "vulnerable",
      data = data,
      findings = findings,
    }
  end

  if alert_received or (protocol_version ~= "" and res.accepted == false) then
    data.outcome = "not_matched"
    data.finding_count = 0
    return {
      verdict = "not_vulnerable",
      data = data,
    }
  end

  data.observation_complete = false
  return unknown_result("dtls_ambiguous_response", data)
end

return {
  api_version = 1,
  rule = rule,
  action = action,
}
