-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"protocols":["udp"]}

-- ntp-control: unauthenticated NTP mode 6 (control) exposure.
-- Emits finding "mode6" -> SCRIBE-NTP-CONTROL-MODE6. Only the reply class
-- (mode, opcode, status word, error bit) is retained; control variable
-- payloads (version strings, hostnames, system details) never leave the probe.

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  vantage_class = true,
}

local ALLOWED_STATES = {
  [""] = true,
  open = true,
  unfiltered = true,
  ["open|filtered"] = true,
}

local ALLOWED_VANTAGES = {
  internal = true,
  external = true,
  loopback = true,
}

local function is_tls(target)
  return target.tls == true or target.TLS == true
end

local function is_valid_port(value)
  return type(value) == "number"
    and value >= 1
    and value <= 65535
    and math.floor(value) == value
end

local function validate_target_and_args(target, args)
  if type(target) ~= "table" or type(args) ~= "table" then
    return false
  end
  for key in pairs(args) do
    if not allowed_args[key] then
      return false
    end
  end
  if target.protocol ~= "udp" or is_tls(target) then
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
  if not is_valid_port(args.endpoint_port) or target.port ~= args.endpoint_port then
    return false
  end
  if args.vantage_class ~= nil and not ALLOWED_VANTAGES[args.vantage_class] then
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

local function safe_integer(value, fallback)
  if type(value) == "number" and math.floor(value) == value then
    return value
  end
  return fallback
end

local function check_mode6(args)
  local vantage_class = type(args.vantage_class) == "string" and args.vantage_class or "unspecified"
  local ok, res = pcall(sirius.call, "net.legacy_probe", { protocol = "ntp_mode6" })
  if not ok or type(res) ~= "table" then
    return unknown_result("net_legacy_probe_unavailable", {
      check = "mode6",
      vantage_class = vantage_class,
    })
  end

  if res.complete ~= true then
    return unknown_result("probe_incomplete", {
      check = "mode6",
      vantage_class = vantage_class,
    })
  end

  if type(res.recognized) ~= "boolean" then
    return unknown_result("invalid_probe_result", {
      check = "mode6",
      vantage_class = vantage_class,
    })
  end

  local mode = safe_integer(res.mode, 0)
  local opcode = safe_integer(res.opcode, 0)
  local status_word = safe_integer(res.status_word, 0)
  local is_error = res.is_error == true

  if res.recognized == true and mode == 6 and not is_error then
    local finding = {
      id = "mode6",
      title = "NTP control information exposed",
      severity = "medium",
      evidence = string.format(
        "Valid unauthenticated NTP mode 6 control reply observed (mode=%d, opcode=%d, status_word=%d).",
        mode,
        opcode,
        status_word
      ),
      references = {
        "https://www.rfc-editor.org/rfc/rfc8633.html",
        "https://www.tenable.com/plugins/nessus/97861",
      },
      metadata = {
        condition_id = "SCRIBE-NTP-CONTROL-MODE6",
        evidence_class = "observed",
        response_mode = mode,
        control_visible = true,
        vantage_class = vantage_class,
        opcode = opcode,
        is_error = false,
        status_word = status_word,
        observation_complete = true,
      },
    }
    return {
      verdict = "vulnerable",
      data = {
        outcome = "matched",
        check = "mode6",
        response_mode = mode,
        control_visible = true,
        vantage_class = vantage_class,
        opcode = opcode,
        is_error = false,
        status_word = status_word,
        observation_complete = true,
        finding_count = 1,
      },
      findings = { finding },
    }
  end

  if res.recognized == false or is_error then
    return {
      verdict = "not_vulnerable",
      data = {
        outcome = "not_matched",
        check = "mode6",
        response_mode = mode,
        control_visible = false,
        vantage_class = vantage_class,
        opcode = opcode,
        is_error = is_error,
        status_word = status_word,
        observation_complete = true,
        finding_count = 0,
      },
    }
  end

  return unknown_result("unexpected_ntp_response", {
    check = "mode6",
    response_mode = mode,
    vantage_class = vantage_class,
  })
end

local function rule(target, args)
  return validate_target_and_args(target, args)
end

local function action(target, args)
  if not validate_target_and_args(target, args) then
    return unknown_result("invalid_target_or_args")
  end
  return check_mode6(args)
end

return {
  api_version = 1,
  rule = rule,
  action = action,
}
