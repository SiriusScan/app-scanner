-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["udp"]}}

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  disallow_ikev1 = true,
  policy_id = true,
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

local function is_valid_identifier(val)
  return type(val) == "string"
    and #val >= 1
    and #val <= 253
    and val:match("^[A-Za-z0-9][A-Za-z0-9._-]*$") ~= nil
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
  if target.protocol ~= "udp" then
    return false
  end
  if is_tls(target) then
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
  if args.disallow_ikev1 ~= nil and type(args.disallow_ikev1) ~= "boolean" then
    return false
  end
  if args.policy_id ~= nil and not is_valid_identifier(args.policy_id) then
    return false
  end
  if args.vantage_class ~= nil and (type(args.vantage_class) ~= "string" or not ALLOWED_VANTAGES[args.vantage_class]) then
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

local function encr_name(id)
  if id == 1 then
    return "DES-CBC"
  elseif id == 5 then
    return "3DES-CBC"
  elseif id == 7 then
    return "AES-CBC"
  elseif type(id) == "number" then
    return "ENCR-" .. tostring(math.floor(id))
  end
  return "unknown"
end

local function run_ike_probe(encr, dh_group)
  local ok, res = pcall(sirius.call, "ipsec.ike_probe", {
    encr = encr,
    dh_group = dh_group,
  })
  if not ok then
    return nil, "ike_probe_unavailable"
  end
  if type(res) ~= "table" or res.complete ~= true then
    return nil, "ike_probe_incomplete"
  end
  return res, nil
end

local function add_unique(list, seen, value)
  if type(value) == "number" and value > 0 and not seen[value] then
    seen[value] = true
    list[#list + 1] = value
  end
end

local function rule(target, args)
  return validate_target_and_args(target, args)
end

local function action(target, args)
  if not validate_target_and_args(target, args) then
    return unknown_result("invalid_target_or_args")
  end

  local probes_sent = 0
  local all_complete = true
  local first_major_version = 0
  local last_notify_type = 0

  local ikev1_ev = nil
  local des_ev = nil
  local modp1_ev = nil
  local modp2_ev = nil

  local accepted_encr_ids = {}
  local seen_encr = {}
  local accepted_dh_groups = {}
  local seen_dh = {}

  local function record_probe(res)
    if first_major_version == 0 and type(res.major_version) == "number" and res.major_version > 0 then
      first_major_version = res.major_version
    end
    if type(res.notify_type) == "number" and res.notify_type > 0 then
      last_notify_type = res.notify_type
    end
    if res.complete == true and res.ikev1_accepted == true then
      local sel_encr = type(res.selected_encr_id) == "number" and math.floor(res.selected_encr_id) or 0
      local sel_dh = type(res.selected_dh_group) == "number" and math.floor(res.selected_dh_group) or 0
      add_unique(accepted_encr_ids, seen_encr, sel_encr)
      add_unique(accepted_dh_groups, seen_dh, sel_dh)

      local ev = { encr_id = sel_encr, dh_group = sel_dh }
      if not ikev1_ev then
        ikev1_ev = ev
      end
      if sel_encr == 1 and not des_ev then
        des_ev = ev
      end
      if sel_dh == 1 and not modp1_ev then
        modp1_ev = ev
      end
      if sel_dh == 2 and not modp2_ev then
        modp2_ev = ev
      end
    end
  end

  -- Probe 1: baseline AES-128 + MODP-14. Bail immediately if unavailable or incomplete.
  probes_sent = probes_sent + 1
  local res1, err1 = run_ike_probe("aes128", 14)
  if not res1 then
    return unknown_result(err1, { probes_sent = probes_sent })
  end
  record_probe(res1)

  -- If the responder explicitly answered with IKEv2 (major_version == 2) without accepting IKEv1,
  -- no further IKEv1 proposals need to be sent.
  local ikev2_only = (res1.major_version == 2 and res1.ikev1_accepted ~= true)

  if not ikev2_only then
    -- Probe 2: DES + MODP-1 (tests both single DES and 768-bit MODP together).
    probes_sent = probes_sent + 1
    local res2 = run_ike_probe("des", 1)
    if not res2 then
      all_complete = false
    else
      record_probe(res2)
    end

    -- Probe 3: 3DES + MODP-2 (tests 1024-bit MODP).
    if all_complete then
      probes_sent = probes_sent + 1
      local res3 = run_ike_probe("3des", 2)
      if not res3 then
        all_complete = false
      else
        record_probe(res3)
      end
    end

    -- Probe 4 (conditional): isolate DES with MODP-14 if DES was not accepted with MODP-1.
    if all_complete and not des_ev then
      probes_sent = probes_sent + 1
      local res4 = run_ike_probe("des", 14)
      if not res4 then
        all_complete = false
      else
        record_probe(res4)
      end
    end

    -- Probe 5 (conditional): isolate MODP-1 with AES-128 if MODP-1 was not accepted with DES.
    if all_complete and not modp1_ev then
      probes_sent = probes_sent + 1
      local res5 = run_ike_probe("aes128", 1)
      if not res5 then
        all_complete = false
      else
        record_probe(res5)
      end
    end
  end

  local has_policy_scope = (type(args.policy_id) == "string" and args.policy_id ~= "")
    and (type(args.vantage_class) == "string" and args.vantage_class ~= "")
  local disallow_ikev1 = (args.disallow_ikev1 == true)

  local findings = {}

  if disallow_ikev1 and has_policy_scope and ikev1_ev then
    local encr_label = encr_name(ikev1_ev.encr_id)
    findings[#findings + 1] = {
      id = "ikev1",
      title = "Deprecated IKEv1 accepted",
      severity = "medium",
      evidence = string.format(
        "IKEv1 Main Mode SA was accepted (encryption=%s, dh_group=%d) under policy %s (vantage=%s) disallowing IKEv1.",
        encr_label, ikev1_ev.dh_group, args.policy_id, args.vantage_class
      ),
      references = {
        "https://www.rfc-editor.org/rfc/rfc9395.html",
      },
      metadata = {
        condition_id = "SCRIBE-IPSEC-NEGOTIATION-IKEV1",
        evidence_class = "policy",
        ike_version = "IKEv1",
        encryption_transform = encr_label,
        encryption_transform_id = ikev1_ev.encr_id,
        dh_group = ikev1_ev.dh_group,
        policy_id = args.policy_id,
        vantage_class = args.vantage_class,
        policy_match = true,
        observation_complete = true,
      },
    }
  end

  if des_ev then
    findings[#findings + 1] = {
      id = "main-des",
      title = "IPsec IKE selects single DES",
      severity = "high",
      evidence = string.format(
        "IKEv1 Main Mode responder accepted single DES (transform ID 1, DES-CBC) with DH group %d.",
        des_ev.dh_group
      ),
      references = {
        "https://www.rfc-editor.org/rfc/rfc8247.html",
      },
      metadata = {
        condition_id = "SCRIBE-IPSEC-NEGOTIATION-MAIN-DES",
        evidence_class = "observed",
        ike_version = "IKEv1",
        encryption_transform = "DES-CBC",
        encryption_transform_id = 1,
        dh_group = des_ev.dh_group,
        observation_complete = true,
      },
    }
  end

  if modp1_ev then
    local encr_label = encr_name(modp1_ev.encr_id)
    findings[#findings + 1] = {
      id = "modp1",
      title = "IPsec IKE selects the 768-bit MODP group",
      severity = "high",
      evidence = string.format(
        "IKEv1 Main Mode responder accepted 768-bit MODP DH group 1 with encryption transform %s (ID %d).",
        encr_label, modp1_ev.encr_id
      ),
      references = {
        "https://www.rfc-editor.org/rfc/rfc8247.html",
      },
      metadata = {
        condition_id = "SCRIBE-IPSEC-NEGOTIATION-MODP1",
        evidence_class = "observed",
        ike_version = "IKEv1",
        encryption_transform = encr_label,
        encryption_transform_id = modp1_ev.encr_id,
        dh_group = 1,
        observation_complete = true,
      },
    }
  end

  if modp2_ev then
    local encr_label = encr_name(modp2_ev.encr_id)
    findings[#findings + 1] = {
      id = "modp2",
      title = "IPsec IKE selects the 1024-bit MODP group",
      severity = "medium",
      evidence = string.format(
        "IKEv1 Main Mode responder accepted 1024-bit MODP DH group 2 with encryption transform %s (ID %d).",
        encr_label, modp2_ev.encr_id
      ),
      references = {
        "https://www.rfc-editor.org/rfc/rfc8247.html",
      },
      metadata = {
        condition_id = "SCRIBE-IPSEC-NEGOTIATION-MODP2",
        evidence_class = "observed",
        ike_version = "IKEv1",
        encryption_transform = encr_label,
        encryption_transform_id = modp2_ev.encr_id,
        dh_group = 2,
        observation_complete = true,
      },
    }
  end

  local data = {
    probes_sent = probes_sent,
    ikev1_accepted = ikev1_ev ~= nil,
    major_version = first_major_version,
    accepted_encr_ids = accepted_encr_ids,
    accepted_dh_groups = accepted_dh_groups,
    observation_complete = all_complete,
    finding_count = #findings,
  }
  if last_notify_type > 0 then
    data.notify_type = last_notify_type
  end
  if has_policy_scope then
    data.policy_id = args.policy_id
    data.vantage_class = args.vantage_class
  end

  if #findings > 0 then
    data.outcome = "matched"
    return {
      verdict = "vulnerable",
      data = data,
      findings = findings,
    }
  end

  if not all_complete then
    return unknown_result("ike_probe_incomplete", data)
  end

  if disallow_ikev1 and not has_policy_scope and ikev1_ev then
    return unknown_result("missing_policy_scope", data)
  end

  data.outcome = "not_matched"
  return {
    verdict = "not_vulnerable",
    data = data,
  }
end

return {
  api_version = 1,
  rule = rule,
  action = action,
}
