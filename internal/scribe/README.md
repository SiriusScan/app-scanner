# Scribe modules

This package embeds the [Scribe](https://github.com/SiriusScan/scribe) runtime
(pinned in `go.mod`, currently v1.143.0) so network scans can run Lua
"sirius"-dialect modules next to the nmap/NSE path. Modules check a service
using facts the scan already collected, or a UDP endpoint the operator saved in
the profile; they never discover hosts or ports.

## Delivery and manifest

Modules ship in the public module repo, checked out at `NSE_BASE_PATH`
(default `/sirius-nse`). They live in `<base>/scribe/<id>.lua` and are listed in
`<base>/scribe/manifest.json`:

```json
{"schema_version": 1, "name": "sirius-scribe", "version": "x.y.z",
 "modules": {"<id>": {"id": "<id>", "path": "scribe/<id>.lua", "sha256": "<hex>",
   "dialect": "sirius", "min_api_version": 1, "title": "...", "description": "...",
   "cve": ["CVE-..."], "severity": "info|low|medium|high|critical",
   "capabilities": ["http.get"], "enabled_by_default": true,
   "references": ["..."], "target_hints": {}}}}
```

Each entry is validated on its own, and a bad entry is skipped with a warning:

- the id equals the map key and matches `^[a-z0-9][a-z0-9._-]{0,127}$`;
- the path is repo-relative, resolves inside `<base>/scribe/`, ends in `.lua`, with no `.git` segments and no symlinks;
- the file is a regular file of at most 1 MiB, and its SHA-256 matches `sha256`;
- the dialect is `sirius` (the default); others are skipped;
- `min_api_version` is at most 1.

An unknown `schema_version`, or a missing directory or manifest, means no
modules, though `scribe:manifest` is still published to ValKey with `synced_at`
and an empty `modules` object so the UI can distinguish a Scribe-capable engine
from an older build. `Catalog.Refresh` runs via `RegisterModuleSyncHook` on
every repository update (and on startup). When the module repo HEAD and the
module directory have not changed, it does nothing. After a load it publishes:

- `scribe:module:<id>`: `{"id","content","metadata","updatedAt"}` (the module keys are written first);
- `scribe:manifest`: `{"name","version","commit","synced_at","modules"}`;

and it deletes `scribe:module:<id>` keys for modules that are no longer listed.

## Selection

A template's `enabled_scripts` selects modules with `scribe:<id>`. Modules with
`enabled_by_default: true` are also added when the template is a system
template, or `enabled_scripts` contains `*` or the reserved `sirius:defaults`
entry. A module declaring a capability the engine does not register still runs,
with a warning and the capabilities that are registered. If it calls the missing
one, that check fails and is recorded as `capability_missing`.

## Module contract

```lua
return {
  api_version = 1,
  rule = function(target, args) return target.port > 0 end, -- optional
  action = function(target, args)
    local r = sirius.call("http.get", "/")
    return { verdict = "unknown", data = { status = r.status }, findings = {} }
  end
}
```

`target` contains `host`, `ip`, `port`, `protocol`, `state`, `service`,
`product`, `version` and `tls`. A run creates one target for each open TCP or
UDP port that nmap reported, with nmap's `-sV` service identity. TLS is set when
nmap reports an `ssl` tunnel or the service is `https` or `ssl/*`. If nmap
produced no port facts, the targets are the open ports from enumeration, with
an empty service. Both tools are run for TCP only.

### UDP endpoints

Since port discovery never sees UDP, a UDP check gets its endpoint from the
saved profile. A module receives one extra target when all of these hold:

- it is selected, and its manifest's `target_hints.protocols` includes `udp`;
- its saved `scribe_policy_args` contain both `endpoint_ip` and `endpoint_port`;
- `endpoint_ip` is exactly the address of the host being scanned.

So a check sends to the one address and port the operator wrote down, however
many hosts the scan covers, and a scan without such a module sends no UDP.
There is no UDP port scan. The target goes to that module only, runs under the
same concurrency limits and cancellation, and does not need an open TCP port.
A module that accepts both TCP and UDP is run on both, and each side is recorded
on its own.

Its state is `open|filtered`: the operator named it, nothing observed it. It is
never reported as an open port. Only the module's own reply decides, and no reply
is inconclusive, because UDP silence does not tell a closed port from a quiet
service.

## Capabilities

Every task gets an explicit allow-list: the module's manifest `capabilities`
intersected with the registered capabilities. An empty list denies every call.
The engine registers 33 capabilities:

| Name | Behaviour |
| --- | --- |
| `amqp.negotiate` | Bounded AMQP protocol negotiation via Scribe's `amqpcap`. |
| `clock.millis` | Monotonic elapsed milliseconds (sub-millisecond `float64`) from a process-local baseline for client-side latency deltas; takes no arguments, exposes no wall-clock epoch, and consecutive readings may be equal (`delta >= 0`, so guard ratio divisions). |
| `dns.axfr_summary` | Bounded TCP zone transfer summary: record count and SOA serial checks, without returning zone contents. |
| `dns.chaos_txt` | One non-recursive CHAOS TXT query for an allowlisted name. |
| `dns.dane_smtp_check` | Checks SMTP STARTTLS certificate association against supplied TLSA data. |
| `dns.dnssec_rrset` | Non-recursive RRset signature validation using operator-supplied DS trust anchors and a bounded clock uncertainty window. |
| `dns.ds_check` | Checks whether supplied parent DS records match eligible authoritative DNSKEYs. |
| `dns.query` | One non-recursive TXT or MX query to the selected DNS endpoint; returns typed RRset data. |
| `dns.recursion_probe` | One recursion-requested DNS query to the selected endpoint; reports recursion posture. |
| `dns.zonemd_verify` | Verifies the ZONEMD digest of a bounded TCP zone transfer. |
| `dtls.wire_probe` | Bounded pre-authentication DTLS 1.0 negotiation observation. |
| `http.get`, `http.head` | Origin-form path and optional string headers. HEAD returns an empty body. GET also supports the selected-origin options below. |
| `http.patch`, `http.post`, `http.put` | Origin-form path, string body (up to 768 KiB), and optional string headers. POST also supports the selected-origin JSON option below. |
| `ipsec.ike_probe` | Bounded pre-authentication IKEv1 negotiation observation. |
| `ldap.anon_search` | Bounded anonymous LDAPv3 base-object search for attribute types only. |
| `ldap.rootdse` | Reads LDAP Root DSE information from the selected endpoint. |
| `mail.capabilities` | Reads protocol capabilities through Scribe's `mailcap` with Community's timeout and permissive TLS policy. |
| `net.legacy_probe` | Bounded, credential-free checks for legacy and discovery services; returns typed posture facts. |
| `rdp.negotiate` | Bounded pre-authentication RDP negotiation; reports the selected security protocol or a negotiation failure. |
| `smb.negotiate` | Delegates to Scribe's shared `capability/smbcap` client with Community's 10 s timeout bound (64 KiB Direct TCP frame cap, single pre-session SMB2/3 NEGOTIATE, no SMB1 probe, no login/session setup). |
| `smb.negotiate_v1` | Bounded pre-authentication SMB1 negotiation without session setup. |
| `ssh.handshake` | Bounded SSH handshake observations via Scribe's `sshcap`. |
| `tcp.exchange` | Bounded TCP exchange with optional legacy TLS. The default is text mode; `{encoding = "hex"}` returns lowercase `data_hex` (64 KiB per step, 448 KiB decoded per direction, atomic failure on error). Frame selectors support bounded MySQL packet reads, typed MySQL greetings, and typed Redis HELLO observations. |
| `tds.prelogin` | Bounded MS-TDS PRELOGIN exchange delegated to `github.com/SiriusScan/scribe/capability/tdscap`. Sends one canonical 47-byte PRELOGIN request, reads and strictly validates one Table Response (`0x04`) up to 4 KiB, and closes before any TLS-over-TDS or Login7 authentication exchange. Uses Community's permissive TLS config when `target.tls` is true (TDS 8.0). |
| `tls.certificate_chain` | Observes the served certificate chain and reports verification results using the configured trust roots. |
| `tls.negotiation` | Bounded TLS negotiation observations via Scribe's `tlsnegcap`. |
| `tls.wire_probe` | Bounded wire-level TLS/SSL negotiation observations. |
| `udp.exchange` | Scribe's `udpcap` single-datagram (or 1..16-step sequence) UDP exchange (up to 65507 bytes per datagram), also supporting opt-in trailing `{encoding = "hex"}` with lowercase `data_hex` and a 448 KiB decoded budget per direction (atomic failure on error; legacy text mode remains the default). |
| `vmware.about` | Bounded credential-free vSphere Web Services `RetrieveServiceContent` (`POST /sdk`, `urn:vim25`) delegated to `github.com/SiriusScan/scribe/capability/vmwarecap` using Community's permissive TLS config. Follows no redirects, stores no cookies, caps body at 64 KiB, and returns only typed `vim.AboutInfo` fields. |
| `xmpp.features` | Delegates to Scribe's shared `capability/xmppcap` client with Community's 10 s timeout and permissive `scannerTLSConfig` for direct-TLS endpoints (64 KiB read cap, strict Go `encoding/xml` stream parsing, DTD/entity directives rejected, no external references). |

### HTTP observations

The HTTP capabilities return `{status, headers, body}` with lowercase header
names and array values. They dial the selected endpoint and use no proxy or
redirects. A header map may set a virtual `Host` without changing the dial
address; framing and proxy headers are ignored. Defaults are a 768 KiB response
body cap (`truncated = true` if exceeded), 64 KiB of response headers, and a
8 s timeout. **Certificates are not verified** for these observations. SNI is
sent when the target host is a hostname, and HTTPS responses include
`tls = {version, cipher_suite, subject, issuer, not_before, not_after, verified=false}`.

Pass a selected-origin option in place of the optional header map for a
credential-free request using the target's scheme, with no scheme fallback or
connection reuse. These options add
`origin = {scheme, host_class, headers_complete, observed_at}`. `host_class` is
`dns`, `ip`, or `unknown`; `observed_at` is UTC in RFC 3339 format with
fractional seconds when present, captured when the response headers arrive.

| Capability | Option | Additional behaviour |
| --- | --- | --- |
| `http.get` | `selected-origin` | Returns the response and origin metadata. |
| `http.get` | `selected-origin-password-form` | Adds `password_form_action` (`http`, `absent`, or `unknown`) using bounded local HTML analysis. |
| `http.get` | `selected-origin-mixed-content` | Adds `mixed_active`, a typed summary of static active-content declarations on the selected HTTPS response. It does not fetch referenced resources. |
| `http.post` | `selected-origin-json` | Sends the supplied body with `Content-Type: application/json` and returns the response and origin metadata. |

## Limits

Each script runs in a fresh VM with only base/string/table/math/utf8. The
limits are 10,000,000 CPU units, 32 MiB of VM memory and 25 s. A host run uses
up to 4 concurrent scripts (2 per host), and at most 2 host runs execute at
once. Infinite loops, errors and capability denials are counted as module
failures, logged and recorded as coverage. They never fail or cancel the scan.

## Result mapping

The results are stored under scan source `scribe`, with the version
`<scribe version>+<module repo short commit>`. Ports are not submitted under
this source.

| Result | Stored records |
| --- | --- |
| Completed with findings | One record per confirmed finding (retired review-only findings flagged with `metadata.review == true` or `metadata.evidence_class == "affected_release"` are dropped). The VID is the finding id if it is a CVE, else `SCRIBE-<MODULE>-<FINDING>`. Title and severity come from the finding. |
| `vulnerable`, no findings | One record from the manifest. The VID is the first CVE, else `SCRIBE-<MODULE>`. |
| Anything else (`not_vulnerable`, `unknown`, skipped, error, cancelled) | No finding is stored. What happened is kept as coverage, below. |

Risk scores: critical 9.5, high 7.5, medium 5.0, low 2.0, info 0. Confidence is
0.9 for a `vulnerable` verdict and 0.5 otherwise.

Each record's metadata uses the nmap keys (`evidence`, `references`, `port`,
`protocol`, `service`, `service_info`). It also contains `engine: "scribe"`,
`module_id`, `module_sha256`, `verdict`, `related_cve`
and `data`, which is the module's data capped at 8 KiB. Tags
always include `scribe`.

## Coverage

A finding says what a check found. Coverage says what happened to every check
the profile selected, so "passed", "could not decide" and "never ran" stay
apart. `Summary.Checks` holds one entry per module and endpoint it contacted, or
one per module and host when it contacted nothing.

| Outcome | Meaning |
| --- | --- |
| `finding` | At least one finding was stored. |
| `not_matched` | A pass: the module reported the outcome `not_matched`, at least one capability call worked, and no part it was asked to check was left undecided. |
| `inconclusive` | The module contacted the endpoint but did not decide. A missing or unknown outcome counts here, never as a pass. |
| `no_endpoint` | The module contacted nothing on this host: no endpoint applied, no port scan ran, or its saved settings did not let it start. |
| `failed` | The module could not start, stopped with an error or timeout, or had no ports to go by because the port scan failed. |
| `cancelled` | The scan stopped before the module finished. |

The outcome is read from `data.outcome` or `data.assessment.outcome`, and the
reason from `data.reason` or `data.reason.code`. It is read before the engine
turns some explicit clean verdicts into skips. A new module should set both, and
report `inconclusive` itself when any part it was asked to check stays open. For
modules that do not yet, `coverage_undecided.go` lists the data that shows it. A
reason is kept only if it is a quoted literal in the module's source or one of
the codes in `coverage_reasons.go`; anything else becomes `unspecified`, so text
from a target cannot reach the record. Coverage never creates or closes a finding.

The scan stores it in `sub_scans.network.metadata.scribe_coverage`:

```json
{"version": 1, "selected": 3, "hosts": 1,
 "totals": {"not_matched": 1, "inconclusive": 1},
 "modules": [
  {"id": "ntp-control", "digest": "b6f15b3c22f7",
   "counts": {"inconclusive": 1},
   "reasons": [{"outcome": "inconclusive", "code": "probe_incomplete", "count": 1}],
   "checks": [{"host": "192.0.2.5", "port": 123, "protocol": "udp",
     "outcome": "inconclusive", "reason": "probe_incomplete", "operator_selected": true}]},
  {"id": "ssh-policy", "digest": "0a1b2c3d4e5f",
   "counts": {"not_matched": 1},
   "checks": [{"host": "192.0.2.5", "port": 22, "protocol": "tcp",
     "outcome": "not_matched"}]}],
 "unavailable": ["retired-module"]}
```

`selected` counts modules, including the `unavailable` ones the catalog does not
hold. The record is at most 32 KiB of JSON, because the UI polls the whole scan
object. When a large scan would exceed that, single results are dropped first,
least important first (passes, then `no_endpoint`, `cancelled`, `inconclusive`,
`failed`, `finding`), and counted in `checks_omitted`; if module rows alone are
too large they are dropped too and counted in `modules_omitted`. `totals` always
cover every check on the `hosts` recorded so far. Targets that a stopped scan
never reached are in none of the numbers: compare `hosts` with the sub-scan's
`progress.total`. Older scans have no such key.
