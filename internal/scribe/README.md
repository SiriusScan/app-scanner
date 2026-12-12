# Scribe modules

This package embeds the [Scribe](https://github.com/SiriusScan/scribe) runtime
(pinned in `go.mod`, currently v1.141.1) so network scans can run Lua
"sirius"-dialect modules next to the nmap/NSE path. Modules check a service
using facts the scan already collected; they never discover hosts or ports.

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
entry. Modules declaring a capability that is not registered by the engine are
skipped with a warning.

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
`product`, `version` and `tls`. A run creates one target for each open TCP
port that nmap reported, with nmap's `-sV` service identity. TLS is set when
nmap reports an `ssl` tunnel or the service is `https` or `ssl/*`. If nmap
produced no port facts, the targets are the open ports from enumeration, with
an empty service.

## Capabilities

Every task gets an explicit allow-list: the module's manifest `capabilities`
intersected with the registered capabilities. An empty list denies every call.
The registered capabilities are:

| Name | Behaviour |
| --- | --- |
| `http.get`, `http.head` | Same contract as Scribe's `httpcap`: origin-form path plus optional string headers; returns `{status, headers, body}` with lowercase header names and array values. Requests go only to the target's IP and port. No proxy is used and redirects are not followed. Limits: 1 MiB body (a larger body is an error), 64 KiB response headers, 10 s timeout. Host, framing and proxy headers are reserved. **Certificates are not verified**, because scanned services are often self-signed. SNI is sent when `target.host` is a hostname. TLS responses also include `tls = {version, cipher_suite, subject, issuer, not_before, not_after, verified=false}`. |
| `smb.negotiate` | Delegates to Scribe's shared `capability/smbcap` client with Community's 10 s timeout bound (64 KiB Direct TCP frame cap, single pre-session SMB2/3 NEGOTIATE, no SMB1 probe, no login/session setup). |
| `tcp.exchange` | Bounded single-connection TCP exchange (`TCPExchange`) supporting permissive legacy TLS (`target.tls = true`) and opt-in trailing `{encoding = "hex"}` for binary wire protocols returning lowercase `data_hex` (64 KiB per step, 448 KiB decoded budget per direction, atomic failure on error; legacy text mode remains the default). |
| `tds.prelogin` | Bounded MS-TDS PRELOGIN exchange delegated to `github.com/SiriusScan/scribe/capability/tdscap`. Sends one canonical 47-byte PRELOGIN request, reads and strictly validates one Table Response (`0x04`) up to 4 KiB, and closes before any TLS-over-TDS or Login7 authentication exchange. Uses Community's permissive TLS config when `target.tls` is true (TDS 8.0). |
| `udp.exchange` | Scribe's `udpcap` single-datagram (or 1..16-step sequence) UDP exchange (up to 65507 bytes per datagram), also supporting opt-in trailing `{encoding = "hex"}` with lowercase `data_hex` and a 448 KiB decoded budget per direction (atomic failure on error; legacy text mode remains the default). |
| `vmware.about` | Bounded credential-free vSphere Web Services `RetrieveServiceContent` (`POST /sdk`, `urn:vim25`) delegated to `github.com/SiriusScan/scribe/capability/vmwarecap` using Community's permissive TLS config. Follows no redirects, stores no cookies, caps body at 64 KiB, and returns only typed `vim.AboutInfo` fields. |
| `xmpp.features` | Delegates to Scribe's shared `capability/xmppcap` client with Community's 10 s timeout and permissive `scannerTLSConfig` for direct-TLS endpoints (64 KiB read cap, strict Go `encoding/xml` stream parsing, DTD/entity directives rejected, no external references). |

## Limits

Each script runs in a fresh VM with only base/string/table/math/utf8. The
limits are 10,000,000 CPU units, 32 MiB of VM memory and 10 s. A host run uses
up to 4 concurrent scripts (2 per host), and at most 2 host runs execute at
once. Infinite loops, errors and capability denials are counted as module
failures and logged. They never fail or cancel the scan.

## Result mapping

The results are stored under scan source `scribe`, with the version
`<scribe version>+<module repo short commit>`. Ports are not submitted under
this source.

| Result | Stored records |
| --- | --- |
| Completed with findings | One record per finding. The VID is the finding id if it is a CVE, else `SCRIBE-<MODULE>-<FINDING>`. Title and severity come from the finding. |
| `vulnerable`, no findings | One record from the manifest. The VID is the first CVE, else `SCRIBE-<MODULE>`. |
| `unknown`, no findings, `data.patch_review_candidate == true` or manifest `review` rule matches (`review.path` numeric >= `review.min`, or boolean `true` when `min` omitted) | One informational record `SIRIUS-REVIEW-<first manifest CVE or module id>` with risk 0, confidence 0.3, tags `scribe` and `patch-review`, and an empty CVE field. It means that a servicing-state review is needed. |
| Anything else (`not_vulnerable`, plain `unknown`, skipped, error, cancelled) | Nothing is stored. Errors are logged. |

Risk scores: critical 9.5, high 7.5, medium 5.0, low 2.0, info 0. Confidence is
0.9 for a `vulnerable` verdict and 0.5 otherwise.

Each record's metadata uses the nmap keys (`evidence`, `references`, `port`,
`protocol`, `service`, `service_info`). It also contains `engine: "scribe"`,
`module_id`, `module_sha256`, `verdict`, `review`, `related_cve`
and `data`, which is the module's data capped at 8 KiB. Tags
always include `scribe`, and review records also have `patch-review`.
