# Scribe modules

This package embeds the [Scribe](https://github.com/SiriusScan/scribe) runtime
(pinned in `go.mod`, currently v1.141.0) so network scans can run Lua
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
`product`, `version` and `tls`. An endpoint module runs once for each open TCP or UDP
port that nmap reported, with nmap's `-sV` service identity. TLS is set when
nmap reports an `ssl` tunnel or the service is `https` or `ssl/*`. If nmap
produced no port facts, the targets are the open ports from enumeration, with
an empty service.

### Host observations

A manifest entry with `"target_scope": "host"` and an empty capability list runs
once per host, including hosts with no open ports. The Lua target has port zero.
The manifest selects one measurement via `host_input`. The default value
is `port_states`. The scanner passes it as `args.port_states` when Nmap
supplies usable XML for the host. Its `rows` carry a protocol, state and CSV string of named ports and
ranges. Its `complete` flag describes membership in the XML report. A group
with only a count leaves membership incomplete. The scanner accepts up to
64 KiB of CSV membership and omits unavailable or conflicting measurements.
A module with `"host_input": "clock_samples"` receives a bounded list of whole-
second offsets from the structured date and delta pairs emitted by previously
selected TCP `http-date` and `ssl-date` scripts. The scanner passes these as
`args.clock_samples.samples` (source, port and delta_seconds), with the optional
final host `srtt_us`. A failed contributor with no structured evidence adds no
sample. Conflicting, malformed or oversized collections yield no argument.
Selecting the host module adds no NSE scripts.

The Scribe tool-execution metadata exposes the module's returned data under
`host_observations[<module id>]`.

The `smb_uptime` host input requires a paired current and boot time from an
existing `smb2-time` result. The module returns elapsed seconds. Missing and
unavailable boot times yield an inconclusive observation.

The `dns_resolution` host input carries `other_address_count` for the first
hostname associated with a target IP. It reuses the target preparation
lookup and counts distinct other addresses of the same IP family.

For integrations supplying Nmap XML, the `snmp_engine_boots` input carries
the SNMPv3 engine boot counter from one eligible structured UDP result.
The `trace_hops` input carries the number of distinct responding intermediate
IP addresses and whether the recorded path to the destination has a response
at every TTL. Stock Community scan settings do not collect UDP or traceroute
evidence. Both inputs are available with qualifying saved XML.

Select `scribe:broadcast-xdmcp-discover`, `scribe:broadcast-db2-discover`,
`scribe:broadcast-pc-anywhere`, `scribe:broadcast-pc-duo`, or
`scribe:broadcast-sybase-asa-discover` explicitly to report an existing UDP
service measurement for the scheduled host. The scanner passes XDMCP
willingness as `args.xdmcp_willingness.willing`, DB2 DAS release as
`args.db2_discovery.release`, pcAnywhere presence as
`args.pcanywhere_discovery.pcanywhere_responder`, PC-DUO host and gateway
presence as `args.pc_duo_discovery.pc_duo_host_responder` and
`args.pc_duo_discovery.pc_duo_gateway_responder`, and SQL Anywhere presence as
`args.sybase_discovery.sql_anywhere_responder`. The scanner requires
probe-derived evidence on the matching host. A table-only service label or
missing measurement yields an inconclusive result. Stock Community does not
perform UDP service detection, so these observations require pre-existing
measurements or supplied Nmap XML. Each result describes one server. The
modules have no network capabilities and perform no segment discovery.

### Saved RDAP domain response

Select `scribe:whois-domain` explicitly. Before startup set
`SIRIUS_RDAP_DOMAIN_FILE` to a local RDAP domain JSON response,
`SIRIUS_RDAP_DOMAIN` to the exact domain, and `SIRIUS_RDAP_DOMAIN_SUBJECT` to
the exact admitted resource owner subject ID. An empty subject binds the
snapshot to global scans. The scanner looks up the hostname supplied during
target preparation and passes available dates as
`args.rdap_domain.registration_date` and
`args.rdap_domain.registry_expiration_date`. Either date can be available
independently. A missing snapshot, an unmatched subject or hostname, or an
IP-only target yields an inconclusive result. Restart the scanner after
replacing the response or changing the configuration.

### Saved DNS SOA timers

Select `scribe:dns-check-zone` explicitly. Before startup, set
`SIRIUS_DNS_SOA_PCAP` to a readable local capture, `SIRIUS_DNS_SOA_ZONE` to
the exact DNS zone, and `SIRIUS_DNS_SOA_SUBJECT` to the exact admitted owner
subject ID. An empty subject binds the snapshot to global scans only. The
scheduled target IP must match the captured DNS peer IP exactly. Missing,
rejected, or mismatched measurements yield an inconclusive result. Restart
the scanner to reload the snapshot after a file or configuration change.

The scanner accepts uncompressed classic PCAP v2.4 with Ethernet link type 1,
up to 16 MiB and 65,536 frames. It reads one unambiguous authoritative apex
SOA exchange over unfragmented, global-unicast IPv4 UDP port 53 (including
RFC 1918 private addresses; excluding loopback, link-local, unspecified,
multicast, and limited broadcast). The module reports refresh,
retry, and expire intervals in seconds, their legacy advisory checks, and the
response timestamp when valid. The module performs no live DNS queries or
packet captures.

### MaxMind country database

To use `scribe:ip-geolocation-maxmind`, supply a GeoIP2-Country or
GeoLite2-Country MMDB v2 file and set `SIRIUS_GEOIP_COUNTRY_DB` to its readable
path in the scanner process or container. Select the module explicitly in the
scan template. The operator supplies, licenses and updates the database. The
scanner performs no automatic downloads or DNS lookup for this measurement.

The scanner reads one in-memory snapshot at startup from a regular file up to
64 MiB. Restart the scanner after changing the path or replacing the file. An
unset or empty value disables country lookups. If the scanner rejects the
file at startup, it logs a warning and continues running the other modules.

A host module declaring `"host_input": "ip_country"` receives
`args.ip_country.country_iso_code` from the literal target IP's
`country.iso_code` record. If the record is uncovered, registered-country-only
or unavailable, the scanner omits the argument and the observation is
inconclusive. This attribution describes the address in the operator's
database.

### ASN database and Tor consensus

Select `scribe:asn-query` and set `SIRIUS_GEOIP_ASN_DB` to an operator-supplied
GeoLite2-ASN MMDB v2 file of up to 128 MiB. The host input
`ip_asn.autonomous_system_number` contains the ASN the database attributes to
the target's literal IPv4 or IPv6 address. Country and ASN databases are
configured independently. Restart the scanner to load updated files.

Select `scribe:tor-consensus-checker` and set `SIRIUS_TOR_CONSENSUS_FILE` to a
raw, unflavored v3 consensus already authenticated by your Tor client.
The scanner loads a startup snapshot, then checks its validity interval
at lookup time. A usable snapshot supplies `tor_consensus.listed_in_consensus`
as a boolean for primary IPv4 relay addresses. Expired snapshots and
unsupported addresses supply no measurement. To load a new consensus,
replace the file and restart the scanner.

### RIR delegated statistics and saved crt.sh responses

Select `scribe:whois-ip` and set `SIRIUS_RIR_DELEGATED_FILE` to a verified,
uncompressed delegated statistics snapshot from one regional Internet
registry. The scanner reads a regular file of up to 64 MiB at startup.
A uniquely covered literal IPv4 or IPv6 address with an allocated or
assigned record supplies `args.rir_allocation.registry` and
`args.rir_allocation.snapshot_date`. The date is the snapshot header's
end date in `YYYY-MM-DD` form. Missing or rejected files and addresses
without a unique eligible record leave the observation inconclusive.
The lookup runs offline and returns no address, prefix, or organization.

Select `scribe:hostmap-crtsh` and set `SIRIUS_CRTSH_FILE` to the original
JSON array saved by the operator, up to 16 MiB. Set `SIRIUS_CRTSH_DOMAIN`
to the exact DNS query domain and `SIRIUS_CRTSH_SUBJECT` to the exact
owner subject ID. An unset subject binds the file to global scans only.
For a matching subject and prepared scan hostname, the scanner supplies
`args.crtsh_snapshot.subdomain_count` as the number of distinct strict
subdomains in the saved response. DNS names compare case-insensitively
with one optional trailing dot. The lookup uses the first scan hostname
associated with the IP during normal target preparation. A valid empty
response supplies zero. Missing or rejected files, IP-only targets,
and differing hosts or subjects leave the observation inconclusive.
The lookup introduces no network requests and returns no names.

Restart the scanner to load a replacement snapshot. Both observations
require explicit selection and report an unknown verdict with zero findings.

### Passive Ident observation

Select `scribe:auth-spoof` to check for a syntactically valid unsolicited
Ident reply. Its permissive dispatch checks open plaintext TCP endpoints,
including endpoints on ports other than 113. The module opens one connection
per eligible endpoint and receives the first line without sending application
bytes. It reports an unknown verdict with zero findings.

A module can declare one projected field name in its manifest
`endpoint_observation` and optionally `endpoint_observation_type` (`"boolean"`,
the default when omitted, or `"integer"`). Scribe tool-execution metadata
includes up to 128 completed entries per host under `endpoint_observations`,
with `module_id`, `port`, `protocol` and an `observed` or `inconclusive`
`outcome`. An entry carries `observations` only when the declared field matches
its declared type (`bool` for `"boolean"`, such as `auth-spoof`'s
`pre_query_reply_observed`, or a nonnegative integer `0..1048576` for
`"integer"`, such as `ldap-search`'s `naming_contexts_count` and
`dns-srv-enum`'s `srv_record_count`). An inconclusive entry omits it. Account
names, raw replies, distinguished names, DNS targets, and reply port pairs stay
out of the metadata. At the cap, a measured value takes priority over an
inconclusive or unmeasured entry. If the cap drops an entry, metadata
includes `endpoint_observations_truncated: true`.

### Scan-wide observations

For `scribe:targets-xml`, set `SIRIUS_NMAP_XML_FILE` to the operator's saved
Nmap XML report before starting the scanner. The scanner retains only IPv4
and IPv6 address row counts for hosts recorded as up. Duplicate rows
contribute separately. These counts describe the saved report at startup
and appear only on selecting the module. To bind the report to an owning
subject, set `SIRIUS_NMAP_XML_SUBJECT` to its exact ID. An unset subject
binds the file to global scans. Other subjects receive no measurement.

Manifest entries with `"target_scope": "scan"` declare an empty capability
list and select one `scan_input`. The runner executes these modules at network
completion with an offline target named `scan`. The `port_index` input groups
measured TCP and UDP open or open|filtered membership by scan-local host
ordinal. The `mac_groups` input compares individual link-layer addresses
measured within the same run, supplying opaque group ordinals to Lua.

## Capabilities

Every task gets an explicit allow-list: the module's manifest `capabilities`
intersected with the registered capabilities. An empty list denies every call.
The registered capabilities are:

| Name | Behaviour |
| --- | --- |
| `http.get`, `http.head` | Same contract as Scribe's `httpcap`: origin-form path plus optional string headers; returns `{status, headers, body}` with lowercase header names and array values. Requests go only to the target's IP and port. No proxy is used and redirects are not followed. Limits: 1 MiB body (a larger body is an error), 64 KiB response headers, 10 s timeout. Host, framing and proxy headers are reserved. **Certificates are not verified**, because scanned services are often self-signed. SNI is sent when `target.host` is a hostname. TLS responses also include `tls = {version, cipher_suite, subject, issuer, not_before, not_after, verified=false}`. |
| `tcp.exchange` | Bounded single-connection TCP exchange (`TCPExchange`) supporting permissive legacy TLS (`target.tls = true`) and opt-in trailing `{encoding = "hex"}` for binary wire protocols returning lowercase `data_hex` (448 KiB decoded budget per direction, atomic failure on error). |
| `udp.exchange` | Scribe's `udpcap` single-datagram (or 1..16-step sequence) UDP exchange, also supporting opt-in `{encoding = "hex"}` with lowercase `data_hex` and 448 KiB per-direction budget. |

POST/PUT/PATCH and UDP are not registered.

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
