# Sirius Vulnerability Scanner

**General-purpose network vulnerability scanner** with sequential port discovery pipeline.

## Architecture

The scanner uses a **three-phase scanning pipeline**:

```
Fingerprint (ping++) → Enumeration (Naabu) → Vulnerability (Nmap + Scribe)
     ↓                       ↓                        ↓
 Host liveness         Find open ports          Service/NSE scan + Lua modules
 + OS detection
```

### Key Features

- **Port Discovery Pipeline** - Nmap only scans ports discovered by Naabu
- **Protocol Agnostic** - No hardcoded protocol-specific logic
- **Template-Based** - Customizable scan profiles with NSE scripts and Scribe Lua modules
- **Runtime Module Channel** - Pulls module repository updates at runtime without container rebuilds
- **Embedded Scribe Runtime** - Runs Lua `sirius`-dialect modules after Nmap in the vulnerability phase
- **Source Attribution** - Complete audit trail of scan tools and configurations
- **Parallel Execution** - Worker pool for concurrent host scanning
- **Fingerprint Ready** - Host liveness and OS detection via ping++

## Quick Start

### Running a Scan

```bash
# Scanner runs automatically in sirius-engine container
docker logs -f sirius-engine

# Trigger scan via UI:
# http://localhost:3000/scanner → Select template → Start scan
```

### Scan Types

| Scan Type       | Tool     | Purpose                      |
| --------------- | -------- | ---------------------------- |
| `fingerprint`   | ping++\* | Host liveness + OS detection |
| `enumeration`   | Naabu    | Fast port enumeration        |
| `port_scan`     | Naabu    | Alias for enumeration        |
| `vulnerability` | Nmap+NSE + Scribe | Vulnerability scanning (NSE scripts + embedded Scribe Lua modules) |

\*ping++ is currently a placeholder - full implementation coming soon.

**See:** [SCAN-TYPES.md](SCAN-TYPES.md) for detailed information.

## Port Discovery Pipeline

### How It Works

1. **Fingerprint Phase** (if enabled, placeholder):
   - ping++ performs host liveness detection
   - Determines OS family via TTL analysis
   - Skips dead hosts early

2. **Enumeration Phase** (if enabled):
   - Naabu performs fast port discovery
   - Example: discovers [80, 443, 445, 3389]

3. **Vulnerability Phase**:
   - Nmap scans ONLY discovered ports (falling back to template `port_range` if no ports were discovered, or skipping if neither exists)
   - Runs verified NSE scripts selected by the template (or `-sV` service detection only when a template has no NSE scripts)
   - Runs selected Scribe modules (`scribe:<id>` and default-flagged modules) against the discovered service facts, storing results under scan source `scribe`

## Creating Scan Templates

### Recommended: With Enumeration

```json
{
  "name": "Web Application Scan",
  "type": "custom",
  "scan_options": {
    "scan_types": ["enumeration", "vulnerability"],
    "port_range": "",
    "parallel": true
  },
  "enabled_scripts": ["http-vuln-*", "ssl-*"]
}
```

**Benefits:**

- Only scans open ports (fast!)
- No wasted time on closed ports
- Adapts to target configuration

### Alternative: Without Enumeration

```json
{
  "name": "SMB Direct Scan",
  "type": "custom",
  "scan_options": {
    "scan_types": ["vulnerability"],
    "port_range": "139,445",
    "parallel": true
  },
  "enabled_scripts": ["smb-vuln-*", "smb2-*"]
}
```

**Use when:**

- You know exact ports to scan
- Targeting specific services
- Fastest for known configurations

**See:** [PORT-RANGE-OPTIMIZATION.md](PORT-RANGE-OPTIMIZATION.md) for port recommendations by protocol.

## Performance

### Port Pipeline vs Traditional

| Approach                                 | Ports Scanned      | Scan Time   |
| ---------------------------------------- | ------------------ | ----------- |
| **Port Pipeline** (enumeration → vuln)   | 4 discovered ports | ~1 minute   |
| **Traditional** (vuln only with 1-65535) | All 65,535 ports   | ~30 minutes |

**Result: 30x faster for typical scans**

## Development

### Project Structure

```
app-scanner/
├── cmd/                    # Test utilities
├── internal/
│   ├── scan/              # Core scanning logic
│   │   ├── manager.go     # Scan orchestration
│   │   ├── admitted_plan.go # Admission & module selection
│   │   ├── module_sync.go # Runtime module channel & update gate
│   │   ├── scribe_phase.go # Vulnerability-phase Scribe integration
│   │   ├── factory.go     # Tool factory
│   │   ├── strategies.go  # Scan strategies
│   │   ├── utils.go       # Helper functions
│   │   └── worker_pool.go # Parallel execution
│   ├── gitref/            # Exec-free git HEAD reader
│   ├── nse/               # NSE script & module repo management
│   ├── scribe/            # Embedded Scribe Lua runtime & catalog
│   └── templates/         # Template management
├── modules/
│   ├── nmap/              # Nmap integration
│   │   └── args/          # Script arguments
│   └── naabu/             # Naabu integration
├── documentation/
│   └── archive/           # Historical documentation
└── pkg/
    ├── models/            # Data models
    ├── queue/             # RabbitMQ integration
    └── store/             # ValKey integration
```

### Building

```bash
# In container
docker exec sirius-engine bash -c "cd /app-scanner && go build ."

# Local (requires Go 1.21+)
cd /Users/oz/Projects/Sirius-Project/minor-projects/app-scanner
go build .
```

### Testing

```bash
# Run specific test
go run cmd/scan-full-test/main.go

# Validate NSE scripts
go run cmd/validate-nse-fix/main.go
```

## Configuration

### Environment Variables

```bash
# RabbitMQ
RABBITMQ_HOST=sirius-rabbitmq
RABBITMQ_PORT=5672
RABBITMQ_QUEUE=scan_requests

# ValKey (Redis)
VALKEY_ADDR=sirius-valkey:6379

# API
GO_API_URL=http://sirius-go-api:8080

# Scanning & Module Channel
NMAP_PATH=/usr/bin/nmap
NSE_BASE_PATH=/sirius-scripts
NSE_REPO_URL=https://github.com/SiriusScan/sirius-scripts.git
NSE_REPO_REF=main
NSE_SYNC_INTERVAL=1h
NSE_AUTO_UPDATE=true
NSE_FETCH_TIMEOUT=60s
NSE_SCRIPTS_DIR=/opt/sirius/nse/sirius-scripts
```

### Runtime Module Updates & Scribe Phase

- At startup (bounded wait so scan intake never blocks indefinitely on the network), on `NSE_SYNC_INTERVAL` (`0` disables), and on a `scan_control` RabbitMQ message `{"action":"sync_modules","timestamp":"<RFC3339>"}`, the scanner fetches `NSE_REPO_URL` (`NSE_REPO_REF`), validates the fetched manifests before activating the new revision, updates the working tree between scans, and refreshes ValKey (`nse:manifest`, `nse:script:<id>`, `scribe:manifest`, `scribe:module:<id>`). Set `NSE_AUTO_UPDATE=false` for air-gapped operation.
- Templates select NSE scripts by name, Scribe modules with `scribe:<id>`, `*` for wildcard selection, or `sirius:defaults` to opt a custom template into repository default modules (`defaults.json` and Scribe modules with `enabled_by_default: true`).
- During the vulnerability phase, selected Scribe (`sirius`-dialect Lua) modules run after Nmap using Nmap `-sV` service facts (or enumerated ports) and store findings under scan source `scribe`. See [`internal/nse/README.md`](internal/nse/README.md) and [`internal/scribe/README.md`](internal/scribe/README.md).

## Troubleshooting

### Scans Taking Too Long

**Symptom:** Scan runs for 10+ minutes  
**Cause:** Scanning too many ports  
**Solution:**

1. Enable `enumeration` scan type to find open ports first
2. Use protocol-specific port ranges (see [PORT-RANGE-OPTIMIZATION.md](PORT-RANGE-OPTIMIZATION.md))
3. Avoid `port_range: "1-65535"` unless necessary

### No Ports Discovered

**Symptom:** "No ports discovered and no port_range - skipping"  
**Cause:** Target has no open ports OR enumeration failed  
**Solution:**

1. Verify target is accessible: `docker exec sirius-engine ping <target>`
2. Check firewall rules
3. Add fallback `port_range` in template

### Nmap Errors

**Symptom:** "failed to build script flag" or "no port range specified"  
**Cause:** Template misconfiguration  
**Solution:**

1. Ensure template has `enabled_scripts` or `port_range`
2. Check NSE scripts are valid: `go run cmd/validate-nse-fix/main.go`
3. Review scanner logs: `docker logs sirius-engine`

## Documentation

- [SCAN-TYPES.md](SCAN-TYPES.md) - Canonical scan types reference
- [PORT-RANGE-OPTIMIZATION.md](PORT-RANGE-OPTIMIZATION.md) - Port range recommendations
- [internal/nse/README.md](internal/nse/README.md) - Runtime module channel and NSE catalog sync
- [internal/scribe/README.md](internal/scribe/README.md) - Embedded Scribe runtime and module contract

### Archived (Historical)

- [documentation/archive/ARCHITECTURAL-FIX-PORT-PIPELINE.md](documentation/archive/ARCHITECTURAL-FIX-PORT-PIPELINE.md) - Historical implementation details
- [documentation/archive/PORT-PIPELINE-IMPLEMENTED.md](documentation/archive/PORT-PIPELINE-IMPLEMENTED.md) - Original pipeline implementation

## Key Design Principles

1. **General Purpose** - No protocol-specific hardcoded logic
2. **Discovery-Driven** - Nmap scans discovered ports, not arbitrary ranges
3. **Template-Based** - Users control scan behavior via templates
4. **Performance-Focused** - Only scan what's necessary
5. **Observable** - Comprehensive logging and audit trails
6. **Modular** - Fingerprint phase ready for ping++ integration

---

**Built with:** Go, Nmap, Naabu, RabbitMQ, ValKey
