# NSE (Nmap Script Engine) Package

For the current cross-component ownership, deletion, atomic update, and isolated
functional-test contract, see [NSE catalog consistency](../../documentation/nse-catalog-consistency.md).

This package manages NSE scripts in the Sirius Scanner, providing a robust synchronization system between local scripts, a global ValKey store, and Git repositories. The system ensures consistent script management across Docker containers while maintaining script integrity and version control.

## Core Components

### 1. Directory Structure

```
/opt/sirius/nse/               # Base directory in Docker
├── manifest.json            # Repository list manifest
├── sirius-nse/             # Repository directory
│   ├── manifest.json      # Repository manifest
│   └── scripts/          # NSE scripts directory
│       └── vulners.nse  # Example script
```

### 2. Manifest System

The NSE system uses several types of manifests that work together:

1. **Repository List Manifest** (`manifest.json`)

   - Lists all NSE script repositories
   - Example:

   ```json
   {
     "repositories": [
       {
         "name": "sirius-nse",
         "url": "https://github.com/SiriusScan/sirius-nse.git"
       }
     ]
   }
   ```

2. **Repository Manifest** (`<repo>/manifest.json`)

   - Source of truth for script definitions
   - Contains script metadata and paths
   - Example:

   ```json
   {
     "name": "sirius-nse",
     "version": "0.1.0",
     "description": "NSE scripts for Sirius",
     "scripts": {
       "vulners": {
         "name": "vulners",
         "path": "scripts/vulners.nse",
         "protocol": "*"
       }
     }
   }
   ```

3. **Global Manifests** (ValKey)

   - `nse:repo-manifest` - Global repository list
   - `nse:manifest` - Global script manifest
   - Take precedence over local manifests
   - Enable cross-container synchronization

4. **Local Manifests** (Memory)
   - Working copies in each container
   - Synchronized with global manifests
   - Used for script execution

### 3. Synchronization System

The sync system follows a priority-based approach:

```
Global ValKey > Local Files > Built-in Defaults
```

Key features:

- Automatic initialization of empty manifests
- Built-in repository list as fallback
- Preservation of script content during syncs
- Proper error handling for missing scripts
- Atomic updates to prevent partial states

### 3a. Runtime module updates

The scanner keeps the module repository (`NSE_BASE_PATH`, a git checkout of
`sirius-nse`) current without an image rebuild. Each **cycle**:

1. `git fetch --no-tags <NSE_REPO_URL> <NSE_REPO_REF>` with a hard timeout
   (60s), `GIT_TERMINAL_PROMPT=0` and `-c safe.directory=<path>`. The fetch runs
   outside any lock and never touches the working tree. `NSE_REPO_URL` wins
   over the checkout's `origin` remote.
2. If the fetched commit differs from `HEAD`, and only while **no scan is
   executing** in this process (the cycle waits up to 2 minutes for running
   scans, then gives up until the next trigger): detach `HEAD` and
   `git reset --hard <fetched commit>`. `git clean` is never run, so untracked
   files (user-created scripts materialized by the sync) survive. The whole tree
   is updated, including `defaults.json` and `scribe/`.
3. Re-sync the catalog into ValKey (`nse:manifest`, `nse:script:<id>`), re-run
   system-template initialization, then run every hook registered with
   `ScanManager.RegisterModuleSyncHook`. New scans wait for this short critical
   section.
4. Log one line: old commit, new commit, scripts added/updated/kept/skipped and
   duration.

Triggers: process startup (always syncs, even when the fetch fails), every
`NSE_SYNC_INTERVAL`, and the `scan_control` message
`{"action":"sync_modules","timestamp":"<RFC3339>"}` (no `scan_id`; requests
while one is pending are coalesced). Any failure (offline, DNS, auth, timeout,
not a git repository) is a warning; the existing tree stays in use.
`ScanManager.ModuleRepoCommit()` returns the checked-out commit.

| Variable | Default | Meaning |
| --- | --- | --- |
| `NSE_REPO_URL` | `https://github.com/SiriusScan/sirius-nse.git` | Fetch source |
| `NSE_BASE_PATH` | `/sirius-nse` | Module repository checkout |
| `NSE_REPO_REF` | `main` | Branch, tag or commit to follow |
| `NSE_SYNC_INTERVAL` | `1h` | Go duration between checks; `0` disables the periodic check |
| `NSE_AUTO_UPDATE` | `true` | `false` disables every network fetch (air-gapped installs) |

Without a volume, a recreated container starts from the commit baked into the
image and catches up on its startup cycle.

### 3b. Repository content vs. user edits

Script envelopes (`nse:script:<id>`) record `repoSha256`, the SHA-256 of the
last body the repository provided, and `repoCommit`, the commit it came from
(both optional; older envelopes have neither). When the repository body
differs from the stored body:

- **Hash present**: if the stored body still hashes to `repoSha256` the user
  never edited it, so the repository body replaces it in ValKey and on disk.
  Otherwise the user's body is kept (and rewritten to disk, as before).
- **No hash (legacy envelope)**: the stored body is treated as unedited only if
  it equals the file at the commit checked out before this update
  (`git show <old>:<path>`). Otherwise it is kept.
- **Downgrade guard**: if the stored body came from a commit that is not an
  ancestor of the checked-out tree and the tree was not just fetched (for
  example a recreated container that is offline), the stored body is kept.
- Entries explicitly owned by the UI (`source.type` other than `repository`)
  never take repository content.

Equal bodies are stamped with the repository hash so later updates can
recognise them. UI edits keep the old `repoSha256`, so they are detected.

### 3c. Invalid manifest entries

A manifest entry with an invalid ID, an unsafe or symlinked path, a missing or
empty file, or a duplicate canonical ID (all colliding entries) is skipped and
logged individually; the rest of the catalog still syncs and a skipped entry
keeps whatever was already published for it. Repository-level problems (bad
repository name, unreadable `manifest.json`) still fail the sync so a broken
checkout never prunes published entries.

### 4. ValKey Integration

Key naming convention:

- `nse:repo-manifest` - Global repository list storage
- `nse:manifest` - Global script manifest storage
- `nse:script:<script_name>` - Script content storage

## Usage

### Basic Initialization

```go
// Create a repo manager with Docker path
repoManager := nse.NewRepoManager("/opt/sirius/nse/sirius-nse", repoURL)

// Create a sync manager
syncManager := nse.NewSyncManager(repoManager, kvStore)

// Synchronize repositories and scripts
err := syncManager.Sync(context.Background())
```

### Script Content Management

```go
// Update script content
err := syncManager.updateScriptContent(ctx, "vulners", &ScriptContent{
    Content: scriptContent,
    Metadata: Metadata{
        Author:      "Author Name",
        Tags:        []string{"vulnerability"},
        Description: "Script description",
    },
    UpdatedAt: time.Now().Unix(),
})
```

## Error Handling

The system implements comprehensive error handling:

1. **ValKey Errors**

   - Handles "nil message" errors for missing keys
   - Provides initialization for missing manifests
   - Preserves error context through wrapping

2. **File System Errors**

   - Handles missing directories
   - Manages file permissions
   - Provides cleanup for legacy paths

3. **Repository Errors**

   - Graceful handling of repository failures
   - Continues processing other repositories on error
   - Clear error messages for troubleshooting

4. **Synchronization Errors**
   - Graceful handling of missing scripts
   - Clear error messages for troubleshooting
   - Proper context preservation

## Testing

Run the NSE test program to verify the setup:

```bash
docker exec -it sirius-engine go run cmd/nse-test/main.go
```

The test program:

- Verifies ValKey connectivity
- Tests repository manifest synchronization
- Tests script manifest synchronization
- Validates script content management
- Checks directory structure
- Cleans up legacy paths

## Best Practices

1. **Docker Environment**

   - Always use `/opt/sirius/nse` as the base path
   - Ensure proper permissions (755 for directories)
   - Clean up legacy directories when found

2. **Repository Management**

   - Use the built-in repository list as a fallback
   - Let ValKey repository manifest take precedence
   - Handle repository failures gracefully

3. **Manifest Management**

   - Let global manifests take precedence
   - Initialize empty manifests when missing
   - Preserve script metadata during syncs

4. **Error Handling**

   - Check ValKey connectivity first
   - Validate paths before operations
   - Log meaningful error messages

5. **Synchronization**
   - Always sync before script execution
   - Verify script content after updates
   - Handle missing scripts gracefully
