# KeyProtect CryptoUnit Go SDK - API

This package provides a simplified, secure Go interface to KeyProtect Dedicated CryptoUnits.

## Overview

This is the **public API** for the KeyProtect Dedicated keyprotect-dedicated Go wrapper. The actual implementation is packaged separately as platform-specific prebuilt artifacts while maintaining ease of use.

> Current packaging contract: the public module remains source-only, while the build pipeline publishes standardized platform archives containing redistributed prebuilt Go archive artifacts and vendor libraries for future integration.

## Installation

### Simple Installation (Recommended)

The easiest way to use this package is via `go get`. The shared libraries are **automatically included** with the module:

```bash
# Install the package (includes embedded shared libraries)
go get github.com/IBM/keyprotect-go-client/dedicated

# Use in your project - NO CGO REQUIRED!
# The libraries are automatically found at runtime
```

**Key Benefits:**

- ✅ **No CGO required** - Pure Go builds for consumers
- ✅ **Fast builds** - Compiles in seconds, not minutes
- ✅ **Easy cross-compilation** - Standard Go tooling works
- ✅ **Automatic library loading** - No manual setup needed

### How It Works

The module includes precompiled shared libraries for all supported platforms in `internal/lib/`:

- `linux-amd64/ibmkmscrypto.so.${VERSION}`
- `darwin-arm64/ibmkmscrypto.${VERSION}.dylib`
- `windows-amd64/ibmkmscrypto.dll`

At runtime, the package automatically finds and loads the correct library for your platform using [purego](https://github.com/ebitengine/purego).

### Advanced: Custom Library Location

If you need to use a custom library version, set the environment variable:

```bash
export KEYPROTECT_LIB_PATH=/path/to/custom/libs
```

## Quick Start

### Using the Go API

```go
package main

import (
    "os"
    "fmt"
    "log"

    "github.com/IBM/go-sdk-core/v5/core"
    keyprotect_dedicated "github.com/IBM/keyprotect-go-client/dedicated"
)

func main() {
  iamAPIKey, apiKeyFound := os.LookupEnv("IBMCLOUD_API_KEY")

 // Create client configuration
 config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
  URL:         "https://<instance_id>.api.st.<region>.kms.appdomain.cloud",
  Authenticator: &core.IamAuthenticator{
   ApiKey: iamAPIKey,
   URL:    "https://iam.cloud.ibm.com",
  },
 }

 // Create new client
 client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
 if err != nil {
  log.Fatalf("Failed to create client: %v", err)
 }
 defer disconnect ()

 // Initialize all cryptounits
 rootKeySpec, err := keyprotect_dedicated.NewSignatureKeyRequest(
  "signature.key",
  "",
  "ADMIN",
  false,
 )
 if err != nil {
  log.Fatalf("error creating signature key request: %s", err)
 }

 mbkSpec, err := keyprotect_dedicated.NewMasterKeyPartsSpec(
  2,
  "IFHLSM",
  []string{
   "mbk-1.key#abcd12",
   "mbk-2.key#abcd12",
  },
  false,
 )
 if err != nil {
  log.Fatalf("error creating NewMasterKeyPartsSpec  request: %s", err)
 }

 err = client.InitializeCryptoUnits(context.Background(), rootKeySpec, nil, nil, mbkSpec, instanceID)
 if err != nil {
  log.Fatalf("Failed to initialize cryptounits: %v", err)
 }

 // Get crypto units
 fmt.Println("Listing crypto units...")
 units, _, err := client.ListCryptoUnits(defaultSettings)
 if err != nil {
  log.Fatalf("Failed to list crypto units: %v", err)
 }

 fmt.Printf("Found %d crypto units:\n", len(units.CryptoUnits))

 for k, v := range units.CryptoUnits {
  fmt.Printf("index %d crypto units %v:\n", k, v)
 }

 // To connect to the first crypto unit and not initialize
 cryptoUnitID := units.CryptoUnits[0].ID

 err = client.CreateCryptoUnitSession(
  Username: "<username>", // username
  KeyFile: "<>", // key file path
  CryptoUnitID: cryptoUnitID, // crypto unit ID
  Port: 443,          // port (0 = default)
 )
 if err != nil {
  log.Fatalf("Failed to connect to crypto unit: %v", err)
 }
```

## API Reference

### Methods (on KeyProtectCryptoUnitAPI)

#### Factory Functions (Constructors)

- NewSignatureKeyRequest(filepath, passphrase, owner string, exists bool) (*SignatureKeyRequest, error)
- NewMasterKeyPartsSpec(K int, keyName string, keysharefiles []string, exists bool) (*MasterKeyPartsSpec, error)
- NewKeyProtectCryptoUnitAPIOptions(url string) (*KeyProtectCryptoUnitAPIOptions, error)
- NewKeyProtectCryptoUnitAPI(options *KeyProtectCryptoUnitAPIOptions) (service*KeyProtectCryptoUnitAPI, disconnect func(), err error)
- NewKeyProtectCryptoUnitAPIUsingExternalConfig(options *KeyProtectCryptoUnitAPIOptions) (keyProtectCryptoUnitAPI*KeyProtectCryptoUnitAPI, disconnect func(), err error)

#### Configuration & Setup

- SetDefaultHeaders(headers http.Header) - Sets default HTTP headers
- GetServiceURL() string - Gets the service URL
- SetLogger(logger core.Logger) - Sets the logger
- GetLogger() core.Logger - Gets the logger

#### Session Management

- CreateCryptoUnitSession(loginSpec *LoginSpec) error - Creates a session with a crypto unit
- GetConnectedCryptoUnits() []string - Gets list of connected crypto units
- Disconnect(cryptoUnitID string) error - Disconnects from a specific crypto unit
- DisconnectAll() - Disconnects from all crypto units
- GetSessionInfo(cryptoUnitID string) (*SessionInfo, error) - Gets session information
- GetAuthState(cryptoUnitID string) (uint32, error) - Gets authentication state

#### Crypto Unit Operations

- ListCryptoUnits() (cryptounits CryptoUnits, response *core.DetailedResponse, err error) - Lists crypto units
- ListCryptoUnitsWithContext(ctx context.Context) (crytounits CryptoUnits, response *core.DetailedResponse, err error) - Lists crypto units with context
- ClaimCryptoUnit(cryptoUnitID string, filepath string) error - Claims a crypto unit
- ClaimCryptoUnitWithContext(ctx context.Context, cryptoUnitID string, filePath string) error - Claims crypto unit with context
- ZeroizeCryptoUnit(cryptoUnitID string) error - Zeroizes a crypto unit
- ZeroizeCryptoUnitWithContext(ctx context.Context, cryptoUnitID string) error - Zeroizes crypto unit with context
- InitializeCryptoUnits(ctx context.Context, skr *SignatureKeyRequest, adminReq []*AdditionalAdminRequest, thresholdReq *ThresholdRequest, mbkspec *MasterKeyPartsSpec, instanceID string) error - Initializes crypto units (adminReq and thresholdReq are optional, pass nil to skip)
- SetThreshold(cryptoUnitID string, signatureThreshold, revocationThreshold int) error - Sets the signature and revocation thresholds of a crypto unit
- SetThresholdWithContext(ctx context.Context, cryptoUnitID string, signatureThreshold, revocationThreshold int) error - Sets thresholds with context
- GetThreshold(cryptoUnitID string) ([]CryptoUnitThreshold, error) - Gets the thresholds of all crypto units, or of one when cryptoUnitID is set
- GetThresholdWithContext(ctx context.Context, cryptoUnitID string) ([]CryptoUnitThreshold, error) - Gets thresholds with context

##### Setting thresholds

`SetThreshold` configures how many admin signatures are required to authorize commands (signature threshold) and to revoke admins (revocation threshold).

- Both values must be between `MinThreshold` (1) and `MaxThreshold` (5).
- The crypto unit must have at least `max(signatureThreshold, revocationThreshold)` admin users.
- The crypto unit must be in the `claimed` state, and you must already be connected to it with an admin user.
- The threshold can only be set once. To change it, the crypto unit must be in the `claimed` state again.
- The HSM restarts after the configuration is applied, so reconnect before running further operations on that crypto unit.

```go
err = client.SetThreshold(cryptoUnitID, 2, 2)
if err != nil {
    log.Fatalf("Failed to set threshold: %v", err)
}
```

`GetThreshold` reads the thresholds from the management API (the same list call as `ListCryptoUnits`), so it does not need a crypto unit session. A value of `0` means the threshold has not been configured on that unit; `Configured()` reports whether both values are set.

```go
// All crypto units of the instance
thresholds, err := client.GetThreshold("")
if err != nil {
    log.Fatalf("Failed to get thresholds: %v", err)
}
for _, t := range thresholds {
    fmt.Printf("%s state=%s signature=%d revocation=%d configured=%t\n",
        t.CryptoUnitID, t.State, t.SignatureThreshold, t.RevocationThreshold, t.Configured())
}

// A single crypto unit
thresholds, err = client.GetThreshold(cryptoUnitID)
```

#### User Management

- ListUsers(cryptoUnitID string) ([]UserInfo, error) - Lists users on a crypto unit
- AddUser(cryptoUnitID string, req *AddUserRequest) error - Adds a user
- AddUserWithContext(ctx context.Context, cryptoUnitID string, req *AddUserRequest) error - Adds user with context
- AddKMSUser(ctx context.Context, cryptoUnitID string) ([]UserInfo, error) - Adds a KMS user
- DeleteUser(cryptoUnitID string, username string) error - Deletes a user
- DeleteUserWithContext(ctx context.Context, cryptoUnitID string, username string) error - Deletes user with context
- Key Management
- GenerateSignatureKey(instanceID string, req *SignatureKeyRequest) error - Generates a signature key
- ListMasterKeys(cryptoUnitID string) ([]MasterKeyInfo, error) - Lists master keys
- ListMasterKeysWithContext(ctx context.Context, cryptoUnitID string) ([]MasterKeyInfo, error) - Lists master keys with context
- GenerateMasterKey(cryptoUnitID string, mbkSpec *MasterKeyPartsSpec) (string, error) - Generates a master key
- GenerateMasterKeyWithContext(ctx context.Context, cryptoUnitID string, mbkSpec *MasterKeyPartsSpec) (string, error) - Generates master key with context
- ImportMasterKey(cryptoUnitID string, mbkSpec *MasterKeyPartsSpec) error - Imports a master key
- ImportMasterKeyWithContext(ctx context.Context, cryptoUnitID string, request *MasterKeyPartsSpec) error - Imports master key with context
- ImportMasterKeyToCryptoUnits(ctx context.Context, cryptoUnitIDs []string, request *MasterKeyPartsSpec) error - Imports master key to multiple crypto units

##### Import behavior

Import writes the master key into backup slot `8` (`MBKSlotBackup`) and then active slot `3` (`MBKSlotActive`),
sending `Authenticated-Admin-Count` and per-slot `MBK-Slot` headers to the management service.

- The crypto unit must be connected with enough authenticated admins to satisfy its signature threshold
  (see `CreateCryptoUnitSession` and `LoginSpec.AdditionalAuths`). The threshold is validated client-side before
  importing; a threshold of `0` (not configured) is left to the management service to reject.
- When `MasterKeyPartsSpec.SlotNo` is `0` (unset) or `3`, `ImportMasterKeyWithContext` imports into slots `8` and `3`
  and then seeds the management service record. If only the seeding fails, the returned error wraps
  `ErrMBKSeedFailed`; run `SyncMasterKeyRecord` to seed the record. Any other `SlotNo` imports into that slot only and
  does not seed. A negative `SlotNo` is rejected.
- `ImportMasterKeyToCryptoUnits` treats `ErrMBKSeedFailed` as a warning (logs it without returning an error).
- Import detaches from caller context cancellation while keeping context values (auth tokens, headers) so in-flight
  HSM writes are not interrupted.

#### Master Key Rotation

- GetMasterKeyState(cryptoUnitID string) (*CryptoUnitMBKState, error) - Reads the master key state held by the management service (hash, rotation count, import flags, backup slot details). Needs no session, so it suits a Terraform read.
- GetMasterKeyStateWithContext(ctx context.Context, cryptoUnitID string) (*CryptoUnitMBKState, error) - Same, with context
- RotateMasterKey(cryptoUnitID string, spec *MasterKeyPartsSpec) (*MBKRotationResult, error) - Rotates the master key of one crypto unit
- RotateMasterKeyWithContext(ctx context.Context, cryptoUnitID string, spec *MasterKeyPartsSpec) (*MBKRotationResult, error) - Same, with context
- RotateMasterKeyOnCryptoUnits(ctx context.Context, cryptoUnitIDs []string, spec *MasterKeyPartsSpec) ([]MBKRotationResult, error) - Rotates several crypto units of an instance sequentially, stopping at the first failure and returning results for units already rotated
- SyncMasterKeyRecord(cryptoUnitID string) (*RecordSyncResult, error) - Seeds or repairs the management service record from the HSM
- SyncMasterKeyRecordWithContext(ctx context.Context, cryptoUnitID string) (*RecordSyncResult, error) - Same, with context
- SyncMasterKeyRecordOnCryptoUnits(ctx context.Context, cryptoUnitIDs []string) ([]RecordSyncResult, error) - Same for several crypto units

##### Prerequisites

- **Existing key shares**: Rotation never generates key shares; generate them first with `GenerateMasterKey`.
  `spec.KeyShareFiles` must list at least 2 distinct existing files in `"filepath#passphrase"` format, with no blank
  entries, leading/trailing whitespace, commas, or directories.
- **Active sessions & quorum**: The client must be connected to every target crypto unit before rotation starts,
  with enough authenticated admins to satisfy each unit's signature threshold (see `CreateCryptoUnitSession` and
  `LoginSpec.AdditionalAuths`). Quorum is checked client-side **before** Step 0 (preflight) so a quorum failure does
  not lock the crypto unit; a threshold of `0` (not configured) is left to the management service to reject.
- **Key file admins only**: Smart card admins are not supported by this client; use key file based admins.

##### Rotation Flow & Backup Slot Cycle

1. **Initial Import (`rotation_count = 0`)**: Backup key is imported into Slot `8` (`MBKSlotBackup`) and active key into Slot `3` (`MBKSlotActive`).
2. **Backup Slot Cycle**: Subsequent rotations cycle through 5 backup slots in fixed order: `9 -> 10 -> 11 -> 12 -> 8` (indexed by `rotation_count % 5`):
   - **Rotation 1** (`count: 0 -> 1`): Targets backup **Slot 9**
   - **Rotation 2** (`count: 1 -> 2`): Targets backup **Slot 10**
   - **Rotation 3** (`count: 2 -> 3`): Targets backup **Slot 11**
   - **Rotation 4** (`count: 3 -> 4`): Targets backup **Slot 12**
   - **Rotation 5** (`count: 4 -> 5`): Wraps back to overwrite backup **Slot 8**
   - **Rotation 6+**: Wraps back to **Slot 9** and continues the cycle.
3. **Execution Steps**:
   - **Quorum Check**: Validates that the session's authenticated admin count meets the unit's signature threshold before locking the unit.
   - **Step 0 (CMS Preflight & Lock)**: Calls `POST /api/v1/crypto_units/{id}/master_key/rotate` to validate state and lock the unit (`allow_import=false`, `is_import_successful=false`).
   - **Step 1 (Backup Slot Import)**: Imports the new key shares into the target backup slot (with `Authenticated-Admin-Count` and `Is-Rotate: true` headers). If this fails, the preflight lock is released (`aborted=true`) and the active key remains unchanged.
   - **Step 2 (Active Slot Import)**: Imports the same key shares into active Slot `3`. If this fails, the HSM is left partial, the lock remains set, and `ErrMBKRotationIncomplete` is returned.
   - **Step 3 (Read Back & Verification)**: Reads slot hashes from the HSM and confirms active Slot `3` is present and matches one of the backup slots (`8`–`12`).
   - **Step 4 (Atomic Commit)**: Commits `newHashedMK` and `slotHashes` to `POST /api/v1/crypto_units/{id}/master_key/rotate`. If the commit fails, returns `ErrMBKRecordSyncRequired` for a single unit or `ErrMBKOutOfSync` for multiple units.
4. **Recovery, Sync & Cancellation Safety**:
   - **90-Day Cooldown**: CMS enforces a minimum 90-day cooldown between rotations unless `allow_frequent_rotation` is enabled in the database, or units are in sync/recovery mode.
   - **Recrypt Safety**: Before overwriting an existing backup slot, external keys encrypted with old master keys must be re-encrypted (`ibmcloud kp crypto-unit recrypt-keys`).
   - **Multi-Unit Auto-Sync**: If crypto units have differing rotation counts, all units are rotated in sync mode (`skipValidation=true`, `baseRotationCount = leaderCount - 1`) to bring them to the leader's count.
   - **Single-Unit Partial State & Retries**: When rotating a single unit left locked with no committed rotation (`allow_import=false` and `is_import_successful=false`), `RotateMasterKey*` diagnoses the HSM instead of rotating again — returning `ErrMBKRecordSyncRequired` if Slot `3` matches the target backup slot, or releasing the lock and returning `ErrMBKRotationIncomplete` otherwise. When retrying after an unlocked failure (`is_import_successful=false`), CMS validation is skipped.
   - **Context Cancellation**: `RotateMasterKey*` and `SyncMasterKeyRecord*` detach from caller cancellation signals while preserving context values (auth tokens, headers) so in-flight HSM/CMS calls are not interrupted.

##### Record Sync (`SyncMasterKeyRecord*`)

`SyncMasterKeyRecord*` reads slot hashes from the HSM and returns a `RecordSyncResult` whose `Action` is one of:

- `RecordSyncActionSeeded` (`"seeded"`): `HashedMBK` was nil/empty and backup Slot `8` exists; seeds the initial record without changing `rotation_count` or import flags.
- `RecordSyncActionRepaired` (`"repaired"`): Single-unit instance left locked (`allow_import=false`, `is_import_successful=false`) where active Slot `3` matches the target backup slot; repairs the CMS record.
- `RecordSyncActionNoOp` (`"no-op"`): The record is already up to date, or a partial rotation did not finish on the HSM.

```go
spec := &dedicated.MasterKeyPartsSpec{
    KeyShareFiles: []string{"mk-share1.key#pass1", "mk-share2.key#pass2"},
}

state, err := client.GetMasterKeyState(cryptoUnitID)
// state.RotationCount, state.HashedMBK, state.BackupSlotNumber, state.BackupSlotHash, ...

results, err := client.RotateMasterKeyOnCryptoUnits(ctx, cryptoUnitIDs, spec)
switch {
case errors.Is(err, dedicated.ErrMBKRecordSyncRequired):
    // HSM rotated, database not updated (single crypto unit): call SyncMasterKeyRecord
    syncRes, err := client.SyncMasterKeyRecord(cryptoUnitIDs[0])
    // syncRes.Action, syncRes.RotationCount, syncRes.Message
case errors.Is(err, dedicated.ErrMBKOutOfSync), errors.Is(err, dedicated.ErrMBKRotationIncomplete):
    // run the rotation again, it recovers or syncs the crypto units
}
```

| Error | Meaning | Recovery |
| --- | --- | --- |
| `ErrMBKRotationIncomplete` | The HSM state is partial or could not be confirmed | Run the rotation again |
| `ErrMBKRecordSyncRequired` | The rotation finished on the HSM but the database was not updated (single crypto unit) | `SyncMasterKeyRecord` |
| `ErrMBKOutOfSync` | The database commit failed with several crypto units, so their rotation counts differ | Run the rotation again |
| `ErrMBKSeedFailed` | Import succeeded but the database record was not seeded | `SyncMasterKeyRecord` |

#### Audit

- GetAuditLog(cryptoUnitID string) (*AuditLog, error) - Gets audit log

## Platform Support

- Linux (amd64)
- macOS (Apple Silicon)
- Windows (amd64)

## Requirements

### For Consumers (Using the Package)

- **Go 1.21 or later**
- **No CGO required** - `CGO_ENABLED=0` works fine!
- **No C compiler needed** - Pure Go builds

### For Maintainers (Building the Package)

- Go 1.21 or later
- CGO enabled (`CGO_ENABLED=1`)
- GCC or compatible C compiler
- Platform-specific toolchains for cross-compilation

### Runtime Dependencies

- Shared libraries are self-contained (OpenSSL 1.1 statically linked)
- No external dependencies required

## Support

For support, please contact:

- Email: <support@ibm.com>
- Documentation: <https://cloud.ibm.com/docs/key-protect>

## License

This software is provided under the IBM license agreement. Refer to the LICENSE file for terms and conditions.

### v1.0.0 (2026-04-10)

- Initial release
- Support for initializing KeyProtect Dedicated CryptoUnits
- Pre-compiled binaries for all major platforms
