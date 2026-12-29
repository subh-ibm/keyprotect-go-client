package dedicated

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
	"unsafe"

	"github.com/IBM/go-sdk-core/v5/core"
)

// StateInfo represents the current state of the HSM
type SessionInfo struct {
	CryptoUnitID string
	UserName     string
	AuthState    uint32
}

func (s *SessionInfo) String() string {
	return fmt.Sprintf("SessionInfo{CryptoUnitID: %s, UserName: %s, AuthState: 0x%08x}",
		s.CryptoUnitID, s.UserName, s.AuthState)
}

// UserAttributes represents parsed HSM user attributes
type UserAttributes struct {
	// A[] - Application-depending attributes (e.g., CXI_GROUP=SLOT_0007)
	ApplicationAttrs map[string]string

	// H[] - Non-default hash algorithms (e.g., SHA-256)
	HashAlgorithm string

	// Z[] - Counter for consecutively failed authentication attempts
	FailedAuthCount int

	// L[] - PKCS#11 slot label
	SlotLabel string

	// I[] - User authentication state (0=can perform commands, 1=must change password)
	AuthState int

	// Raw - Original unparsed attribute string
	Raw string
}

// UserInfo represents information about an HSM user
type UserInfo struct {
	Username    string
	Permissions uint32
	Mechanism   string
	Attributes  UserAttributes
}

// CryptoUserMetadata represents metadata for a KMS crypto user
type CryptoUserMetadata struct {
	Username  string `json:"user_name"`
	PublicKey string `json:"public_key"`
	SlotID    int    `json:"slot_id"`
}

// AddUserRequest contains parameters for adding a new user
type AddUserRequest struct {
	Username   string
	Permission uint32
	Mechanism  string // "hmacpwd", "rsasign", or "ecdsa"
	CredHash   string //
	Attributes string // Optional attributes
	Token      string // Authentication token
}

// GenerateKeyRequest contains parameters for key generation
type GenerateKeyRequest struct {
	KeySpec     string // Key specification (file path or smart card identifier)
	KeySizeBits uint32 // Key size in bits (e.g., 2048, 3072, 4096)
	Owner       string // Key owner identifier
}

// SignatureKeyRequest contains parameters for signature key generation
type SignatureKeyRequest struct {
	// FilePath is the path where the signature key file will be saved
	// Must be 1-255 characters and point to an existing directory
	FilePath string

	// Passphrase is optional encryption for the key file
	// If provided, must be 4-255 characters
	// Empty string means no passphrase
	Passphrase string

	// Algorithm specifies the key algorithm
	// Currently only "RSA-2048" is supported
	Algorithm string

	// Owner is the optional key owner identifier passed to the underlying key generation call
	Owner string

	// Exists dictates if the signature key is an existing file from the FilePath
	Exists bool

	// QuorumSigner marks the administrator as a quorum signer. Only quorum
	// signers authenticate the session opened after the threshold is set.
	QuorumSigner bool
}

// keyFileSpec returns the key file in "filepath#passphrase" form.
// The passphrase part is empty when none was provided.
func (r *SignatureKeyRequest) keyFileSpec() string {
	return r.FilePath + "#" + r.Passphrase
}

func NewSignatureKeyRequest(filepath, passphrase, owner string, exists, quorumSigner bool) (*SignatureKeyRequest, error) {
	err := validateFileSyntax(filepath)
	if err != nil {
		return nil, err
	}
	rootKeySpec := &SignatureKeyRequest{
		FilePath:     filepath,
		Passphrase:   passphrase,
		Algorithm:    SigKeyAlgorithmRSA2048,
		Owner:        owner,
		Exists:       exists,
		QuorumSigner: quorumSigner,
	}
	if err := validateSignatureKeyRequest(rootKeySpec); err != nil {
		return nil, err
	}
	return rootKeySpec, nil
}

// Signature key validation constants
const (
	SigKeyPassphraseMinLength = 4
	SigKeyPassphraseMaxLength = 255
	SigKeyFilePathMinLength   = 1
	SigKeyFilePathMaxLength   = 255
	SigKeyAlgorithmRSA2048    = "RSA-2048"
)

// Master key share validation constants
const (
	KeysharePassphraseMinLength = 6
	KeysharePassphraseMaxLength = 255
	KeyshareFilePathMinLength   = 1
	KeyshareFilePathMaxLength   = 255
)

type contextKey string

const headersKey contextKey = "request-headers"

// MasterKeyInfo represents information about a Master Backup Key
type MasterKeyInfo struct {
	Slot           string // Slot number where the MBK is stored
	Name           string // Name of the MBK
	Len            string // Length of the key in bytes
	Algo           string // Algorithm (e.g., "AES")
	Type           string // Type (e.g., "SHARE")
	K              string // Threshold parameter (minimum shares needed)
	GenerationDate string // Date when the key was generated
	KeyCheckValue  string // Key check value for verification
}

// MasterKeyRequest contains parameters for generating a Master Backup Key
type MasterKeyRequest struct {
	// KeySpec specifies the key specification (e.g., file path or identifier)
	KeySpec string

	// KeyType specifies the type of key (e.g., "RSA", "AES")
	KeyType string

	// KeyLength specifies the key length in bits
	KeyLength int

	// N is the threshold parameter (minimum number of key parts required)
	N uint8

	// K is the total number of key parts to generate
	K uint8

	// KeyName is the name/identifier for the generated MBK
	KeyName string
}

// MasterKeyPartsSpec represents a key specification for generating a Master Key as parts
type MasterKeyPartsSpec struct {
	// K is the threshold parameter (minimum number of key parts required)
	K uint8

	// KeyName is the name/identifier for the generated MBK
	KeyName string

	// KeyShareFiles is a slice of MBK key part file specifications with passphrases
	// Format: []string{"filepath_0.key#passphrase", "filepath_1.key#passphrase"}
	// This will be converted to comma-separated string
	KeyShareFiles []string

	// Exists determines if the master key parts files in KeyShareFiles are existing files.
	Exists bool
}

// NewMasterKeyPartsSpec creates a NewMasterKeyPartsSpec for the client
//
// k is the threshold parameter (minimum number of key parts required)
//
// keyName is the name/identifier for the generated MBK
//
// keyShareFiles is a slice of MBK key part file specifications with passphrases
// Format: []string{"filepath_0.key#passphrase", "filepath_1.key#passphrase"}
//
// shouldGen is a bool to determine to use the existing files specified in
// the keysharefiles field
func NewMasterKeyPartsSpec(k int, keyName string, keysharefiles []string, exists bool) (*MasterKeyPartsSpec, error) {
	// Validate K is within uint8 range
	if k < 0 || k > 255 {
		return nil, fmt.Errorf("k value %d is out of range (0-255)", k)
	}
	mkps := &MasterKeyPartsSpec{
		K:             uint8(k),
		KeyName:       keyName,
		KeyShareFiles: keysharefiles,
		Exists:        exists,
	}
	if err := validateMasterKeyPartsSpec(mkps); err != nil {
		return nil, err
	}
	return mkps, nil
}

// ImportMasterKeyResult represents the result of importing an MBK to a crypto unit
type ImportMasterKeyResult struct {
	CryptoUnitID string
	Error        error
}

// AuditLog represents the HSM audit log
type AuditLog struct {
	Entries []AuditEntry
	Raw     string
}

// AuditEntry represents a single audit log entry
type AuditEntry struct {
	Timestamp string
	User      string
	Action    string
	Result    string
	Details   string
}

// ReturnFormat flags for response formatting
const (
	RetFormatHR   = 0x00000001 // Human readable response
	RetFormatHex  = 0x00000002 // HEX Encoded HR response
	RetFormatBin  = 0x00000004 // Byte array (raw response from device)
	RetFormatXML  = 0x00000010 // XML formatted response
	RetFormatJSON = 0x00000020 // JSON formatted response
	RetFormatAlt  = 0x00000040 // Alternate format (command-specific)
)

// KeyType constants
const (
	KeyTypeRSA   = 1
	KeyTypeECDSA = 2
)

// HSM Filesystem constants
const (
	HSMFsAll   = 0
	HSMFsNVRAM = 1
	HSMFsFlash = 2
)

// Master Key slot constants
const (
	// mainMasterKeySlot is the HSM slot holding the active Master Key.
	mainMasterKeySlot = 3
	// backupMasterKeySlot is the HSM slot holding the backup copy of the Master Key
	// written during the initial import.
	backupMasterKeySlot = 8
)

// Threshold configuration constants
const (
	// MinThreshold and MaxThreshold bound the signature and revocation threshold values
	MinThreshold = 1
	MaxThreshold = 5

	// AdminPermission is the permission value of an HSM admin user
	AdminPermission uint32 = 0x22000000

	// ThresholdPublicKeyFile is the file name used for the alternate module signing public key
	ThresholdPublicKeyFile = "altmdsign-pub.key"
	// ThresholdSignedCfgFile is the file name used for the Utimaco Signed Configuration File
	ThresholdSignedCfgFile = "cmds.scf"
)

// ThresholdConfigResponse is the response of the threshold configuration API
type ThresholdConfigResponse struct {
	// PublicKeyContent is the base64 encoded alternate module signing public key
	PublicKeyContent string `json:"public_key_content"`
	// SignedConfigContent is the base64 encoded Utimaco Signed Configuration File
	SignedConfigContent string `json:"signed_config_content"`
	SignatureThreshold  int    `json:"signature-threshold"`
	RevocationThreshold int    `json:"revocation-threshold"`
}

// ThresholdRequest contains the quorum configuration of a crypto unit
// (a `threshold` block).
type ThresholdRequest struct {
	// SignatureThreshold is the number of admin signatures required to
	// authorize a command. Must be between MinThreshold and MaxThreshold.
	SignatureThreshold int

	// RevocationThreshold is the number of admin signatures required to
	// revoke an admin. Must be between MinThreshold and MaxThreshold.
	RevocationThreshold int
}

// NewThresholdRequest creates a ThresholdRequest (a `threshold` block) after
// validating that both values are within MinThreshold and MaxThreshold.
func NewThresholdRequest(sigThreshold, revThreshold int) (*ThresholdRequest, error) {
	if err := validateThreshold(sigThreshold, revThreshold); err != nil {
		return nil, err
	}

	return &ThresholdRequest{
		SignatureThreshold:  sigThreshold,
		RevocationThreshold: revThreshold,
	}, nil
}

// AdditionalAdminRequest describes an additional administrator (an
// `additional_admin` block). The key file is generated when Exists is false,
// otherwise the existing file at FilePath is used.
type AdditionalAdminRequest struct {
	// Name is the administrator name, also used as the key owner
	Name string

	// FilePath is the path of the admin signature key file
	FilePath string

	// Passphrase is the optional passphrase of the key file (see SignatureKeyRequest)
	Passphrase string

	// Exists dictates if the key file at FilePath already exists
	Exists bool

	// QuorumSigner marks the administrator as a quorum signer
	QuorumSigner bool
}

// keyFileSpec returns the admin key file in "filepath#passphrase" form.
// The passphrase part is empty when none was provided.
func (r *AdditionalAdminRequest) keyFileSpec() string {
	return r.FilePath + "#" + r.Passphrase
}

// NewAdditionalAdminRequest creates and validates an AdditionalAdminRequest.
func NewAdditionalAdminRequest(name, filepath, passphrase string, exists, quorumSigner bool) (*AdditionalAdminRequest, error) {
	if name == "" {
		return nil, errors.New("additional admin name cannot be empty")
	}
	req := &AdditionalAdminRequest{
		Name:         name,
		FilePath:     filepath,
		Passphrase:   passphrase,
		Exists:       exists,
		QuorumSigner: quorumSigner,
	}
	if _, err := req.SignatureKeyRequest(); err != nil {
		return nil, fmt.Errorf("additional admin %q: %w", name, err)
	}
	return req, nil
}

// SignatureKeyRequest returns the validated SignatureKeyRequest for this
// administrator's key file, so it can be passed to GenerateSignatureKey.
func (r *AdditionalAdminRequest) SignatureKeyRequest() (*SignatureKeyRequest, error) {
	return NewSignatureKeyRequest(r.FilePath, r.Passphrase, r.Name, r.Exists, r.QuorumSigner)
}

// CryptoUnitClaimRequest contains parameters for claiming a crypto unit
type CryptoUnitClaimRequest struct {
	// SignatureKeyPath is the path to the signature key file generated by GenerateSignatureKey
	// The file should contain MOD and PEXP values in hexadecimal format
	SignatureKeyPath string

	// CryptoUnitIDs is an optional list of specific crypto unit IDs to claim
	// If nil or empty, all crypto units in the instance will be claimed
	CryptoUnitIDs []string
}

// CryptoUnitClaimBody contains the public key for claiming a crypto unit (internal use)
type CryptoUnitClaimBody struct {
	PublicKey string `json:"certificate"`
}

// CryptoUnitState represents the state of a crypto unit
type CryptoUnitState string

// CryptoUnit state constants
const (
	CryptoUnitStateAvailable      CryptoUnitState = "available"
	CryptoUnitStateReserved       CryptoUnitState = "reserved"
	CryptoUnitStateClaimed        CryptoUnitState = "claimed"
	CryptoUnitStateKMSAuthorized  CryptoUnitState = "kms-authorized"
	CryptoUnitStateInitialized    CryptoUnitState = "initialized"
	CryptoUnitStateKMSInitialized CryptoUnitState = "kms-initialized"
	CryptoUnitStateMarkedForDel   CryptoUnitState = "marked-for-del"
	CryptoUnitStateZeroized       CryptoUnitState = "zeroized"
	CryptoUnitStateMaintenance    CryptoUnitState = "maintenance"
)

type CryptoUnit struct {
	ID         string          `json:"id"`
	InstanceID string          `json:"instanceId"`
	State      CryptoUnitState `json:"state"`

	// SignatureThreshold and RevocationThreshold are nil until the threshold
	// has been configured on the crypto unit (see SetThreshold).
	SignatureThreshold  *int `json:"signatureThreshold,omitempty"`
	RevocationThreshold *int `json:"revocationThreshold,omitempty"`
}

// CryptoUnitThreshold is the threshold configuration of a crypto unit, as
// returned by GetThreshold. A value of 0 means the threshold is not configured.
type CryptoUnitThreshold struct {
	CryptoUnitID        string
	SignatureThreshold  int
	RevocationThreshold int
	State               CryptoUnitState
}

// Configured reports whether both thresholds have been set on the crypto unit.
func (t CryptoUnitThreshold) Configured() bool {
	return t.SignatureThreshold > 0 && t.RevocationThreshold > 0
}

type CryptoUnits struct {
	CryptoUnits []CryptoUnit `json:"crypto_units,omitempty"`
}

func (cus *CryptoUnits) IDs() []string {
	// Pre-allocate slice for performance
	ids := make([]string, len(cus.CryptoUnits))
	for i, u := range cus.CryptoUnits {
		ids[i] = u.ID
	}
	return ids
}

// LoginSpec represents the login specification for a cryptounit
type LoginSpec struct {
	// KeyFile is a key file specification with a passphrase, separated with a '#'
	// Format: "filepath_0.key#passphrase"
	KeyFile string `json:"-"`

	// The unique id given for a cryptounit
	CryptoUnitID string `json:"cryptounit_id"`

	// The port to connect to a cryptounit
	Port int `json:"port"`

	// The username to identify as
	Username string `json:"username"`

	// AdditionalAuths are extra users authenticated on the same session, so
	// commands carry the signatures of several admins (quorum). Optional.
	AdditionalAuths []AuthSpec `json:"-"`
}

// AuthSpec identifies one extra user to authenticate on a session.
type AuthSpec struct {
	// Username is the HSM user name
	Username string

	// KeyFile is a key file specification with a passphrase, separated with a '#'
	// Format: "filepath_0.key#passphrase"
	KeyFile string
}

// sessionAuth is one authenticated user of a session. A list of them is passed
// to the native CreateSessionMultiAuthC export as an array of CAuthCred.
type sessionAuth struct {
	User       string
	Keyfile    string
	Passphrase string
}

// session represents a cryptounit session
type session struct {
	id           uintptr
	CryptoUnitID string
	Username     string
	// authUsers are the users authenticated on the session (the quorum signers)
	authUsers []string
}

// newSession creates a new session object with a valid pointer and non-empty fields
func newSession(id uintptr, cuid, userName string) (*session, error) {
	if id == 0 || unsafe.Pointer(id) == nil {
		return nil, fmt.Errorf("session object cannot have a nil pointer")
	}
	if cuid == "" {
		return nil, fmt.Errorf("session object cannot contain a empty cryptounit id")
	}
	if userName == "" {
		return nil, fmt.Errorf("session object cannot an empty username")
	}
	return &session{
		id:           id,
		CryptoUnitID: cuid,
		Username:     userName,
	}, nil
}

func (s *session) String() string {
	return fmt.Sprintf("session{CryptoUnitID: %s, Username: %s}", s.CryptoUnitID, s.Username)
}

// SessionPool holds all the cryptounits sessions created
type SessionPool struct {
	mu       sync.Mutex
	sessions map[string]*session
	logger   core.Logger
}

func newSessionPool(logger core.Logger) *SessionPool {
	return &SessionPool{
		sessions: make(map[string]*session),
		logger:   logger,
	}
}

// Add inserts a valid session to a cryptounit
func (p *SessionPool) add(s *session) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	// Don't use get for add
	if s, exists := p.sessions[s.CryptoUnitID]; exists {
		return fmt.Errorf("connection to cryptounit %s exists", s.CryptoUnitID)
	}
	p.sessions[s.CryptoUnitID] = s
	return nil
}

// get will determine if there is a session to the cryptoUnitID already present
func (p *SessionPool) get(cryptoUnitID string) (*session, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s, exists := p.sessions[cryptoUnitID]
	return s, exists
}

// Disconnect will call the close session to the HSM
func (p *SessionPool) disconnect(cryptoUnitID string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	sess, exists := p.sessions[cryptoUnitID]
	if !exists {
		return nil
	}
	err := callCloseSession(sess.id)
	if err != nil {
		return err
	}
	delete(p.sessions, cryptoUnitID)
	return nil
}

// DisconnectAll will disconnect all sessions in the pool
func (p *SessionPool) disconnectAll() {
	if len(p.sessions) == 0 {
		return
	}
	p.logger.Debug("Disconnecting all cryptounit sessions")
	for id := range p.sessions {
		if err := p.disconnect(id); err != nil {
			p.logger.Error(fmt.Sprintf("Session Pool encountered a problem closing session for cryptounit %s: %s", id, err.Error()))
		}
	}
	p.logger.Info("Disconnected from all cryptounits")
}

// GetConnectedCryptoUnits will return a list of all connected crypto units
func (p *SessionPool) GetConnectedCryptoUnits() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	cryptounits := make([]string, len(p.sessions))
	for cuID := range p.sessions {
		cryptounits = append(cryptounits, cuID)
	}
	return cryptounits
}

// rotationSlots is the fixed cycle of backup slots used by rotation, indexed by
// rotation_count % 5, so consecutive rotations never overwrite the same slot.
var rotationSlots = [5]int{9, 10, 11, 12, 8}

// backupSlots are all slots that may hold a backup Master Key.
var backupSlots = []int{8, 9, 10, 11, 12}

// hsmGenerationDateLayout is the date+time format of the HSM master key list
// output. The output carries no timezone. The value is the CryptoServer clock
// at key generation, which the HSM tooling sets and reports in UTC, so
// time.Parse (which returns UTC when the layout has no zone) is correct.
const hsmGenerationDateLayout = "2006/01/02 15:04:05"

// Whitespace-separated columns of a master key list row:
//
//	slot name len algo type k YYYY/MM/DD HH:MM:SS keyCheckValue
//
// The generation date is two fields (date and time), so a full row has 9.
const (
	masterKeyColSlot = iota
	masterKeyColName
	masterKeyColLen
	masterKeyColAlgo
	masterKeyColType
	masterKeyColK
	masterKeyColDate
	masterKeyColTime
	masterKeyColKeyCheckValue

	// masterKeyListFields is the number of fields of a full row.
	masterKeyListFields
)

// masterKeyListMinFields is the number of fields of a row without a key check
// value; shorter lines are not master key rows.
const masterKeyListMinFields = masterKeyColKeyCheckValue

// Actions reported by SyncMasterKeyRecord.
const (
	RecordSyncActionSeeded   = "seeded"   // hashed_mk written for the first time
	RecordSyncActionRepaired = "repaired" // DB updated after the HSM rotation completed
	RecordSyncActionNoOp     = "no-op"    // nothing to repair
)

// CryptoUnitMKState is the Master Key state of a crypto unit held by the
// management service (GET /api/v1/crypto_units/{id}/master_key).
type CryptoUnitMKState struct {
	// HashedMK is nil when the DB column is NULL (not yet seeded).
	HashedMK              *string    `json:"hashed_MK"`
	RotationCount         int        `json:"rotation_count"`
	LastRotationTimestamp *time.Time `json:"last_rotation_timestamp,omitempty"`
	AllowFrequentRotation *bool      `json:"allow_frequent_rotation,omitempty"`
	LastRecryptSlotNo     *int       `json:"last_recrypt_slot_no,omitempty"`
	IsImportSuccessful    *bool      `json:"is_import_successful,omitempty"`
	AllowImport           *bool      `json:"allow_import,omitempty"`
	// BackupSlotHash and BackupSlotNumber describe the backup slot of the
	// current rotation_count. Empty / zero when no backup record exists.
	BackupSlotHash   string `json:"backup_slot_hash,omitempty"`
	BackupSlotNumber int    `json:"backup_slot_number,omitempty"`
}

// MKRotationResult is the outcome of rotating the Master Key of one crypto unit.
type MKRotationResult struct {
	CryptoUnitID     string
	RotationCount    int
	TargetBackupSlot int
	NewHashedMK      string
}

// RecordSyncResult is the outcome of SyncMasterKeyRecord for one crypto unit.
type RecordSyncResult struct {
	CryptoUnitID  string
	Action        string // one of the RecordSyncAction constants
	Message       string
	RotationCount int
}

// rotateMKRequest is the body of POST .../master_key/rotate.
//
// Preflight: NewHashedMK and SlotHashes are not set, so the body is
// {"newHashedMK":"","slotHashes":null} (they have no omitempty). CMS validates
// and locks the unit (allow_import=false).
// Commit: NewHashedMK and SlotHashes after both HSM imports succeeded.
// Abort: Aborted=true only releases the preflight lock.
// Sync: SkipValidation=true with BaseRotationCount lands every unit on the same count.
type rotateMKRequest struct {
	// NewHashedMK is the hash of the new active master key, read from the HSM
	// after both imports. Empty in the preflight and abort requests.
	NewHashedMK string `json:"newHashedMK"`
	// SlotHashes maps each HSM slot number to its key check value. Set on the
	// commit request only; nil in the preflight and abort requests.
	SlotHashes map[int]string `json:"slotHashes"`
	// Aborted asks CMS to release the preflight lock (allow_import=true)
	// because the rotation failed before anything was written to the HSM. No
	// rotation record is updated.
	Aborted bool `json:"aborted,omitempty"`
	// SkipValidation makes CMS skip its pre-flight checks (rotation frequency,
	// import gate, slot safety). Set when the crypto units are out of sync, or
	// when retrying a rotation that did not complete.
	SkipValidation bool `json:"skipValidation,omitempty"`
	// BaseRotationCount is set only in sync mode, to the leader's rotation
	// count minus 1, so that every unit ends up on exactly the leader's count.
	BaseRotationCount *int `json:"baseRotationCount,omitempty"`
}

type rotateMKResponse struct {
	RotationCount    int    `json:"rotationCount"`
	TargetBackupSlot int    `json:"targetBackupSlot"`
	NewHashedMK      string `json:"newHashedMK"`
}

// recordSyncScenario matches the CMS constants (1 = repair, 2 = seed).
type recordSyncScenario int

const (
	recordSyncScenarioRepair recordSyncScenario = 1
	recordSyncScenarioSeed   recordSyncScenario = 2
)

// recordSyncRequest is the body of POST .../master_key/record/sync.
type recordSyncRequest struct {
	Scenario       recordSyncScenario `json:"scenario"`
	SlotHashes     map[int]string     `json:"slotHashes"`
	GenerationDate time.Time          `json:"generationDate"`
	// RotationCount is set for the repair scenario only. It is a pointer
	// because 0 is a valid count (a unit that was never rotated) and must not
	// be dropped by omitempty.
	RotationCount *int   `json:"rotationCount,omitempty"`
	OldHashedMK   string `json:"oldHashedMBK,omitempty"`
}

type recordSyncResponse struct {
	RotationCount int    `json:"rotationCount"`
	Message       string `json:"message"`
}

// rotationPlan is the path chosen from the Master Key state of all crypto units.
type rotationPlan struct {
	// syncMode: rotation counts differ. Every unit is rotated as if its count
	// were leader.RotationCount-1, with validation skipped.
	syncMode bool
	leader   CryptoUnitMKState
	// singlePartial: exactly one unit, locked with no committed rotation.
	singlePartial bool
}

// mkOps is what the rotate and record-sync flows need from the client. It is
// an interface so the flows can be tested without an HSM or management service.
type mkOps interface {
	// rotateRecord calls POST .../master_key/rotate.
	rotateRecord(ctx context.Context, cuID string, req rotateMKRequest) (*rotateMKResponse, error)
	// syncRecord calls POST .../master_key/record/sync.
	syncRecord(ctx context.Context, cuID string, req recordSyncRequest) (*recordSyncResponse, error)
	// importKey imports the key shares into a slot of the unit.
	importKey(ctx context.Context, cuID, keyspec string, slot, authenticatedAdmins int, isRotate bool) error
	// listSlots reads slot -> hash and the slot 3 generation date from the HSM.
	listSlots(cuID string) (map[int]string, time.Time, error)
	// authenticatedAdmins returns the number of authenticated admins of the session.
	authenticatedAdmins(cuID string) (int, error)
	// signatureThreshold returns the signature threshold of the unit.
	signatureThreshold(ctx context.Context, cuID string) (int, error)
}

// Request headers read by the management service.
const (
	// headerCryptoUnitID names the crypto unit a request is for.
	headerCryptoUnitID = "Crypto-Unit-ID"
	// headerAuthenticatedAdminCount is the number of admins authenticated on the
	// session, used by the service to enforce the signature threshold.
	headerAuthenticatedAdminCount = "Authenticated-Admin-Count"
	// headerMKSlot is the slot being written. It must match the slot passed to
	// the import call. The value of the header keeps its wire name.
	headerMKSlot = "MBK-Slot"
	// headerIsRotate marks a master key import as part of a rotation.
	headerIsRotate = "Is-Rotate"
)
