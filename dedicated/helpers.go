package dedicated

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/IBM/go-sdk-core/v5/core"
	"github.com/IBM/keyprotect-go-client/dedicated/common"
)

// checkKeyFileExists returns an error when the key file is not accessible
// or when the path refers to a directory rather than a file.
func checkKeyFileExists(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("keyfile %q not found or not accessible: %w", path, err)
	}
	if info.IsDir() {
		return fmt.Errorf("keyfile %q is a directory, expected a file", path)
	}
	return nil
}

// detachedCtx wraps a parent context but is immune to its cancellation.
// It inherits all Values (auth tokens, request headers, etc.) from the
// parent, but Done() always returns nil, Err() always returns nil, and
// Deadline() always reports no deadline.  As a result, net/http will
// never abort an in-flight request because the parent was canceled.
type detachedCtx struct{ context.Context }

func (detachedCtx) Deadline() (time.Time, bool) { return time.Time{}, false }
func (detachedCtx) Done() <-chan struct{}       { return nil }
func (detachedCtx) Err() error                  { return nil }

// detachContext returns a context that carries parent's values but cannot
// be canceled or timed out by the parent. If parent is already a
// detachedCtx it is returned as-is to avoid unnecessary wrapping.
func detachContext(parent context.Context) context.Context {
	if _, ok := parent.(detachedCtx); ok {
		return parent
	}
	return detachedCtx{parent}
}

func getHeaders(ctx context.Context) map[string]string {
	if headers, ok := ctx.Value(headersKey).(map[string]string); ok {
		return headers
	}
	return nil
}

// Store headers
func withHeaders(ctx context.Context, headers map[string]string) context.Context {
	return context.WithValue(ctx, headersKey, headers)
}

// Create SDK headers with context, action, and instance ID
func createHeadersfromContext(ctx context.Context, action, instanceID string) map[string]string {
	ctxHeaders := getHeaders(ctx)
	if ctxHeaders == nil {
		ctxHeaders = common.GetSdkHeaders(DefaultServiceName, common.Version, action)
	} else {
		ctxHeaders["X-IBMCloud-SDK-Analytics"] = common.GetSdkAnalyticsHeader(DefaultServiceName, common.Version, action)
	}
	ctxHeaders[common.HeaderNamexRequestID] = common.GetNewUUID()
	if xID, ok := common.GetXCorrelationIDHeader(ctxHeaders); ok && xID != "" {
		ctxHeaders[common.HeaderNamexCorrelationID] = xID
		ctxHeaders["Correlation-Id"] = xID
	} else {
		crreID := common.GetNewUUID()
		ctxHeaders[common.HeaderNamexCorrelationID] = crreID
		ctxHeaders["Correlation-Id"] = crreID
	}
	ctxHeaders["Instance-ID"] = instanceID
	ctxHeaders["Bluemix-Instance"] = instanceID
	return ctxHeaders
}

// callGenerateSignatureKeyStatic calls the bridge layer to generate a signature key
// This is a local operation that doesn't require a session
func callGenerateSignatureKeyStatic(instanceID, filePath string, keySizeBits uint32, passphrase string, owner string) (string, error) {
	// Use the static RSA key generation function from purego_link.go
	// This is a local operation that doesn't communicate with the HSM
	err := callGenerateRSAKeyStatic(instanceID, filePath, keySizeBits, owner, passphrase)
	if err != nil {
		return "", err
	}
	return "RSA key generated successfully", nil
}

// parseServiceURL extracts instance-id and region from a Key Protect service URL
// Expected format: https://<instance-id>.api.<region>.kms.appdomain.cloud
// or https://<instance-id>.api.<?private>.<env>.<region>.kms.<?test>.appdomain.cloud
//
// keys: instance_id,private,is_private, is_test, region
func parseServiceURL(url string) (result map[string]string, err error) {
	if url == "" {
		return nil, errors.New("url for cryptounit cannot be empty")
	}
	// Remove protocol if present
	url = strings.TrimPrefix(url, "https://")
	url = strings.TrimPrefix(url, "http://")

	// Remove trailing slash if present
	url = strings.TrimSuffix(url, "/")

	// Pattern: <instance-id>.api.<region>.kms[.test].appdomain.cloud
	// Region can contain dots (e.g., dev-dn-st.eu-gb)
	pattern := `^(?P<instance_id>[^.]+)\.api\.(?P<is_private>private\.)?(?:(?P<env>[^.]+)\.)?(?P<region>[^.]+)\.kms\.(?:(?P<is_test>test)\.)?appdomain\.cloud$`
	re := regexp.MustCompile(pattern)
	matches := re.FindStringSubmatch(url)
	if len(matches) == 0 {
		err = fmt.Errorf("cannot find any matches to the url provided: %s", url)
		return nil, err
	}
	names := re.SubexpNames()
	if len(names) == 0 {
		return nil, fmt.Errorf("cannot parse the service url given: %s", url)
	}
	result = make(map[string]string)

	for i, name := range names {
		if i != 0 && name != "" {
			result[name] = matches[i]
		}
	}

	return
}

// parseSignatureKeyFile parses a signature key file and extracts MOD and PEXP values
func parseSignatureKeyFile(filePath string) (modulusHex, exponentHex string, err error) {
	file, err := os.Open(filePath)
	if err != nil {
		return "", "", fmt.Errorf("failed to open signature key file: %w", err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		// Skip comments and empty lines
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Parse key=value pairs
		if strings.HasPrefix(line, "MOD=") {
			modulusHex = strings.TrimPrefix(line, "MOD=")
		} else if strings.HasPrefix(line, "PEXP=") {
			exponentHex = strings.TrimPrefix(line, "PEXP=")
		}

		// Stop once we have both values
		if modulusHex != "" && exponentHex != "" {
			break
		}
	}

	if err := scanner.Err(); err != nil {
		return "", "", fmt.Errorf("error reading signature key file: %w", err)
	}

	if modulusHex == "" {
		return "", "", fmt.Errorf("MOD not found in signature key file")
	}
	if exponentHex == "" {
		return "", "", fmt.Errorf("PEXP not found in signature key file")
	}

	return modulusHex, exponentHex, nil
}

// convertRSAKeyToPEM converts RSA modulus and exponent (in hex format) to PEM-encoded public key
func convertRSAKeyToPKCS1(modulusHex, exponentHex string) ([]byte, error) {
	// Convert MOD string into big.Int
	modulus := new(big.Int)
	modulus.SetString(modulusHex, 16)

	// Convert PEXP from hex to decimal
	exponentDec, err := strconv.ParseInt(exponentHex, 16, 32)
	if err != nil {
		return []byte{}, fmt.Errorf("failed to parse exponent: %w", err)
	}

	// Create RSA public key
	pubKey := rsa.PublicKey{
		N: modulus,
		E: int(exponentDec),
	}

	// MarshalPKCS1PublicKey converts an RSA public key to PKCS #1, ASN.1 DER form
	pubKeyBytes := x509.MarshalPKCS1PublicKey(&pubKey)
	return pubKeyBytes, nil
}

func convertBytesToClaimBody(pubKeyBytes []byte) (CryptoUnitClaimBody, error) {
	// Decode the PEM block
	publicKeyPEM := &pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: pubKeyBytes,
	}

	var pubKeyString bytes.Buffer
	err := pem.Encode(&pubKeyString, publicKeyPEM)
	if err != nil {
		return CryptoUnitClaimBody{}, fmt.Errorf("failed to encode PEM: %w", err)
	}

	// Normalize newlines
	re := regexp.MustCompile(`\r?\n`)
	newline := re.ReplaceAllString(pubKeyString.String(), "\n")

	return CryptoUnitClaimBody{
		PublicKey: newline,
	}, nil
}

// convertPEMToRSAFormat converts a PEM-encoded RSA public key to HSM format (MOD/PEXP)
func convertPEMToRSAFormat(pemStr string) (string, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return "", fmt.Errorf("failed to decode PEM block")
	}

	// Try parsing as PKCS1 public key first

	publicKey, err := x509.ParsePKCS1PublicKey(block.Bytes)
	if err != nil {
		// If PKCS1 fails, try PKIX format
		pubKeyInterface, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return "", fmt.Errorf("failed to parse public key: %w", err)
		}
		var ok bool
		publicKey, ok = pubKeyInterface.(*rsa.PublicKey)
		if !ok {
			return "", fmt.Errorf("public key is not RSA")
		}
	}

	// Format as HSM expects: MOD and PEXP in hexadecimal
	output := "# RSA key\n"
	output += fmt.Sprintf("MOD=%x\n", publicKey.N)
	output += fmt.Sprintf("PEXP=%06x\n", publicKey.E)

	return output, nil
}

// sha256Hash computes the SHA-256 hash of a string
func sha256Hash(data string) []byte {
	hash := sha256.Sum256([]byte(data))
	return hash[:]
}

// parseMasterKeyListOutput parses the table format output from ListMasterKeys
// Expected format:
// slot name     len algo type   k  generation date      key check value
// ---------------------------------------------------------------------------------------
// 3    AUTO-GEN 32  AES  SHARE  1  2026/04/27 19:21:50  fdca29d11b2fff3b:caaf20ff34786279
func parseMasterKeyListOutput(output string) ([]MasterKeyInfo, error) {
	var keys []MasterKeyInfo

	// Split by newlines
	lines := strings.Split(output, "\n")

	// Skip header and separator lines, process data lines
	for i, line := range lines {
		line = strings.TrimSpace(line)

		// Skip empty lines, header line (index 0), and separator line (index 1)
		if line == "" || i == 0 || strings.HasPrefix(line, "---") {
			continue
		}

		// Split by whitespace, but we need to handle the generation date which has spaces
		// Format: slot name len algo type k date(YYYY/MM/DD HH:MM:SS) key_check_value
		fields := strings.Fields(line)

		if len(fields) < masterKeyListMinFields {
			// Not enough fields, skip this line
			continue
		}

		// Parse fields, see the masterKeyCol constants for the column order.
		key := MasterKeyInfo{
			Slot: fields[masterKeyColSlot],
			Name: fields[masterKeyColName],
			Len:  fields[masterKeyColLen],
			Algo: fields[masterKeyColAlgo],
			Type: fields[masterKeyColType],
			K:    fields[masterKeyColK],
		}

		// Combine date and time fields
		key.GenerationDate = fields[masterKeyColDate] + " " + fields[masterKeyColTime]

		// Key check value is the last field
		if len(fields) >= masterKeyListFields {
			key.KeyCheckValue = fields[masterKeyColKeyCheckValue]
		}

		keys = append(keys, key)
	}

	return keys, nil
}

func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) generateMasterKeyHelper(ctx context.Context, cryptoUnitID string, request *MasterKeyRequest) (string, error) {
	sdkHeaders := createHeadersfromContext(ctx, "generate-master-key", keyProtectCryptoUnitAPI.instanceID)
	if request == nil {
		return "", fmt.Errorf("request cannot be nil")
	}

	// Validate required parameters
	if request.KeySpec == "" {
		return "", fmt.Errorf("KeySpec is required")
	}
	if request.KeyType == "" {
		return "", fmt.Errorf("KeyType is required")
	}
	if request.KeyLength <= 0 {
		return "", fmt.Errorf("KeyLength must be positive")
	}
	if request.N == 0 || request.K == 0 {
		return "", fmt.Errorf("n and k threshold parameters are required")
	}
	if request.K > request.N {
		return "", fmt.Errorf("k (threshold: %d) cannot be greater than n (total parts: %d)", request.K, request.N)
	}
	if request.KeyName == "" {
		return "", fmt.Errorf("KeyName is required")
	}

	sessionID, err := keyProtectCryptoUnitAPI.getSessionID(cryptoUnitID)
	if err != nil {
		return "", err
	}

	err = callGenerateMBK(
		sessionID,
		request.KeySpec,
		request.KeyType,
		request.KeyLength,
		request.N,
		request.K,
		request.KeyName,
		sdkHeaders,
	)
	if err != nil {
		return "", wrapError(err, fmt.Sprintf("failed to generate MasterKey from crypto unit %s", cryptoUnitID))
	}

	return "MasterKey generated successfully", nil
}

// Reconnect policy after the HSM restarts (applied when the threshold is set).
// The HSM needs time to come back, so each attempt is preceded by a wait that
// doubles: 2s, 4s, 8s, 16s, 32s.
const (
	reconnectMaxAttempts = 5
	reconnectBaseDelay   = 2 * time.Second
)

// retryWithBackoff calls fn up to attempts times. Before every attempt it waits
// base, then 2*base, 4*base and so on. It returns nil on the first success, or
// the last error once the attempts are used up.
func retryWithBackoff(attempts int, base time.Duration, sleep func(time.Duration), fn func() error) error {
	var err error
	delay := base
	for i := 1; i <= attempts; i++ {
		sleep(delay)
		if err = fn(); err == nil {
			return nil
		}
		delay *= 2
	}
	return fmt.Errorf("giving up after %d attempts: %w", attempts, err)
}

// reconnectSessions reopens the session of every unit after an HSM restart,
// retrying each unit with exponential backoff. Units are retried one at a
// time, so a unit that already reconnected is never connected twice.
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) reconnectSessions(ctx context.Context, units []CryptoUnit, primary AuthSpec, additional ...AuthSpec) error {
	logger := keyProtectCryptoUnitAPI.logger
	for _, cu := range units {
		attempt := 0
		err := retryWithBackoff(reconnectMaxAttempts, reconnectBaseDelay, time.Sleep, func() error {
			attempt++
			_, err := keyProtectCryptoUnitAPI.createSessions(ctx, CryptoUnits{CryptoUnits: []CryptoUnit{cu}}, primary, additional...)
			if err != nil {
				logger.Warn("reconnect to crypto unit %s failed (attempt %d/%d): %v", cu.ID, attempt, reconnectMaxAttempts, err)
			}
			return err
		})
		if err != nil {
			return fmt.Errorf("reconnect crypto unit %s: %w", cu.ID, err)
		}
	}
	return nil
}

// initialAdminUsername is the HSM user created by the claim; sessions are
// opened with this user, so additional admins cannot reuse the name.
const initialAdminUsername = "ADMIN"

// adminUserType is the user type passed to the native layer when adding an
// administrator (RSA signature key based).
const adminUserType = "admin"

// thresholdsFromUnits converts the listed crypto units into their threshold
// configuration. When cryptoUnitID is not empty only that unit is returned,
// and an error is returned if it is not part of the instance. A missing or
// non-positive threshold is reported as 1 (the default) once the unit is
// claimed, and as 0 (not configured) while it is still available or reserved.
func thresholdsFromUnits(units []CryptoUnit, cryptoUnitID string) ([]CryptoUnitThreshold, error) {
	var result []CryptoUnitThreshold
	for _, cu := range units {
		if cryptoUnitID != "" && cu.ID != cryptoUnitID {
			continue
		}
		t := CryptoUnitThreshold{CryptoUnitID: cu.ID, State: cu.State}
		if cu.State != CryptoUnitStateAvailable && cu.State != CryptoUnitStateReserved {
			t.SignatureThreshold, t.RevocationThreshold = MinThreshold, MinThreshold
		}
		if cu.SignatureThreshold != nil && *cu.SignatureThreshold > 0 {
			t.SignatureThreshold = *cu.SignatureThreshold
		}
		if cu.RevocationThreshold != nil && *cu.RevocationThreshold > 0 {
			t.RevocationThreshold = *cu.RevocationThreshold
		}
		result = append(result, t)
	}
	if cryptoUnitID != "" && len(result) == 0 {
		return nil, fmt.Errorf("crypto unit %s not found", cryptoUnitID)
	}
	return result, nil
}

// thresholdMatches reports whether a crypto unit's thresholds equal the request.
func thresholdMatches(current CryptoUnitThreshold, want *ThresholdRequest) bool {
	return current.SignatureThreshold == want.SignatureThreshold &&
		current.RevocationThreshold == want.RevocationThreshold
}

// verifyThresholds checks, through GetThreshold, that every given crypto unit
// reports the requested thresholds. The units are listed once per attempt and
// all of them are checked against that single listing. The management API may
// lag behind the HSM restart, so a mismatch is retried with the reconnect
// backoff.
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) verifyThresholds(ctx context.Context, units []CryptoUnit, want *ThresholdRequest) error {
	return retryWithBackoff(reconnectMaxAttempts, reconnectBaseDelay, time.Sleep, func() error {
		all, err := keyProtectCryptoUnitAPI.GetThresholdWithContext(ctx, "")
		if err != nil {
			return err
		}
		current := make(map[string]CryptoUnitThreshold, len(all))
		for _, t := range all {
			current[t.CryptoUnitID] = t
		}
		var mismatches []string
		for _, cu := range units {
			got, ok := current[cu.ID]
			switch {
			case !ok:
				mismatches = append(mismatches, fmt.Sprintf("crypto unit %s not found", cu.ID))
			case !thresholdMatches(got, want):
				mismatches = append(mismatches, fmt.Sprintf("crypto unit %s: have signature=%d revocation=%d, want signature=%d revocation=%d",
					cu.ID, got.SignatureThreshold, got.RevocationThreshold, want.SignatureThreshold, want.RevocationThreshold))
			}
		}
		if len(mismatches) > 0 {
			return fmt.Errorf("threshold mismatch: %s", strings.Join(mismatches, "; "))
		}
		return nil
	})
}

// canSetThreshold reports whether a unit whose state was read in step 1 can
// still have its threshold set: it is claimed in step 3 or already claimed.
// Units at kms-authorized or beyond are past the 'claimed' state the threshold
// configuration requires.
func canSetThreshold(state CryptoUnitState) bool {
	switch state {
	case CryptoUnitStateKMSAuthorized, CryptoUnitStateInitialized, CryptoUnitStateKMSInitialized:
		return false
	}
	return true
}

// generateAdditionalAdminKeys generates the signature key file of every
// additional admin whose key does not already exist. This is a local
// operation, like the initial admin key generation.
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) generateAdditionalAdminKeys(admins []*AdditionalAdminRequest) error {
	for _, a := range admins {
		if a.Exists {
			continue
		}
		keyReq, err := a.SignatureKeyRequest()
		if err != nil {
			return fmt.Errorf("additional admin %q: %w", a.Name, err)
		}
		if err := keyProtectCryptoUnitAPI.GenerateSignatureKey(keyProtectCryptoUnitAPI.instanceID, keyReq); err != nil {
			return fmt.Errorf("additional admin %q: generate signature key: %w", a.Name, err)
		}
		keyProtectCryptoUnitAPI.logger.Info("additional admin %s – signature key generated: %s", a.Name, a.FilePath)
	}
	return nil
}

// addAdditionalAdmins adds every additional admin to the given crypto unit.
// Admins that already exist on the unit are skipped, so the call is safe to
// repeat after a partial failure. A session must already be open on the unit.
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) addAdditionalAdmins(ctx context.Context, cryptoUnitID string, admins []*AdditionalAdminRequest) error {
	logger := keyProtectCryptoUnitAPI.logger
	users, err := keyProtectCryptoUnitAPI.ListUsers(cryptoUnitID)
	if err != nil {
		return fmt.Errorf("list users for crypto unit %s: %w", cryptoUnitID, err)
	}
	for _, a := range admins {
		if userExists(users, a.Name) {
			logger.Info("additional admin %s already exists on crypto unit %s, skipping", a.Name, cryptoUnitID)
			continue
		}
		req := &AddUserRequest{
			Username:  a.Name,
			Mechanism: adminUserType,
			// Format: filepath#passphrase (passphrase is empty when not provided)
			Token: a.keyFileSpec(),
		}
		if err := keyProtectCryptoUnitAPI.AddUserWithContext(ctx, cryptoUnitID, req); err != nil {
			return fmt.Errorf("add admin %s to crypto unit %s: %w", a.Name, cryptoUnitID, err)
		}
		logger.Info("additional admin %s added to crypto unit %s", a.Name, cryptoUnitID)
	}
	return nil
}

// adminCounts returns the number of admins authenticated on the crypto unit's
// session and the total number of admins on the unit (the SDK equivalent of the
// CLI's getAdminCounts). CMS compares them with the unit's thresholds.
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) adminCounts(cryptoUnitID string) (authenticatedAdmins, totalAdmins int, err error) {
	sess, ok := keyProtectCryptoUnitAPI.sessions.get(cryptoUnitID)
	if !ok {
		return 0, 0, fmt.Errorf("not connected to crypto unit %s: call ConnectCryptoUnit first", cryptoUnitID)
	}
	users, err := keyProtectCryptoUnitAPI.ListUsers(cryptoUnitID)
	if err != nil {
		return 0, 0, fmt.Errorf("failed to retrieve admin counts for crypto unit %s: %w", cryptoUnitID, err)
	}
	authenticatedAdmins, totalAdmins = countAdmins(users, sess.authUsers)
	return authenticatedAdmins, totalAdmins, nil
}

// userExists reports whether a user with the given name is in users.
func userExists(users []UserInfo, name string) bool {
	for _, u := range users {
		if strings.EqualFold(u.Username, name) {
			return true
		}
	}
	return false
}

// splitKeyFileSpec splits a "filepath#passphrase" key file specification.
// The passphrase is empty when the specification has no '#'.
func splitKeyFileSpec(spec string) (path, passphrase string) {
	parts := strings.Split(spec, "#")
	if len(parts) > 1 {
		return parts[0], parts[1]
	}
	return parts[0], ""
}

// sessionUsernames joins the user names of a session for display and tracking.
func sessionUsernames(auths []sessionAuth) string {
	names := make([]string, len(auths))
	for i, a := range auths {
		names[i] = a.User
	}
	return strings.Join(names, ",")
}

// quorumSessionAuths returns the users that authenticate the session opened
// after the threshold is set: the initial admin when flagged as a quorum
// signer, followed by the flagged additional admins in request order. At most
// limit users are returned, so any surplus signers are left out.
func quorumSessionAuths(initial *SignatureKeyRequest, admins []*AdditionalAdminRequest, limit int) []AuthSpec {
	var auths []AuthSpec
	if initial != nil && initial.QuorumSigner {
		auths = append(auths, AuthSpec{Username: initialAdminUsername, KeyFile: initial.keyFileSpec()})
	}
	for _, a := range admins {
		if a != nil && a.QuorumSigner {
			auths = append(auths, AuthSpec{Username: a.Name, KeyFile: a.keyFileSpec()})
		}
	}
	if len(auths) == 0 && initial != nil {
		auths = append(auths, AuthSpec{Username: initialAdminUsername, KeyFile: initial.keyFileSpec()})
	}
	if len(auths) > limit {
		auths = auths[:limit]
	}
	return auths
}

// createSessions opens a session to every crypto unit, authenticated as the
// primary user. Optional additional users are authenticated on the same sessions.
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) createSessions(ctx context.Context, cryptounits CryptoUnits, primary AuthSpec, additional ...AuthSpec) (func(), error) {
	// Detach from the caller's cancellation signal. This operation touches
	// durable HSM state and must not be interrupted mid-flight; values
	// (auth tokens, headers) are still inherited from the parent context.

	for _, v := range cryptounits.CryptoUnits {
		cryptoUnitID := v.ID
		// Connect to the first crypto unit

		loginSpec := LoginSpec{
			KeyFile:         primary.KeyFile,
			CryptoUnitID:    cryptoUnitID,
			Port:            443,
			Username:        primary.Username,
			AdditionalAuths: additional,
		}
		err := keyProtectCryptoUnitAPI.CreateCryptoUnitSession(
			&loginSpec,
		)
		if err != nil {
			return func() {}, fmt.Errorf("failed to establish a session to cryptounit %s: %v", cryptoUnitID, err)
		} else {
			keyProtectCryptoUnitAPI.logger.Info(fmt.Sprintf("Connected to cryptounit %s\n", cryptoUnitID))
		}
	}
	return func() {
		keyProtectCryptoUnitAPI.sessions.disconnectAll()
	}, nil
}

// configureKPCryptoUnitLogger configures the logger for the KeyProtectCryptoUnitAPI
func configureKPCryptoUnitLogger() core.Logger {
	var coreLogLevel core.LogLevel
	kpLogLevel := strings.ToUpper(os.Getenv("KP_LOG"))
	if kpLogLevel == "" {
		coreLogLevel = core.LevelNone
	} else {
		kpLogLevel := strings.ToUpper(kpLogLevel)
		// Map Terraform log levels to IBM SDK core log levels
		switch kpLogLevel {
		case "TRACE":
			// TRACE is the most verbose, map to Debug in IBM SDK
			coreLogLevel = core.LevelDebug
		case "DEBUG":
			coreLogLevel = core.LevelDebug
		case "INFO":
			coreLogLevel = core.LevelInfo
		case "WARN":
			coreLogLevel = core.LevelWarn
		case "ERROR":
			coreLogLevel = core.LevelError
		default:
			// If TF_LOG is set to any other value (e.g., "1", "true"), default to Debug
			coreLogLevel = core.LevelDebug
		}
	}

	logDestination := log.Writer()
	outLogger := log.New(logDestination, fmt.Sprintf("[%s] ", DefaultServiceName), log.LstdFlags)
	errLogger := log.New(os.Stderr, fmt.Sprintf("[%s] ", DefaultServiceName), log.LstdFlags)

	return core.NewLogger(coreLogLevel, outLogger, errLogger)
}

// ---------------------------------------------------------------------------
// InitStep — resume-point enumeration for InitializeCryptoUnits
// ---------------------------------------------------------------------------

// InitStep identifies each resumable stage of the initialization pipeline.
// The values are intentionally monotonically increasing so that a simple
// integer comparison determines whether a stage needs to run.
type InitStep int

const (
	StepListUnits      InitStep = iota + 1 // ListCryptoUnitsWithContext → determines per-unit resume point
	StepGenerateSKR                        // generate the admin signature key (local)
	StepClaimUnits                         // ClaimCryptoUnitWithContext → state: claimed
	StepCreateSessions                     // createSessions (HSM login)
	StepAddKMSUser                         // AddKMSUser → state: kms-authorized
	StepGenerateMBK                        // GenerateMasterKeyWithContext (local-to-one-unit)
	StepImportMBK                          // ImportMasterKeyToCryptoUnits → state: initialized
)

// stateToStep maps a CryptoUnitState to the earliest InitStep that still
// needs to execute for that unit.  It is the authoritative translation
// between the live HSM state and the initialization pipeline.
//
//	available / reserved  → need to Claim                         (Step 3)
//	claimed               → need Sessions + AddKMSUser + MBK      (Step 4)
//	kms-authorized        → need Sessions (ephemeral) + ImportMBK (Step 4)
//	initialized /
//	kms-initialized       → already done                          (Step 8, sentinel)
//
// NOTE: kms-authorized maps to StepCreateSessions (4), not StepImportMBK (7).
// HSM sessions are process-local and ephemeral — they are never persisted across
// process restarts.  Every code path that reaches Step 5 or beyond requires an
// active session, so sessions must always be (re-)opened, even when resuming from
// a state that has already passed the session-creation point.  The per-unit guards
// inside Steps 5, 6, and 7 handle skipping work that is already reflected in the
// durable HSM state; Step 4 itself is always unconditional.
//
// Any unknown / unexpected state falls back to StepClaimUnits so we
// conservatively redo the minimum required work without skipping anything.
func stateToStep(state CryptoUnitState) InitStep {
	switch state {
	case CryptoUnitStateAvailable, CryptoUnitStateReserved:
		return StepClaimUnits
	case CryptoUnitStateClaimed, CryptoUnitStateKMSAuthorized:
		// Both states need an HSM session opened before further work can proceed.
		// The per-unit guards in Steps 5–7 ensure only the missing durable work runs.
		return StepCreateSessions
	case CryptoUnitStateInitialized, CryptoUnitStateKMSInitialized:
		return StepImportMBK + 1 // sentinel: nothing left to do
	default:
		return StepClaimUnits
	}
}

// cryptoUnitStartStep returns the next InitStep that needs to execute for a
// single CryptoUnit, based on its live state from ListCryptoUnitsWithContext.
// It is a thin wrapper around stateToStep kept here for testability.
func cryptoUnitStartStep(cu CryptoUnit) InitStep {
	return stateToStep(cu.State)
}

// instanceStartStep returns the earliest InitStep that must still run across
// the entire set of crypto units — i.e. the minimum per-unit start step.
// Passing the minimum ensures no unit is left behind.
func instanceStartStep(units []CryptoUnit) InitStep {
	min := StepImportMBK + 1 // sentinel: all done
	for _, cu := range units {
		if s := stateToStep(cu.State); s < min {
			min = s
		}
	}
	return min
}

// targetBackupSlot returns the backup slot written by the next rotation.
func targetBackupSlot(rotationCount int) int {
	if rotationCount < 0 {
		rotationCount = 0
	}
	return rotationSlots[rotationCount%len(rotationSlots)]
}

// isFreshRotationState reports allow_import=false AND is_import_successful=false:
// the preflight lock is set but no rotation was committed.
func isFreshRotationState(s CryptoUnitMBKState) bool {
	return s.AllowImport != nil && !*s.AllowImport &&
		s.IsImportSuccessful != nil && !*s.IsImportSuccessful
}

// isImportSuccessfulOrNil reports is_import_successful is NULL or true.
func isImportSuccessfulOrNil(s CryptoUnitMBKState) bool {
	return s.IsImportSuccessful == nil || *s.IsImportSuccessful
}

// parseSlotHashes parses the master key list output into slot -> key check
// value, plus the generation date of the active slot. It builds on parseMasterKeyListOutput
// and keeps only the rows that have a numeric slot and a key check value.
func parseSlotHashes(raw string) (map[int]string, time.Time, error) {
	keys, err := parseMasterKeyListOutput(raw)
	if err != nil {
		return nil, time.Time{}, err
	}
	hashes := make(map[int]string)
	var activeSlotGenerationDate time.Time
	for _, key := range keys {
		slot, err := strconv.Atoi(key.Slot)
		if err != nil || key.KeyCheckValue == "" {
			continue
		}
		hashes[slot] = key.KeyCheckValue
		if slot == MBKSlotActive {
			generationDate, err := time.Parse(hsmGenerationDateLayout, key.GenerationDate)
			if err != nil {
				return nil, time.Time{}, fmt.Errorf("failed to parse slot %d generation date %q: %w", MBKSlotActive, key.GenerationDate, err)
			}
			activeSlotGenerationDate = generationDate
		}
	}
	if len(hashes) == 0 {
		return nil, time.Time{}, errors.New("could not parse any master key slots from the HSM list output")
	}
	return hashes, activeSlotGenerationDate, nil
}

// countAuthenticatedAdmins counts the users of the session that hold the admin
// permission. authenticated is the comma-joined user list of the session.
func countAuthenticatedAdmins(users []UserInfo, authenticated string) int {
	names := map[string]struct{}{}
	for _, n := range strings.Split(authenticated, ",") {
		if n = strings.TrimSpace(n); n != "" {
			names[n] = struct{}{}
		}
	}
	count := 0
	for _, u := range users {
		if u.Permissions != AdminPermission {
			continue
		}
		if _, ok := names[u.Username]; ok {
			count++
		}
	}
	return count
}

// planRotation decides how to rotate the given units from their states. It
// fails if a unit has no state, because a zero state would be planned as a
// unit that was never rotated.
func planRotation(ids []string, states map[string]CryptoUnitMBKState) (rotationPlan, error) {
	var plan rotationPlan
	if len(ids) == 0 {
		return plan, nil
	}
	leader, ok := states[ids[0]]
	if !ok {
		return rotationPlan{}, fmt.Errorf("master key state of crypto unit %s not found", ids[0])
	}
	plan.leader = leader
	for _, id := range ids[1:] {
		s, ok := states[id]
		if !ok {
			return rotationPlan{}, fmt.Errorf("master key state of crypto unit %s not found", id)
		}
		if s.RotationCount != plan.leader.RotationCount {
			plan.syncMode = true
		}
		if s.RotationCount > plan.leader.RotationCount {
			plan.leader = s
		}
	}
	if plan.syncMode {
		return plan, nil
	}
	plan.singlePartial = len(ids) == 1 && isFreshRotationState(leader)
	return plan, nil
}

// copyHeaders returns a copy so per-call headers (Is-Rotate, Crypto-Unit-ID)
// never leak into a header map shared through the caller's context.
func copyHeaders(in map[string]string) map[string]string {
	// Room for the per-call headers the callers add to the copy: up to two in
	// importKey (Authenticated-Admin-Count, Is-Rotate) and one in
	// masterKeyRequest (Crypto-Unit-ID), so the map is not resized.
	out := make(map[string]string, len(in)+2)
	for k, v := range in {
		out[k] = v
	}
	return out
}

// seedMasterKeyRecord reads the slot hashes from the HSM and seeds the database
// record of the unit (scenario 2). rotation_count is not touched by CMS.
func seedMasterKeyRecord(ctx context.Context, ops mbkOps, cuID string) (*recordSyncResponse, error) {
	hashes, genDate, err := ops.listSlots(cuID)
	if err != nil {
		return nil, fmt.Errorf("list slots for crypto unit %s: %w", cuID, err)
	}
	return ops.syncRecord(ctx, cuID, recordSyncRequest{
		Scenario:       recordSyncScenarioSeed,
		SlotHashes:     hashes,
		GenerationDate: genDate,
	})
}

// abortRotation releases the preflight lock (allow_import=TRUE) after a failure
// where nothing was written to the HSM. A failure to release is only logged,
// because the primary error is the one the caller needs.
func abortRotation(ctx context.Context, ops mbkOps, logger core.Logger, cuID string) {
	if _, err := ops.rotateRecord(ctx, cuID, rotateMBKRequest{Aborted: true}); err != nil {
		logger.Warn("failed to reset the import lock of crypto unit %s: %s", cuID, err)
	}
}

// rotateMasterKey rotates the Master Key of one crypto unit. It follows the
// CLI 'master-key rotate' flow:
//
//	preflight (CMS lock) -> import backup slot -> import slot 3 -> read back
//	and verify -> commit to CMS.
//
// state is the unit's Master Key state read before any unit was touched, plan
// the path chosen for all units, and cuCount the number of units being rotated.
func rotateMasterKey(ctx context.Context, ops mbkOps, logger core.Logger, cuID, keyspec string, state CryptoUnitMBKState, plan rotationPlan, cuCount int) (*MBKRotationResult, error) {
	// In sync mode every unit behaves as if its count were leaderCount-1, so
	// that all units land on exactly leaderCount.
	current := state
	var baseRotationCount *int
	if plan.syncMode {
		syncBaseCount := plan.leader.RotationCount - 1
		baseRotationCount = &syncBaseCount
		current.RotationCount = syncBaseCount
	}
	target := targetBackupSlot(current.RotationCount)

	// Single unit left locked by an earlier attempt: compare slot 3 with the
	// target backup slot to find out whether the rotation reached the HSM.
	if plan.singlePartial {
		hashes, _, err := ops.listSlots(cuID)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrMBKRotationIncomplete, err)
		}
		activeHash, backupHash := hashes[MBKSlotActive], hashes[target]
		if activeHash != "" && backupHash != "" && activeHash == backupHash {
			// Rotation completed on the HSM but the DB was not updated.
			return nil, ErrMBKRecordSyncRequired
		}
		// Rotation did not complete on the HSM: release the lock, ask for a re-run.
		abortRotation(ctx, ops, logger, cuID)
		return nil, ErrMBKRotationIncomplete
	}

	// An earlier rotation failed and the operator unlocked a retry: the partial
	// state is authoritative, so CMS validation is skipped.
	incompleteRetry := !plan.syncMode && !isImportSuccessfulOrNil(current)
	if incompleteRetry {
		logger.Warn("the previous master key rotation of crypto unit %s did not complete; proceeding with retry", cuID)
	}
	skipValidation := plan.syncMode || incompleteRetry

	// The authenticated admins must reach the signature threshold. Check it
	// before the preflight so that a failure does not lock the unit.
	adminCount, err := ops.authenticatedAdmins(cuID)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve authenticated admin count: %w", err)
	}
	threshold, err := ops.signatureThreshold(ctx, cuID)
	if err != nil {
		return nil, err
	}
	if err := validateSignatureQuorum(adminCount, threshold); err != nil {
		return nil, fmt.Errorf("cannot rotate master key of crypto unit %s: %w", cuID, err)
	}

	// Step 0: preflight. CMS validates the import gate and locks the unit
	// (is_import_successful=FALSE, allow_import=FALSE) before any HSM write.
	if _, err := ops.rotateRecord(ctx, cuID, rotateMBKRequest{SkipValidation: skipValidation, BaseRotationCount: baseRotationCount}); err != nil {
		return nil, err
	}

	// Step 1: import the new key into the target backup slot. Nothing has been
	// written if this fails, so the lock is released.
	if err := ops.importKey(ctx, cuID, keyspec, target, adminCount, true); err != nil {
		abortRotation(ctx, ops, logger, cuID)
		return nil, fmt.Errorf("master key rotation failed: the new master key could not be imported (authenticated-admin-count=%d); the system is unchanged and still holds the old master key, retry the operation: %w", adminCount, err)
	}

	// Step 2: import the same key into the active slot. On failure the HSM is
	// partial (backup slot new, active slot old) and the lock stays.
	if err := ops.importKey(ctx, cuID, keyspec, MBKSlotActive, adminCount, true); err != nil {
		detail := ""
		if hashes, _, listErr := ops.listSlots(cuID); listErr == nil {
			if backupHash, ok := hashes[target]; ok {
				active := "not present"
				if activeHash, ok := hashes[MBKSlotActive]; ok {
					active = activeHash
				}
				detail = fmt.Sprintf(" (backup slot %d holds the new master key hash=%s, active slot: %s)", target, backupHash, active)
			}
		}
		return nil, fmt.Errorf("%w: the new master key was stored but could not be activated %s: %w", ErrMBKRotationIncomplete, detail, err)
	}

	// Step 3: read back the slot hashes.
	hashes, _, err := ops.listSlots(cuID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMBKRotationIncomplete, err)
	}
	newHash, ok := hashes[MBKSlotActive]
	if !ok {
		return nil, fmt.Errorf("%w: slot %d not found after import", ErrMBKRotationIncomplete, MBKSlotActive)
	}

	// Step 4: the active key must match one of the backup slots.
	matchesBackupSlot := false
	for _, backupSlot := range backupSlots {
		if backupHash, present := hashes[backupSlot]; present && backupHash == newHash {
			matchesBackupSlot = true
			break
		}
	}
	if !matchesBackupSlot {
		return nil, fmt.Errorf("%w: the active master key matches no backup slot", ErrMBKRotationIncomplete)
	}

	// Step 5: commit atomically to the database.
	slotHashes := make(map[string]string, len(hashes))
	for slot, slotHash := range hashes {
		slotHashes[strconv.Itoa(slot)] = slotHash
	}
	resp, err := ops.rotateRecord(ctx, cuID, rotateMBKRequest{
		NewHashedMBK:      newHash,
		SlotHashes:        slotHashes,
		SkipValidation:    skipValidation,
		BaseRotationCount: baseRotationCount,
	})
	if err != nil {
		// With several units the right recovery is to re-run rotate; record-sync
		// is only correct for a single unit.
		if cuCount > 1 {
			return nil, fmt.Errorf("%w: %v", ErrMBKOutOfSync, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrMBKRecordSyncRequired, err)
	}
	if resp == nil {
		return nil, fmt.Errorf("%w: the management service returned no response to the rotation commit", ErrMBKRotationIncomplete)
	}

	return &MBKRotationResult{
		CryptoUnitID:     cuID,
		RotationCount:    resp.RotationCount,
		TargetBackupSlot: resp.TargetBackupSlot,
		NewHashedMBK:     resp.NewHashedMBK,
	}, nil
}

// rotateMasterKeyOnUnits plans the rotation from the states of all units and then
// rotates them one by one. Like the CLI it stops at the first failing unit and
// returns the results of the units already rotated.
func rotateMasterKeyOnUnits(ctx context.Context, ops mbkOps, logger core.Logger, cuIDs []string, keyspec string, states map[string]CryptoUnitMBKState) ([]MBKRotationResult, error) {
	plan, err := planRotation(cuIDs, states)
	if err != nil {
		return nil, err
	}
	if plan.syncMode {
		logger.Warn("crypto units are out of sync; rotating all of them onto rotation count %d", plan.leader.RotationCount)
	}

	results := make([]MBKRotationResult, 0, len(cuIDs))
	for _, id := range cuIDs {
		res, err := rotateMasterKey(ctx, ops, logger, id, keyspec, states[id], plan, len(cuIDs))
		if err != nil {
			return results, fmt.Errorf("rotate master key of crypto unit %s: %w", id, err)
		}
		logger.Info("master key rotated for crypto unit %s: rotation_count=%d, backup_slot=%d, hashed_mk=%s",
			id, res.RotationCount, res.TargetBackupSlot, res.NewHashedMBK)
		results = append(results, *res)
	}
	return results, nil
}

// syncMasterKeyRecord repairs or seeds the CMS record of one crypto unit from
// the HSM, as the CLI 'master-key record-sync' does. cuCount is the number of
// crypto units in the instance: the repair flow only applies to a single unit.
func syncMasterKeyRecord(ctx context.Context, ops mbkOps, cuID string, state CryptoUnitMBKState, cuCount int) (*RecordSyncResult, error) {
	hashes, genDate, err := ops.listSlots(cuID)
	if err != nil {
		return nil, err
	}
	activeHash, ok := hashes[MBKSlotActive]
	if !ok {
		return nil, fmt.Errorf("no active master key found in the HSM of crypto unit %s", cuID)
	}

	// Seed flow: hashed_mbk is NULL. rotation_count and the import flags are
	// not touched.
	if state.HashedMBK == nil || *state.HashedMBK == "" {
		if _, ok := hashes[MBKSlotBackup]; !ok {
			return nil, fmt.Errorf("backup master key not found in the HSM of crypto unit %s; the initial master key import may not have completed", cuID)
		}
		resp, err := ops.syncRecord(ctx, cuID, recordSyncRequest{
			Scenario:       recordSyncScenarioSeed,
			SlotHashes:     hashes,
			GenerationDate: genDate,
		})
		if err != nil {
			return nil, fmt.Errorf("failed to seed the master key record of crypto unit %s in CMS: %w", cuID, err)
		}
		if resp == nil {
			return nil, fmt.Errorf("failed to seed the master key record of crypto unit %s in CMS: the management service returned no response", cuID)
		}
		return &RecordSyncResult{
			CryptoUnitID: cuID,
			Action:       RecordSyncActionSeeded,
			Message:      fmt.Sprintf("Database seeded. hashed_mk=%s, backup slot=%d. %s", activeHash, MBKSlotBackup, resp.Message),
		}, nil
	}

	// Repair flow: a single unit, locked, with the rotation done on the HSM
	// but never recorded.
	if cuCount == 1 && isFreshRotationState(state) {
		target := targetBackupSlot(state.RotationCount)
		backupHash := hashes[target]
		if activeHash != "" && backupHash != "" && activeHash == backupHash {
			resp, err := ops.syncRecord(ctx, cuID, recordSyncRequest{
				Scenario:       recordSyncScenarioRepair,
				SlotHashes:     hashes,
				GenerationDate: genDate,
				RotationCount:  state.RotationCount,
				OldHashedMBK:   *state.HashedMBK,
			})
			if err != nil {
				return nil, fmt.Errorf("failed to repair the master key record of crypto unit %s in CMS: %w", cuID, err)
			}
			if resp == nil {
				return nil, fmt.Errorf("failed to repair the master key record of crypto unit %s in CMS: the management service returned no response", cuID)
			}
			return &RecordSyncResult{
				CryptoUnitID:  cuID,
				Action:        RecordSyncActionRepaired,
				RotationCount: resp.RotationCount,
				Message:       fmt.Sprintf("Database repaired. rotation_count=%d, backup_slot=%d, hashed_mk=%s", resp.RotationCount, target, activeHash),
			}, nil
		}
		return &RecordSyncResult{
			CryptoUnitID: cuID,
			Action:       RecordSyncActionNoOp,
			Message:      fmt.Sprintf("No repair needed: the previous rotation did not complete for crypto unit %s. Re-run the rotation to retry.", cuID),
		}, nil
	}

	return &RecordSyncResult{
		CryptoUnitID: cuID,
		Action:       RecordSyncActionNoOp,
		Message:      fmt.Sprintf("No action required: the master key record for crypto unit %s is already up to date (hashed_mk=%s).", cuID, *state.HashedMBK),
	}, nil
}

// importMasterKeyAndSeed is the CLI 'master-key import' flow: import into the
// backup slot (8), then the active slot (3), then seed the database record. A
// failed seed is returned wrapping ErrMBKSeedFailed; the HSM import has then
// succeeded and a record-sync repairs the record.
func importMasterKeyAndSeed(ctx context.Context, ops mbkOps, cuID, keyspec string) error {
	adminCount, err := ops.authenticatedAdmins(cuID)
	if err != nil {
		return wrapError(err, fmt.Sprintf("failed to count authenticated admins of crypto unit %s", cuID))
	}
	for _, slot := range []int{MBKSlotBackup, MBKSlotActive} {
		if err := ops.importKey(ctx, cuID, keyspec, slot, adminCount, false); err != nil {
			return wrapError(err, fmt.Sprintf("failed to import Master Key into slot %d of crypto unit %s", slot, cuID))
		}
	}
	if _, err := seedMasterKeyRecord(ctx, ops, cuID); err != nil {
		return fmt.Errorf("crypto unit %s: %w: %w", cuID, ErrMBKSeedFailed, err)
	}
	return nil
}

// rotateRecord calls POST /api/v1/crypto_units/{id}/master_key/rotate.
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) rotateRecord(ctx context.Context, cryptoUnitID string, req rotateMBKRequest) (*rotateMBKResponse, error) {
	var resp rotateMBKResponse
	if err := keyProtectCryptoUnitAPI.masterKeyRequest(ctx, core.POST, "/rotate", cryptoUnitID, "rotate-master-key", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// syncRecord calls POST /api/v1/crypto_units/{id}/master_key/record/sync.
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) syncRecord(ctx context.Context, cryptoUnitID string, req recordSyncRequest) (*recordSyncResponse, error) {
	var resp recordSyncResponse
	if err := keyProtectCryptoUnitAPI.masterKeyRequest(ctx, core.POST, "/record/sync", cryptoUnitID, "record-sync-master-key", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// importKey imports the key shares into one slot of the crypto unit. The
// authenticated admin count and the rotate flag travel as headers that the
// management service reads.
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) importKey(ctx context.Context, cryptoUnitID, keyspec string, slot, authenticatedAdmins int, isRotate bool) error {
	sessionID, err := keyProtectCryptoUnitAPI.getSessionID(cryptoUnitID)
	if err != nil {
		return err
	}
	action := "import-master-key"
	if isRotate {
		action = "rotate-master-key"
	}
	headers := copyHeaders(createHeadersfromContext(ctx, action, keyProtectCryptoUnitAPI.instanceID))
	if authenticatedAdmins > 0 {
		headers[headerAuthenticatedAdminCount] = strconv.Itoa(authenticatedAdmins)
	}
	if isRotate {
		headers[headerIsRotate] = "true"
	}
	return callImportMasterKey(sessionID, keyspec, slot, headers)
}

// listSlots reads the slot hashes and the slot 3 generation date from the HSM.
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) listSlots(cryptoUnitID string) (map[int]string, time.Time, error) {
	sessionID, err := keyProtectCryptoUnitAPI.getSessionID(cryptoUnitID)
	if err != nil {
		return nil, time.Time{}, err
	}
	raw, err := callListMasterKeys(sessionID)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("failed to list master keys of crypto unit %s: %w", cryptoUnitID, err)
	}
	return parseSlotHashes(raw)
}

// authenticatedAdmins returns how many admins authenticated on the session of the unit.
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) authenticatedAdmins(cryptoUnitID string) (int, error) {
	sess, ok := keyProtectCryptoUnitAPI.sessions.get(cryptoUnitID)
	if !ok {
		return 0, fmt.Errorf("not connected to crypto unit %s: call CreateCryptoUnitSession first", cryptoUnitID)
	}
	users, err := keyProtectCryptoUnitAPI.ListUsers(cryptoUnitID)
	if err != nil {
		return 0, err
	}
	return countAuthenticatedAdmins(users, sess.Username), nil
}

// signatureThreshold returns the signature threshold of the crypto unit.
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) signatureThreshold(ctx context.Context, cryptoUnitID string) (int, error) {
	thresholds, err := keyProtectCryptoUnitAPI.GetThresholdWithContext(ctx, cryptoUnitID)
	if err != nil {
		return 0, fmt.Errorf("failed to get thresholds for crypto unit %s: %w", cryptoUnitID, err)
	}
	return thresholds[0].SignatureThreshold, nil
}

// masterKeyRequest calls /api/v1/crypto_units/{id}/master_key<suffix> and
// decodes a JSON response into out (an empty body leaves out untouched).
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) masterKeyRequest(ctx context.Context, method, suffix, cryptoUnitID, action string, body, out any) error {
	builder := core.NewRequestBuilder(method).WithContext(ctx)
	_, err := builder.ResolveRequestURL(
		keyProtectCryptoUnitAPI.Service.Options.URL,
		`/api/v1/crypto_units/{crypto_unit_id}/master_key`+suffix,
		map[string]string{"crypto_unit_id": cryptoUnitID},
	)
	if err != nil {
		return core.SDKErrorf(err, "", "url-resolve-error", common.GetComponentInfo())
	}

	headers := copyHeaders(createHeadersfromContext(ctx, action, keyProtectCryptoUnitAPI.instanceID))
	headers["Crypto-Unit-ID"] = cryptoUnitID
	for name, value := range headers {
		builder.AddHeader(name, value)
	}
	builder.AddHeader("Accept", "application/json")
	if body != nil {
		if _, err := builder.SetBodyContentJSON(body); err != nil {
			return core.SDKErrorf(err, "", "set-body-error", common.GetComponentInfo())
		}
	}

	request, err := builder.Build()
	if err != nil {
		return core.SDKErrorf(err, "", "build-error", common.GetComponentInfo())
	}

	// The SDK decodes a JSON response body into the result it is given.
	var raw json.RawMessage
	if _, err := keyProtectCryptoUnitAPI.Service.Request(request, &raw); err != nil {
		return core.SDKErrorf(err, "", "request-error", common.GetComponentInfo())
	}

	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("failed to parse the %s response: %w", action, err)
		}
	}
	return nil
}
