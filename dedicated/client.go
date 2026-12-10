package dedicated

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/IBM/go-sdk-core/v5/core"
	"github.com/IBM/keyprotect-go-client/dedicated/common"
)

type KeyProtectCryptoUnitAPI struct {
	Service       *core.BaseService
	instanceID    string
	sessions      *SessionPool       // Map of cryptoUnitID -> sessionID
	usernames     map[string]string  // Map of cryptoUnitID -> username
	authenticator core.Authenticator // Store authenticator for IAM token retrieval
	logger        core.Logger
}

// DefaultServiceURL is the default URL to make service requests to.
const DefaultServiceURL = "https://api.us-south.kms.appdomain.cloud"

// DefaultServiceName is the default key used to find external configuration information.
const DefaultServiceName = "keyprotect-cryptounit-go-sdk"

const DefaultServicePort = 443

var AlternativeServiceURLEnvVars = []string{
	"IBMCLOUD_KP_CRYPTOUNIT_ENDPOINT",
	"KP_TARGET_ADDR",
}

type KeyProtectCryptoUnitAPIOptions struct {
	// Name to call the client
	ServiceName string
	// URL is the full URL of Key Protect instance
	URL string
	// Region of the KMS instance
	Region string
	// ID of the service instance
	InstanceID string
	// Type of endpoint to communicate with the instance
	UsePrivate bool

	Authenticator core.Authenticator
}

func NewKeyProtectCryptoUnitAPIOptions(url string) (*KeyProtectCryptoUnitAPIOptions, error) {
	m, parseErr := parseServiceURL(url)
	if parseErr != nil {
		return nil, parseErr
	}

	options := &KeyProtectCryptoUnitAPIOptions{
		URL: url,
	}
	if options.InstanceID == "" {
		options.InstanceID = m["instance_id"]
	}
	if options.Region == "" {
		options.Region = m["region"]
	}
	if val, ok := m["is_private"]; ok && val != "" {
		options.UsePrivate = true
	}
	return options, nil
}

// NewKeyProtectCryptoUnitAPI creates a KeyProtectCryptoUnitAPI instance. Always call disconnect() when done.
func NewKeyProtectCryptoUnitAPI(options *KeyProtectCryptoUnitAPIOptions) (service *KeyProtectCryptoUnitAPI, disconnect func(), err error) {
	sdkLogger := configureKPCryptoUnitLogger()
	// Initialize the crypto library early to catch platform/library issues immediately
	if initErr := initLibrary(); initErr != nil {
		err = core.SDKErrorf(
			initErr,
			fmt.Sprintf("unable to initialize dedicated library; verify the cryptounit library installation or set KEYPROTECT_LIB_PATH: %s", initErr),
			"library-init-error",
			common.GetComponentInfo(),
		)
		return
	}

	ServiceOptions := &core.ServiceOptions{
		URL:           options.URL,
		Authenticator: options.Authenticator,
	}

	baseService, err := core.NewBaseService(ServiceOptions)
	if err != nil {
		err = core.SDKErrorf(err, "", "new-base-error", common.GetComponentInfo())
		return
	}
	// If the client sets the fully config URL
	if options.URL != "" {
		err = baseService.SetServiceURL(options.URL)
		if err != nil {
			err = core.SDKErrorf(err, "", "set-url-error", common.GetComponentInfo())
			return
		}

		// Parse instance-id and region from URL if not already set
		if options.InstanceID == "" || options.Region == "" {
			opts, optsErr := NewKeyProtectCryptoUnitAPIOptions(options.URL)
			if optsErr != nil {
				err = core.SDKErrorf(err, "", "new-options-error", common.GetComponentInfo())
				return
			}
			sdkLogger.Debug("created the object KeyProtectCryptoUnitAPIOptions: %#v", opts)
			options = opts
		}
	} else if options.Region != "" && options.InstanceID != "" {
		serviceURL, urlErr := GetServiceURLForRegion(options.InstanceID, options.Region, options.UsePrivate)
		if urlErr != nil {
			err = core.SDKErrorf(urlErr, "", "set-region-error", common.GetComponentInfo())
			return
		}
		sdkLogger.Debug("setting the url to %s", serviceURL)
		// Set the default service url constructed from the region
		err = baseService.SetServiceURL(serviceURL)
		if err != nil {
			err = core.SDKErrorf(err, "", "set-url-error", common.GetComponentInfo())
			return
		}
	} else {
		err = core.SDKErrorf(err, "region and instanceID or URL must be specified", "set-url-error", common.GetComponentInfo())
		return
	}

	service = &KeyProtectCryptoUnitAPI{
		Service:       baseService,
		instanceID:    options.InstanceID,
		sessions:      newSessionPool(sdkLogger),
		usernames:     make(map[string]string),
		authenticator: baseService.Options.Authenticator,
		logger:        sdkLogger,
	}
	service.SetDefaultHeaders(http.Header{})
	disconnect = service.DisconnectAll
	return
}

func NewKeyProtectCryptoUnitAPIUsingExternalConfig(options *KeyProtectCryptoUnitAPIOptions) (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI, disconnect func(), err error) {
	if options.ServiceName == "" {
		options.ServiceName = DefaultServiceName
	}

	if options.Authenticator == nil {
		options.Authenticator, err = core.GetAuthenticatorFromEnvironment(options.ServiceName)
		if err != nil {
			err = core.SDKErrorf(err, "", "env-auth-error", common.GetComponentInfo())
			return
		}
	}

	keyProtectCryptoUnitAPI, disconnect, err = NewKeyProtectCryptoUnitAPI(options)
	err = core.RepurposeSDKProblem(err, "new-client-error")
	if err != nil {
		return
	}

	keyProtectCryptoUnitAPI.SetDefaultHeaders(http.Header{})

	err = keyProtectCryptoUnitAPI.Service.ConfigureService(options.ServiceName)
	if err != nil {
		err = core.SDKErrorf(err, "", "client-config-error", common.GetComponentInfo())
		return
	}

	if options.URL != "" {
		err = keyProtectCryptoUnitAPI.Service.SetServiceURL(options.URL)
		err = core.RepurposeSDKProblem(err, "url-set-error")
	}

	// Allow retries
	keyProtectCryptoUnitAPI.Service.EnableRetries(3, 5)
	return
}

// GetServiceURLForRegion returns the service URL to be used for the specified region
func GetServiceURLForRegion(instanceID, region string, private bool) (string, error) {
	endpoints := map[string]struct{}{
		"us-south": {},
		"us-east":  {},
		"eu-de":    {},
	}

	if _, ok := endpoints[region]; ok {
		if private {
			return "https://" + instanceID + ".api.private." + region + ".kms.appdomain.cloud", nil
		} else {
			return "https://" + instanceID + ".api." + region + ".kms.appdomain.cloud", nil
		}
	}
	return "", core.SDKErrorf(nil, fmt.Sprintf("service URL for region '%s' not found", region), "invalid-region", common.GetComponentInfo())
}

// SetDefaultHeaders sets HTTP headers to be sent in every request
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) SetDefaultHeaders(headers http.Header) {
	headers.Add("Instance-ID", keyProtectCryptoUnitAPI.instanceID)
	keyProtectCryptoUnitAPI.Service.SetDefaultHeaders(headers)
}

// GetServiceURL returns the service URL
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) GetServiceURL() string {
	return keyProtectCryptoUnitAPI.Service.GetServiceURL()
}

// Logger interface for consistent logging across the SDK

// SetLogger allows clients to set a custom logger
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) SetLogger(logger core.Logger) {
	keyProtectCryptoUnitAPI.logger = logger
	if keyProtectCryptoUnitAPI.Service != nil {
		core.SetLogger(logger)
	}
}

// GetLogger returns the current logger
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) GetLogger() core.Logger {
	return keyProtectCryptoUnitAPI.logger
}

// ************ Crypto Unit Management ************

// CreateCryptoUnitSession establishes a connection to a specific crypto unit and creates a session.
// Multiple crypto units can be connected simultaneously. Each connection is tracked by cryptoUnitID.
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) CreateCryptoUnitSession(loginSpec *LoginSpec) error {
	keyPath, passphrase := splitKeyFileSpec(loginSpec.KeyFile)
	auths := []sessionAuth{
		{
			User:       loginSpec.Username,
			Keyfile:    keyPath,
			Passphrase: passphrase,
		},
	}
	for _, extra := range loginSpec.AdditionalAuths {
		extraPath, extraPassphrase := splitKeyFileSpec(extra.KeyFile)
		auths = append(auths, sessionAuth{User: extra.Username, Keyfile: extraPath, Passphrase: extraPassphrase})
	}
	// TODO: validate that the auth file exists
	_, err := keyProtectCryptoUnitAPI.connectCryptoUnit(auths, loginSpec.CryptoUnitID, loginSpec.Port)
	return err
}

func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) connectCryptoUnit(auths []sessionAuth, cryptoUnitID string, port int) (uintptr, error) {
	logger := keyProtectCryptoUnitAPI.logger
	username := sessionUsernames(auths)
	if cryptoUnitID == "" {
		return 0, fmt.Errorf("cryptoUnitID is required")
	}

	// Check if already connected to this crypto unit
	if _, exists := keyProtectCryptoUnitAPI.sessions.get(cryptoUnitID); exists {
		return 0, fmt.Errorf("already connected to crypto unit %s", cryptoUnitID)
	}

	// Create session via bridge
	sessionID, err := callCreateSession(
		keyProtectCryptoUnitAPI.Service.GetServiceURL(),
		keyProtectCryptoUnitAPI.instanceID,
		cryptoUnitID,
		auths,
		port,
		keyProtectCryptoUnitAPI.authenticator,
	)
	if err != nil {
		// Check if it's already a CryptoUnitAPIError and preserve it
		var apiErr *CryptoUnitAPIError
		if errors.As(err, &apiErr) {
			return 0, apiErr
		}
		return 0, fmt.Errorf("failed to connect to crypto unit %s: %w", cryptoUnitID, err)
	}

	// Store the session ID and username mapped to crypto unit ID

	// Ensure that the session is closed if there is an error
	clsSession := func() {
		if clsErr := callCloseSession(sessionID); clsErr != nil {
			logger.Error("error closing session: %s", clsErr)
		}
	}

	session, err := newSession(sessionID, cryptoUnitID, username)
	if err != nil {
		clsSession()
		return 0, err
	}
	if err := keyProtectCryptoUnitAPI.sessions.add(session); err != nil {
		// if there was an error adding to the session pool
		clsSession()
		return 0, err
	}
	keyProtectCryptoUnitAPI.usernames[cryptoUnitID] = username
	keyProtectCryptoUnitAPI.logger.Debug("Connected to cryptounit %s. UserName: %s", cryptoUnitID, username)
	return sessionID, nil
}

// getSessionID returns the session ID for a specific crypto unit.
// Returns an error if not connected to that crypto unit.
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) getSessionID(cryptoUnitID string) (uintptr, error) {
	session, exists := keyProtectCryptoUnitAPI.sessions.get(cryptoUnitID)
	if !exists {
		return 0, fmt.Errorf("not connected to crypto unit %s: call ConnectCryptoUnit first", cryptoUnitID)
	}
	return session.id, nil
}

// GetConnectedCryptoUnits returns a list of crypto unit IDs that are currently connected.
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) GetConnectedCryptoUnits() []string {
	return keyProtectCryptoUnitAPI.sessions.GetConnectedCryptoUnits()
}

// Disconnect closes the connection to a specific crypto unit.
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) Disconnect(cryptoUnitID string) error {
	// If no crypto unit specified, disconnect all
	if cryptoUnitID == "" {
		err := fmt.Errorf("no cryptounit id was provided '%s'", cryptoUnitID)
		err = core.SDKErrorf(err, "", "cryptounit-disconnect-error", common.GetComponentInfo())
		return err
	}

	// Disconnect specific crypto unit
	err := keyProtectCryptoUnitAPI.sessions.disconnect(cryptoUnitID)
	if err != nil {
		return err
	}
	delete(keyProtectCryptoUnitAPI.usernames, cryptoUnitID)

	keyProtectCryptoUnitAPI.logger.Info(fmt.Sprintf("Disconnected from cryptounit %s\n", cryptoUnitID))
	return nil
}

// Disconnect closes the connection to a specific crypto unit.
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) DisconnectAll() {
	cUS := keyProtectCryptoUnitAPI.sessions.GetConnectedCryptoUnits()
	keyProtectCryptoUnitAPI.sessions.disconnectAll()
	for _, cuID := range cUS {
		delete(keyProtectCryptoUnitAPI.usernames, cuID)
	}
}

func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) ListCryptoUnits() (cryptounits CryptoUnits, response *core.DetailedResponse, err error) {
	// Implementation will call internal bridge
	return keyProtectCryptoUnitAPI.ListCryptoUnitsWithContext(context.Background())
}

// ListCryptoUnitsWithContext Retrieve the cryptounits available to the instance
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) ListCryptoUnitsWithContext(ctx context.Context) (crytounits CryptoUnits, response *core.DetailedResponse, err error) {
	pathParamsMap := map[string]string{}
	logger := keyProtectCryptoUnitAPI.logger
	builder := core.NewRequestBuilder(core.GET)
	builder = builder.WithContext(ctx)
	_, err = builder.ResolveRequestURL(keyProtectCryptoUnitAPI.Service.Options.URL, `/api/v1/cryptounits`, pathParamsMap)
	if err != nil {
		err = core.SDKErrorf(err, "", "url-resolve-error", common.GetComponentInfo())
		return
	}

	sdkHeaders := createHeadersfromContext(ctx, "list-crypto-units", keyProtectCryptoUnitAPI.instanceID)
	for headerName, headerValue := range sdkHeaders {
		builder.AddHeader(headerName, headerValue)
	}

	logger.Debug("sdkHeaders for ListCryptoUnits")
	for key, val := range sdkHeaders {
		logger.Debug("    %s: %s", key, val)
	}
	request, err := builder.Build()
	if err != nil {
		err = core.SDKErrorf(err, "", "build-error", common.GetComponentInfo())
		return
	}

	var rawResponse *string
	response, err = keyProtectCryptoUnitAPI.Service.Request(request, &rawResponse)
	if err != nil {
		logger.Error("%#v", rawResponse)
		err = core.SDKErrorf(
			err,
			"",
			"request-error",
			common.GetComponentInfo(),
		)
		return
	}

	// The Result field can be a string, *string, or already parsed data
	var cryptoUnitArray []CryptoUnit
	var jsonStr string
	// Handle different types of Result
	switch v := response.Result.(type) {
	case string:
		jsonStr = v

	case *string:
		if v != nil {
			jsonStr = *v
		} else {
			err = core.SDKErrorf(nil, "response.Result is nil", "nil-result-error", common.GetComponentInfo())
			return
		}
	default:
		// Result is some other type - marshal it
		resultBytes, marshalErr := json.Marshal(response.Result)
		if marshalErr != nil {
			err = core.SDKErrorf(marshalErr, "error unmarshalling result", "marshal-result-error", common.GetComponentInfo())
			return
		}
		jsonStr = string(resultBytes)
	}

	// Now unmarshal the JSON string into the array
	err = json.Unmarshal([]byte(jsonStr), &cryptoUnitArray)
	if err != nil {
		err = core.SDKErrorf(err, "encounter problem with listing cryptounits", "unmarshal-error", common.GetComponentInfo())
		return
	}

	// Wrap the array in the CryptoUnits struct
	crytounits = CryptoUnits{
		CryptoUnits: cryptoUnitArray,
	}
	return
}

// ClaimCryptoUnit claims a specific cryptounit using a signature key file
// The signatureKeyPath should point to a file generated by GenerateSignatureKey
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) ClaimCryptoUnit(cryptoUnitID string, filepath string) error {
	return keyProtectCryptoUnitAPI.ClaimCryptoUnitWithContext(context.Background(), cryptoUnitID, filepath)
}

// ClaimCryptoUnitWithContext claims a specific cryptounit with context
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) ClaimCryptoUnitWithContext(ctx context.Context, cryptoUnitID string, filePath string) error {
	// Detach from the caller's cancellation signal. This operation touches
	// durable HSM state and must not be interrupted mid-flight; values
	// (auth tokens, headers) are still inherited from the parent context.
	ctx = detachContext(ctx)

	// Parse signature key file to extract MOD and PEXP
	modulusHex, exponentHex, err := parseSignatureKeyFile(filePath)
	if err != nil {
		return fmt.Errorf("failed to parse signature key file: %w", err)
	}

	// Convert RSA key to PKCS1 format
	pem, err := convertRSAKeyToPKCS1(modulusHex, exponentHex)
	if err != nil {
		return fmt.Errorf("failed to convert RSA key to PEM: %w", err)
	}

	// Create claim body
	claimBody, err := convertBytesToClaimBody(pem)
	if err != nil {
		return fmt.Errorf("failed to create claim body: %w", err)
	}

	pathParamsMap := map[string]string{}

	builder := core.NewRequestBuilder(core.POST)
	builder = builder.WithContext(ctx)

	_, err = builder.ResolveRequestURL(keyProtectCryptoUnitAPI.Service.Options.URL, `/api/v1/cryptounits/claim`, pathParamsMap)
	if err != nil {
		return core.SDKErrorf(err, "", "url-resolve-error", common.GetComponentInfo())
	}

	// Add headers
	sdkHeaders := createHeadersfromContext(ctx, "claim-cryptounit", keyProtectCryptoUnitAPI.instanceID)
	for headerName, headerValue := range sdkHeaders {
		builder.AddHeader(headerName, headerValue)
	}
	builder.AddHeader("Crypto-Unit-ID", cryptoUnitID)
	builder.AddHeader("Content-Type", "application/json")

	// Set request body
	_, err = builder.SetBodyContentJSON(claimBody)
	if err != nil {
		return core.SDKErrorf(err, "", "set-json-body-error", common.GetComponentInfo())
	}

	request, err := builder.Build()
	if err != nil {
		return core.SDKErrorf(err, "", "build-error", common.GetComponentInfo())
	}

	response, err := keyProtectCryptoUnitAPI.Service.Request(request, nil)
	if err != nil {
		keyProtectCryptoUnitAPI.logger.Error(
			fmt.Sprintf("Failed to claim cryptounit %s: %v...", cryptoUnitID, response),
		)
		// Extract HTTPProblem from the error chain
		var httpErr *core.HTTPProblem
		if errors.As(err, &httpErr) && httpErr.Response != nil {
			// Check for 500 Internal Server Error
			if httpErr.Response.StatusCode == 500 {
				return fmt.Errorf("failed to claim cryptounit %s: Internal Server Error: %w", cryptoUnitID, err)
			}
		}

		err = fmt.Errorf("failed to claim cryptounit %s: %w", cryptoUnitID, err)
		return err
	}

	return nil
}

// GetSessionInfo retrieves the current state of the HSM Session for a specific cryptounit
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) GetSessionInfo(cryptoUnitID string) (*SessionInfo, error) {
	sessionID, err := keyProtectCryptoUnitAPI.getSessionID(cryptoUnitID)
	if err != nil {
		return nil, err
	} else {
		keyProtectCryptoUnitAPI.logger.Info(
			fmt.Sprintf("cryptounit %s has an existing session", cryptoUnitID),
		)
	}
	// Get auth state as a proxy for HSM state
	_, sessErr := callGetCryptoUnitID(sessionID)
	if sessErr != nil {
		return nil, wrapError(sessErr, fmt.Sprintf("failed to get state for cryptounit %s", cryptoUnitID))
	}
	authState, err := callGetAuthState(sessionID)
	if err != nil {
		return nil, wrapError(err, fmt.Sprintf("failed to get state for cryptounit %s", cryptoUnitID))
	}

	// Get username
	username, exists := keyProtectCryptoUnitAPI.usernames[cryptoUnitID]
	if !exists {
		return nil, fmt.Errorf("error obtaining username associated with cryptounit: %s", cryptoUnitID)
	}
	// Validate authState is non-negative before conversion
	if authState < 0 {
		return nil, fmt.Errorf("invalid auth state: %d", authState)
	}
	return &SessionInfo{
		CryptoUnitID: cryptoUnitID,
		UserName:     username,
		AuthState:    uint32(authState),
	}, nil
}

// GetAuthState retrieves the authentication state for a specific crypto unit
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) GetAuthState(cryptoUnitID string) (uint32, error) {
	sessionID, err := keyProtectCryptoUnitAPI.getSessionID(cryptoUnitID)
	if err != nil {
		return 0, err
	}

	authState, err := callGetAuthState(sessionID)
	if err != nil {
		return 0, wrapError(err, fmt.Sprintf("failed to obtain auth state for cryptounit %s", cryptoUnitID))
	}

	// Validate authState is non-negative before conversion
	if authState < 0 {
		return 0, fmt.Errorf("invalid auth state: %d", authState)
	}
	return uint32(authState), nil
}

// ListUsers retrieves the list of users for a specific crypto unit
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) ListUsers(cryptoUnitID string) ([]UserInfo, error) {
	sessionID, err := keyProtectCryptoUnitAPI.getSessionID(cryptoUnitID)
	if err != nil {
		return nil, err
	}

	result, err := callListUsers(sessionID)
	if err != nil {
		return nil, wrapError(err, fmt.Sprintf("failed to list users for crypto unit %s", cryptoUnitID))
	}

	// Parse the result string into UserInfo array
	// Expected format:
	// Name                                          Permission   Mechanism      Attributes
	// 5d6ea6bf-3fac-4637-8e9f-b6fad5a82976-kp-user   00000002    RSA sign       I[0]A[CXI_GROUP=SLOT_0068]
	// ADMIN                                          22000000    RSA sign       Z[0]

	users := []UserInfo{}
	lines := strings.Split(result, "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		// Skip empty lines and header lines
		if line == "" || strings.HasPrefix(line, "Name") || strings.HasPrefix(line, "Found") {
			continue
		}

		// Parse the line using regex to handle variable whitespace
		// Pattern: username (spaces) permission (spaces) mechanism (spaces) attributes
		parts := strings.Fields(line)
		if len(parts) < 3 {
			continue // Skip malformed lines
		}

		// Extract fields
		username := parts[0]
		permissionStr := parts[1]

		// Parse permission as hex
		var permission uint32
		_, err := fmt.Sscanf(permissionStr, "%x", &permission)
		if err != nil {
			return nil, err
		}

		// Mechanism is the next field(s) - could be "RSA sign" (2 words)
		mechanismStart := 2
		mechanismEnd := mechanismStart

		// Find where attributes start (look for pattern like "I[" or "Z[")
		for i := mechanismStart; i < len(parts); i++ {
			if strings.Contains(parts[i], "[") {
				mechanismEnd = i
				break
			}
			mechanismEnd = i + 1
		}

		mechanism := strings.Join(parts[mechanismStart:mechanismEnd], " ")

		// Parse attributes
		var attributes UserAttributes
		if mechanismEnd < len(parts) {
			attrStr := strings.Join(parts[mechanismEnd:], "")
			attributes = parseUserAttributes(attrStr)
		}

		users = append(users, UserInfo{
			Username:    username,
			Permissions: permission,
			Mechanism:   mechanism,
			Attributes:  attributes,
		})
	}

	return users, nil
}

// parseUserAttributes parses the attribute string like "I[0]A[CXI_GROUP=SLOT_0068]Z[0]H[SHA-256]L[My Label]"
// into a structured UserAttributes object
func parseUserAttributes(attrStr string) UserAttributes {
	attrs := UserAttributes{
		ApplicationAttrs: make(map[string]string),
		FailedAuthCount:  -1, // -1 indicates not set
		AuthState:        -1, // -1 indicates not set
		Raw:              attrStr,
	}

	// Remove all spaces from the attribute string
	attrStr = strings.ReplaceAll(attrStr, " ", "")

	// Parse each attribute type
	i := 0
	for i < len(attrStr) {
		if i >= len(attrStr) {
			break
		}

		// Look for attribute prefix (A, H, Z, L, I)
		attrType := string(attrStr[i])

		// Check if next character is '['
		if i+1 >= len(attrStr) || attrStr[i+1] != '[' {
			i++
			continue
		}

		// Find the closing bracket
		start := i + 2
		end := start
		bracketCount := 1
		for end < len(attrStr) && bracketCount > 0 {
			if attrStr[end] == '[' {
				bracketCount++
			} else if attrStr[end] == ']' {
				bracketCount--
			}
			if bracketCount > 0 {
				end++
			}
		}

		if end >= len(attrStr) {
			break
		}

		value := attrStr[start:end]

		// Parse based on attribute type
		switch attrType {
		case "A":
			// Application attributes: A[CXI_GROUP=SLOT_0068]
			if strings.Contains(value, "=") {
				parts := strings.SplitN(value, "=", 2)
				if len(parts) == 2 {
					attrs.ApplicationAttrs[parts[0]] = parts[1]
				}
			} else {
				attrs.ApplicationAttrs["value"] = value
			}
		case "H":
			// Hash algorithm: H[SHA-256]
			attrs.HashAlgorithm = value
		case "Z":
			// Failed auth count: Z[0]
			if count, err := strconv.Atoi(value); err == nil {
				attrs.FailedAuthCount = count
			}
		case "L":
			// Slot label: L[CryptoServer PKCS11 Token]
			attrs.SlotLabel = value
		case "I":
			// Auth state: I[0] or I[1]
			if state, err := strconv.Atoi(value); err == nil {
				attrs.AuthState = state
			}
		}

		i = end + 1
	}

	return attrs
}

// AddUser adds a new user to a specific crypto unit
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) AddUser(cryptoUnitID string, req *AddUserRequest) error {
	return keyProtectCryptoUnitAPI.AddUserWithContext(context.Background(), cryptoUnitID, req)
}

// AddUserWithContext adds a new user to a specific crypto unit with context
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) AddUserWithContext(ctx context.Context, cryptoUnitID string, req *AddUserRequest) error {
	sdkHeaders := createHeadersfromContext(ctx, "add-user", keyProtectCryptoUnitAPI.instanceID)
	if req == nil {
		return fmt.Errorf("request cannot be nil")
	}
	if req.Username == "" {
		return fmt.Errorf("username is required")
	}

	sessionID, err := keyProtectCryptoUnitAPI.getSessionID(cryptoUnitID)
	if err != nil {
		return err
	}

	// Call the bridge function
	err = callAddUser(
		sessionID,
		req.Username,
		req.Mechanism,
		req.Token,      // credential
		req.CredHash,   // credHash
		req.Attributes, // attributes (empty for regular AddUser),
		sdkHeaders,
	)
	if err != nil {
		return fmt.Errorf("failed to add user to crypto unit %s: %w", cryptoUnitID, err)
	}

	return nil
}

// AddKMSUser retrieves crypto user metadata from the Key Protect API and adds the user to the specified crypto unit.
// This replicates the behavior of the CLI command: user add --type kmsCryptoUser
//
// The function:
// 1. Fetches crypto user metadata (username, public key, slot ID) from the Key Protect management API
// 2. Converts the PEM-formatted RSA public key to HSM format (MOD/PEXP)
// 3. Creates a temporary file with the converted key
// 4. Adds the user to the HSM with basic permissions and slot-specific attributes
// 5. Returns the updated list of users
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) AddKMSUser(ctx context.Context, cryptoUnitID string) ([]UserInfo, error) {
	// Detach from the caller's cancellation signal. This operation touches
	// durable HSM state and must not be interrupted mid-flight; values
	// (auth tokens, headers) are still inherited from the parent context.
	ctx = detachContext(ctx)

	keyProtectCryptoUnitAPI.logger.Info(
		fmt.Sprintf("Adding KMS User to crypto unit %s...", cryptoUnitID),
	)

	// Step 1: Get crypto user metadata from Key Protect API
	metadata, err := keyProtectCryptoUnitAPI.getCryptoUserMetadataWithContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get crypto user metadata: %w", err)
	}

	// Step 2: Convert PEM public key to RSA format (MOD/PEXP)
	rsaKey, err := convertPEMToRSAFormat(metadata.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to convert PEM to RSA format: %w", err)
	}

	// Step 3: Create temporary file for the RSA key
	tmpFile, err := os.CreateTemp("", "rsapub-*.key")
	if err != nil {
		return nil, fmt.Errorf("failed to create temporary file: %w", err)
	}
	defer os.Remove(tmpFile.Name())
	defer tmpFile.Close()

	if _, err := tmpFile.WriteString(rsaKey); err != nil {
		return nil, fmt.Errorf("failed to write RSA key to temp file: %w", err)
	}
	if err := tmpFile.Chmod(0o644); err != nil {
		return nil, fmt.Errorf("failed to set file permissions: %w", err)
	}
	tmpFile.Close() // Close before using in credential

	// Step 4: Calculate credential hash (SHA-256 of public key)
	credHash := fmt.Sprintf("%x", sha256Hash(metadata.PublicKey))

	// Step 5: Add user with KMS crypto user settings
	credential := fmt.Sprintf("%s#", tmpFile.Name()) // Format: filepath#passphrase (empty passphrase)
	userType := "kmsCryptoUser"                      // This constant is converted to "kms_crypto_user" by library layer

	// Format slot ID as SLOT_XXXX (4 digits, zero-padded)
	// The attributes are passed as a semicolon-separated string of key=value pairs
	attributes := fmt.Sprintf("CXI_GROUP=SLOT_%04d", metadata.SlotID)

	// Step 6: Get session ID
	req := AddUserRequest{
		Username:   metadata.Username,
		Mechanism:  userType,
		Token:      credential,
		CredHash:   credHash,
		Attributes: attributes,
	}
	if err := keyProtectCryptoUnitAPI.AddUserWithContext(ctx, cryptoUnitID, &req); err != nil {
		return nil, err
	}

	// Step 7: Return updated user list
	return keyProtectCryptoUnitAPI.ListUsers(cryptoUnitID)
}

// DeleteUser removes a user from a specific crypto unit
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) DeleteUser(cryptoUnitID string, username string) error {
	return keyProtectCryptoUnitAPI.DeleteUserWithContext(context.Background(), cryptoUnitID, username)
}

// DeleteUserWithContext removes a user from a specific crypto unit with context
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) DeleteUserWithContext(ctx context.Context, cryptoUnitID string, username string) error {
	if username == "" {
		return fmt.Errorf("username is required")
	}

	sessionID, err := keyProtectCryptoUnitAPI.getSessionID(cryptoUnitID)
	if err != nil {
		return err
	}

	err = callDeleteUser(sessionID, username)
	if err != nil {
		return fmt.Errorf("failed to delete user from crypto unit %s: %w", cryptoUnitID, err)
	}

	return nil
}

// GenerateSignatureKey generates an RSA signature key and saves it to a file.
//
// IMPORTANT: This is a LOCAL operation that does NOT require a connected session.
// The key is generated locally by the library and saved to the specified file path.
// This operation does not communicate with the HSM server.
//
// Parameters:
//   - instanceID: The ID of the Key Protect instance (not the crypto unit ID)
//   - req: Request containing file path, optional passphrase, and algorithm
//
// Returns:
//   - error: nil on success, error describing the failure otherwise
//
// Example:
//
//	// Generate signature key (no connection required)
//	req := &GenerateSignatureKeyRequest{
//	    FilePath:   "signature.key",
//	    Passphrase: "",
//	    Algorithm:  SigKeyAlgorithmRSA2048,
//	    Owner:      "admin",
//	}
//	err = client.GenerateSignatureKey(instanceID, req)
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) GenerateSignatureKey(instanceID string, req *SignatureKeyRequest) error {
	// Validate request
	if err := validateSignatureKeyRequest(req); err != nil {
		return fmt.Errorf("validation failed: %w", err)
	}
	// Extract key size from algorithm (e.g., "RSA-2048" -> "2048")
	keySizeBits := uint32(2048)

	// Call bridge layer to generate key using instance ID (no session required)
	// This is a local operation that doesn't communicate with the HSM
	respData, err := callGenerateSignatureKeyStatic(
		instanceID,
		req.FilePath,
		keySizeBits,
		req.Passphrase,
		req.Owner,
	)
	if err != nil {
		return fmt.Errorf("key generation failed: %w", err)
	}

	// Verify file was created
	if _, statErr := os.Stat(req.FilePath); statErr != nil {
		if os.IsNotExist(statErr) {
			return fmt.Errorf("key generation failed: file was not created at %s", req.FilePath)
		}
		return fmt.Errorf("key generation failed: unable to verify file creation: %w", statErr)
	}

	// Log success (respData contains generation details)
	_ = respData // Use response data if needed for logging

	return nil
}

// GetAuditLog retrieves the audit log for a specific crypto unit
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) GetAuditLog(cryptoUnitID string) (*AuditLog, error) {
	_, err := keyProtectCryptoUnitAPI.getSessionID(cryptoUnitID)
	if err != nil {
		return nil, err
	}

	// This would require additional bridge implementation
	return nil, fmt.Errorf("audit log retrieval not yet implemented in bridge layer")
}

// ListMasterKeys lists the Master Backup Keys for a specific crypto unit
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) ListMasterKeys(cryptoUnitID string) ([]MasterKeyInfo, error) {
	return keyProtectCryptoUnitAPI.ListMasterKeysWithContext(context.Background(), cryptoUnitID)
}

// ListMasterKeysWithContext lists the Master Backup Keys for a specific crypto unit
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) ListMasterKeysWithContext(ctx context.Context, cryptoUnitID string) ([]MasterKeyInfo, error) {
	sessionID, err := keyProtectCryptoUnitAPI.getSessionID(cryptoUnitID)
	if err != nil {
		return nil, err
	}

	result, err := callListMasterKeys(sessionID)
	if err != nil {
		return nil, fmt.Errorf("failed to list Master keys for crypto unit %s: %w", cryptoUnitID, err)
	}

	// Parse the table format result
	keys, parseErr := parseMasterKeyListOutput(result)
	if parseErr != nil {
		return nil, fmt.Errorf("failed to parse Master list output: %w", parseErr)
	}

	return keys, nil
}

// GenerateMasterKey generates a Master Backup Key for a specific crypto unit
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) GenerateMasterKey(cryptoUnitID string, mbkSpec *MasterKeyPartsSpec) (string, error) {
	return keyProtectCryptoUnitAPI.GenerateMasterKeyWithContext(context.Background(), cryptoUnitID, mbkSpec)
}

// GenerateMasterKeyWithContext generates a Master Backup Key for a specific crypto unit
// This function creates a new Master Key with the specified parameters including threshold (N/K) scheme
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) GenerateMasterKeyWithContext(ctx context.Context, cryptoUnitID string, mbkSpec *MasterKeyPartsSpec) (string, error) {
	// Detach from the caller's cancellation signal. This operation touches
	// durable HSM state and must not be interrupted mid-flight; values
	// (auth tokens, headers) are still inherited from the parent context.
	ctx = detachContext(ctx)

	if err := validateMasterKeyPartsSpec(mbkSpec); err != nil {
		return "", fmt.Errorf("invalid MasterKeyPartSpec: %w", err)
	}

	// Pad keyname to exactly 8 characters with spaces if shorter (matches CLI behavior)
	keyname := mbkSpec.KeyName
	if len(keyname) < 8 {
		keyname = keyname + strings.Repeat(" ", 8-len(keyname))
	}

	// Validate length before conversion
	if len(mbkSpec.KeyShareFiles) > 255 {
		return "", fmt.Errorf("too many key share files: %d (max 255)", len(mbkSpec.KeyShareFiles))
	}
	// #nosec G115 - Length is validated to be <= 255 before conversion
	n := uint8(len(mbkSpec.KeyShareFiles))
	// Construct the command
	// Note: Swapping N and K to match CLI semantics:
	// - CLI: n = total parts, k = threshold
	// - Our API: N = total parts, K = threshold
	// - C function expects: n = total parts, k = threshold
	request := &MasterKeyRequest{
		KeySpec:   strings.Join(mbkSpec.KeyShareFiles, ","),
		KeyType:   "AES",
		KeyLength: 32,
		N:         n,
		K:         mbkSpec.K, // threshold (minimum needed)
		KeyName:   keyname,
	}
	res, err := keyProtectCryptoUnitAPI.generateMasterKeyHelper(ctx, cryptoUnitID, request)
	if err != nil {
		return "", fmt.Errorf("failed to generate Master Key for crypto unit %s: %w", cryptoUnitID, err)
	}
	// Set file permissions for all generated keyshare files
	for _, keySpecName := range mbkSpec.KeyShareFiles {
		// Extract filename (before the # passphrase)
		parts := strings.Split(keySpecName, "#")
		if len(parts) > 0 {
			filename := parts[0]
			if err := os.Chmod(filename, 0o644); err != nil {
				return "", fmt.Errorf("failed to set permissions on %s: %w", filename, err)
			}
		}
	}
	return res, nil
}

// ImportMasterKey is a convenience wrapper around ImportMasterKeyWithContext)
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) ImportMasterKey(cryptoUnitID string, mbkSpec *MasterKeyPartsSpec) error {
	return keyProtectCryptoUnitAPI.ImportMasterKeyWithContext(context.Background(), cryptoUnitID, mbkSpec)
}

// ImportMasterKeyWithContext is the context-aware version of ImportMaster Key
// It allows for better control over timeouts and cancellation
// Parameters:
//   - ctx: Context for controlling timeouts and cancellation
//   - cryptoUnitID: The ID of the crypto unit to import the Master Key to
//   - request: ImportMaster KeyRequest containing the key specifications and slot number
//
// Like the 'master-key import' CLI command, when request.SlotNo is 0 or 3 the key
// is imported into the backup slot (8) and then the active slot (3), passing the
// number of authenticated admins to the management service. Afterwards the
// database record of the unit is seeded. If only that seeding fails, the HSM
// import has still succeeded and the returned error wraps ErrMBKSeedFailed
// (check with errors.Is, then run SyncMasterKeyRecord). Any other SlotNo imports
// into that single slot only and does not seed.
//
// Returns:
//   - error: Any error that occurred during the import
//
// Example:
//
//	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
//	defer cancel()
//	result, err := client.ImportMasterKeyWithContext(ctx, cryptoUnitID, importRequest)
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) ImportMasterKeyWithContext(ctx context.Context, cryptoUnitID string, request *MasterKeyPartsSpec) error {
	// Detach from the caller's cancellation signal. This operation touches
	// durable HSM state and must not be interrupted mid-flight; values
	// (auth tokens, headers) are still inherited from the parent context.
	ctx = detachContext(ctx)

	if request == nil {
		return fmt.Errorf("request cannot be nil")
	}

	// Validate required parameters
	if len(request.KeyShareFiles) == 0 {
		return fmt.Errorf("KeyShareFiles is required and cannot be empty")
	}
	if request.SlotNo < 0 {
		return fmt.Errorf("SlotNo must be non-negative")
	}

	// Default SlotNo to 3 if not set
	slotNo := request.SlotNo
	if slotNo == 0 {
		slotNo = 3
	}

	if _, err := keyProtectCryptoUnitAPI.getSessionID(cryptoUnitID); err != nil {
		return err
	}
	// Join the KeyShareFiles slice to comma-separated string
	keyspec := strings.Join(request.KeyShareFiles, ",")

	// Check if files exist
	for _, file := range request.KeyShareFiles {
		parts := strings.Split(file, "#")
		if len(parts) > 0 {
			if _, err := os.Stat(parts[0]); os.IsNotExist(err) {
				return fmt.Errorf("failed to find file: %s", parts[0])
			}
		}
	}
	// A specific slot other than the active one is imported as is.
	if slotNo != MBKSlotActive {
		if err := keyProtectCryptoUnitAPI.importKey(ctx, cryptoUnitID, keyspec, slotNo, 0, false); err != nil {
			return wrapError(err, fmt.Sprintf("failed to import Master Key for crypto unit %s", cryptoUnitID))
		}
		return nil
	}

	return importMasterKeyAndSeed(ctx, keyProtectCryptoUnitAPI, cryptoUnitID, keyspec)
}

// ImportMasterKeyToCryptoUnits imports an Master Key to multiple crypto units concurrently using goroutines
// and returns the results for each crypto unit. This function is useful when you need to import
// the same MasterKeyPartsSpec configuration to multiple crypto units in parallel.
//
// Parameters:
//   - cryptoUnitIDs: List of crypto unit IDs to import the Master Key to
//   - request: The ImportMaster KeyRequest containing the Master Key configuration
//
// Returns:
//   - []ImportMaster KeyResult: A slice containing the result for each crypto unit, including any errors
//
// Example:
//
//	cryptoUnitIDs := []string{"cu-1", "cu-2", "cu-3"}
//	request := &ImportMaster KeyRequest{
//	    KeyShareFiles: []string{"key1.key#pass1", "key2.key#pass2"},
//	    SlotNo: 3,
//	}
//	results := client.ImportMasterKeyToCryptoUnits(cryptoUnitIDs, request)
//	for _, result := range results {
//	    if result.Error != nil {
//	        fmt.Printf("Failed to import Master Key to %s: %v\n", result.CryptoUnitID, result.Error)
//	    } else {
//	        fmt.Printf("Successfully imported Master Key to %s: %s\n", result.CryptoUnitID, result.Result)
//	    }
//	}
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) ImportMasterKeyToCryptoUnits(ctx context.Context, cryptoUnitIDs []string, request *MasterKeyPartsSpec) error {
	// Detach from the caller's cancellation signal. This operation touches
	// durable HSM state and must not be interrupted mid-flight; values
	// (auth tokens, headers) are still inherited from the parent context.
	ctx = detachContext(ctx)

	// Create a channel to collect results
	logger := keyProtectCryptoUnitAPI.logger
	var allErrs error

	// Launch a goroutine for each crypto unit
	for _, cryptoUnitID := range cryptoUnitIDs {
		keyProtectCryptoUnitAPI.logger.Info(
			fmt.Sprintf("Importing Master Key to crypto unit %s...", cryptoUnitID),
		)
		err := keyProtectCryptoUnitAPI.ImportMasterKeyWithContext(ctx, cryptoUnitID, request)
		if errors.Is(err, ErrMBKSeedFailed) {
			// The HSM import succeeded; only the record seeding needs a record-sync.
			logger.Warn("%s", err.Error())
		} else if err != nil {
			logger.Error("error from import masterkey to cryptounit %s: %s", cryptoUnitID, err.Error())
			allErrs = errors.Join(allErrs, fmt.Errorf("import master key to cryptounit %s failed: %w", cryptoUnitID, err))
		}
	}

	return allErrs
}

// RotateMasterKey is a convenience wrapper around RotateMasterKeyWithContext
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) RotateMasterKey(cryptoUnitID string, spec *MasterKeyPartsSpec) (*MBKRotationResult, error) {
	return keyProtectCryptoUnitAPI.RotateMasterKeyWithContext(context.Background(), cryptoUnitID, spec)
}

// RotateMasterKeyWithContext is the context-aware version of RotateMasterKey.
// It rotates the Master Key of a single crypto unit. See RotateMasterKeyOnCryptoUnits
// for the rotation flow and its errors.
// Parameters:
//   - ctx: Context carrying values (auth tokens, headers) for the calls
//   - cryptoUnitID: The ID of the crypto unit to rotate the Master Key of
//   - spec: The new Master Key shares (KeyShareFiles), which must already exist
//
// Returns:
//   - *MBKRotationResult: The new rotation count, backup slot and hash. Nil if nothing was rotated
//   - error: Any error that occurred during the rotation
//
// Example:
//
//	result, err := client.RotateMasterKeyWithContext(ctx, cryptoUnitID, spec)
//	if errors.Is(err, dedicated.ErrMBKRecordSyncRequired) {
//	    _, err = client.SyncMasterKeyRecordWithContext(ctx, cryptoUnitID)
//	}
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) RotateMasterKeyWithContext(ctx context.Context, cryptoUnitID string, spec *MasterKeyPartsSpec) (*MBKRotationResult, error) {
	results, err := keyProtectCryptoUnitAPI.RotateMasterKeyOnCryptoUnits(ctx, []string{cryptoUnitID}, spec)
	if len(results) == 0 {
		return nil, err
	}
	return &results[0], err
}

// RotateMasterKeyOnCryptoUnits rotates the Master Key of the given crypto units,
// following the 'master-key rotate' CLI flow. The key share files in spec must
// already exist (see GenerateMasterKey), and the client must be connected to
// every crypto unit with enough admins to satisfy the signature threshold.
//
// All units are read first. If their rotation counts differ, every unit is
// rotated onto the highest count (sync mode). A single unit left locked by an
// earlier attempt is diagnosed against the HSM instead of rotated again.
//
// Like the CLI, it stops at the first failing unit and returns the results of
// the units already rotated. Use errors.Is with ErrMBKRotationIncomplete,
// ErrMBKRecordSyncRequired and ErrMBKOutOfSync to pick the recovery step.
// Parameters:
//   - ctx: Context carrying values (auth tokens, headers) for the calls
//   - cryptoUnitIDs: List of crypto unit IDs to rotate the Master Key of
//   - spec: The new Master Key shares (KeyShareFiles), which must already exist
//
// Returns:
//   - []MBKRotationResult: One result for each crypto unit rotated before any failure
//   - error: Any error that occurred during the rotation
//
// Example:
//
//	spec := &MasterKeyPartsSpec{KeyShareFiles: []string{"key1.key#pass1", "key2.key#pass2"}}
//	results, err := client.RotateMasterKeyOnCryptoUnits(ctx, []string{"cu-1", "cu-2"}, spec)
//	for _, result := range results {
//	    fmt.Printf("Rotated %s to rotation count %d\n", result.CryptoUnitID, result.RotationCount)
//	}
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) RotateMasterKeyOnCryptoUnits(ctx context.Context, cryptoUnitIDs []string, spec *MasterKeyPartsSpec) ([]MBKRotationResult, error) {
	// Detach from the caller's cancellation signal. This operation touches
	// durable HSM state and must not be interrupted mid-flight; values
	// (auth tokens, headers) are still inherited from the parent context.
	ctx = detachContext(ctx)

	// Validate required parameters
	if len(cryptoUnitIDs) == 0 {
		return nil, fmt.Errorf("at least one crypto unit ID is required")
	}
	keyspec, err := validateRotateSpec(spec)
	if err != nil {
		return nil, err
	}

	// Every unit needs a session before any of them is read or locked
	for _, cryptoUnitID := range cryptoUnitIDs {
		if _, err := keyProtectCryptoUnitAPI.getSessionID(cryptoUnitID); err != nil {
			return nil, err
		}
	}

	states := make(map[string]CryptoUnitMBKState, len(cryptoUnitIDs))
	for _, cryptoUnitID := range cryptoUnitIDs {
		state, err := keyProtectCryptoUnitAPI.GetMasterKeyStateWithContext(ctx, cryptoUnitID)
		if err != nil {
			return nil, err
		}
		states[cryptoUnitID] = *state
	}

	return rotateMasterKeyOnUnits(ctx, keyProtectCryptoUnitAPI, keyProtectCryptoUnitAPI.logger, cryptoUnitIDs, keyspec, states)
}

// InitializeCryptoUnits provisions every crypto unit belonging to instanceID
// through the full 7-step initialization pipeline.
//
// Each step is guarded by the live CryptoUnitState returned from
// ListCryptoUnitsWithContext, so the function is safe to call after a
// partial failure: it will resume from wherever each individual unit was
// left off, and it will bring lagging units up to the same state as the
// most-advanced units (catch-up).
//
// Step ordering and the states they produce:
//
//  1. ListCryptoUnitsWithContext   → determines per-unit resume point
//  2. GenerateSignatureKey         → local file (skipped when skr.Exists)
//  3. ClaimCryptoUnitWithContext   → state: claimed
//  4. createSessions (HSM login)
//  5. AddKMSUser                   → state: kms-authorized
//  6. GenerateMasterKeyWithContext → local file (skipped when mbkspec.Exists)
//  7. ImportMasterKeyToCryptoUnits → state: initialized / kms-initialized
//
// adminReq (additional admins) and thresholdReq are optional. When provided they are validated together with skr before any
// HSM state is changed.
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) InitializeCryptoUnits(
	ctx context.Context,
	skr *SignatureKeyRequest,
	adminReq []*AdditionalAdminRequest,
	thresholdReq *ThresholdRequest,
	mbkspec *MasterKeyPartsSpec,
	instanceID string,
) error {
	if skr == nil {
		return fmt.Errorf("signature key request cannot be nil")
	}

	if mbkspec == nil {
		return fmt.Errorf("master key parts spec cannot be nil")
	}

	// Validate the optional admins/threshold up front so a bad configuration
	// fails before any crypto unit is claimed.
	if thresholdReq != nil {
		if err := validateThreshold(thresholdReq.SignatureThreshold, thresholdReq.RevocationThreshold); err != nil {
			return fmt.Errorf("invalid threshold configuration: %w", err)
		}
	}

	if err := validateAdditionalAdmins(adminReq, skr, thresholdReq); err != nil {
		return fmt.Errorf("invalid additional admin configuration: %w", err)
	}

	// Detach from the caller's cancellation signal. This operation touches
	// durable HSM state and must not be interrupted mid-flight; values
	// (auth tokens, headers) are still inherited from the parent context.
	ctx = detachContext(ctx)

	logger := keyProtectCryptoUnitAPI.logger
	sdkHeaders := common.GetSdkHeaders(DefaultServiceName, "v1", "InitializeCryptoUnits")
	logger.Debug("sdkHeaders=%v", sdkHeaders)
	ctx = withHeaders(ctx, sdkHeaders)

	// ── Step 1: Discover the current state of every crypto unit ───────────────
	// The live state is the authoritative source for which steps each unit
	// still needs.  We always re-fetch here so that a retry after a partial
	// failure picks up where the HSM left off.  Placing this first lets the
	// remaining steps (including key generation) be skipped or conditioned on
	// the actual HSM state.
	cryptoUnits, _, err := keyProtectCryptoUnitAPI.ListCryptoUnitsWithContext(ctx)
	if err != nil {
		return fmt.Errorf("step 1 – list crypto units: %w", err)
	}
	if len(cryptoUnits.CryptoUnits) == 0 {
		return fmt.Errorf("step 1 – no crypto units found for instance %s", instanceID)
	}

	for i, cu := range cryptoUnits.CryptoUnits {
		logger.Info("step 1 – crypto unit [%d]: id=%s state=%s", i, cu.ID, cu.State)
	}

	// Determine the earliest step that still needs to run across ALL units.
	// A unit that is "behind" the others will pull the minimum down, ensuring
	// the lagging unit is caught up before the pipeline advances.
	startStep := instanceStartStep(cryptoUnits.CryptoUnits)
	logger.Info("step 1 – instance resume point: step %d", startStep)

	// ── Step 2: Generate the admin signature key (local operation) ────────────
	// Skipped when the caller already has a key on disk (skr.Exists == true).
	if !skr.Exists {
		if err := keyProtectCryptoUnitAPI.GenerateSignatureKey(keyProtectCryptoUnitAPI.instanceID, skr); err != nil {
			return fmt.Errorf("step 2 – generate signature key: %w", err)
		}
		logger.Info("step 2 – signature key generated: %s", skr.FilePath)
	} else {
		logger.Info("step 2 – attempting to use signature key specified: %s", skr.FilePath)
	}
	// ── Step 3: Claim each unit that has not yet been claimed ─────────────────
	// Per-unit guard: only units in available/reserved state need claiming.
	// Units already at claimed/kms-authorized/initialized are skipped.
	if startStep <= StepClaimUnits {
		for _, cu := range cryptoUnits.CryptoUnits {
			cuStep := cryptoUnitStartStep(cu)
			if cuStep > StepClaimUnits {
				logger.Info("step 3 – skipping claim for unit %s (state=%s, already claimed)", cu.ID, cu.State)
				continue
			}
			if err := keyProtectCryptoUnitAPI.ClaimCryptoUnitWithContext(ctx, cu.ID, skr.FilePath); err != nil {
				if apiErr, ok := errors.AsType[*CryptoUnitAPIError](err); ok {
					logger.Error("failed to claim cryptounit %s: %v", err)
					return fmt.Errorf("step 3 – claim crypto unit %s: %w", cu.ID, apiErr)
				}
				return fmt.Errorf("step 3 – claim crypto unit %s: %w", cu.ID, err)
			}
			logger.Info("step 3 – claimed crypto unit %s", cu.ID)
		}
	} else {
		logger.Info("step 3 – skipping claim phase (all units already at state ≥ claimed)")
	}

	// ── Step 4: Open HSM sessions for every unit ──────────────────────────────
	// Sessions are process-local and ephemeral — they are never persisted across
	// process restarts.  Steps 5, 6, and 7 all issue HSM commands that require
	// an active session, so this step is UNCONDITIONAL: it runs whenever the
	// pipeline reaches it, regardless of how far the units progressed on a
	// previous run.  There is no state on the HSM that records "a session was
	// previously opened", so startStep can never skip past this point.
	if startStep <= StepImportMBK {
		logger.Info("step 4 – creating sessions after claiming")
		if _, err := keyProtectCryptoUnitAPI.createSessions(ctx, cryptoUnits, AuthSpec{Username: initialAdminUsername, KeyFile: skr.keyFileSpec()}); err != nil {
			return fmt.Errorf("step 4 – create sessions: %w", err)
		}
	}

	// ── Step 4b: Create the additional admins (optional) ──────────────────────
	// Runs after the claim and session setup, before the KMS user is added.
	// The admin key files are generated first (local operation); an admin whose
	// key already exists on disk (Exists == true) is not regenerated.
	// Adding is idempotent per unit, so a retry skips admins already present.
	if len(adminReq) > 0 && startStep <= StepAddKMSUser {
		if err := keyProtectCryptoUnitAPI.generateAdditionalAdminKeys(adminReq); err != nil {
			return fmt.Errorf("step 4b – generate additional admin keys: %w", err)
		}

		for _, cu := range cryptoUnits.CryptoUnits {
			if cryptoUnitStartStep(cu) > StepAddKMSUser {
				logger.Info("step 4b – skipping additional admins for unit %s (state=%s)", cu.ID, cu.State)
				continue
			}
			if err := keyProtectCryptoUnitAPI.addAdditionalAdmins(ctx, cu.ID, adminReq); err != nil {
				return fmt.Errorf("step 4b – add additional admins: %w", err)
			}
		}
	}

	// ── Step 4c: Set the signature/revocation threshold (optional) ────────────
	// Runs once the additional admins exist and before the KMS user is added,
	// because the threshold can only be configured in the 'claimed' state.
	// Skipped when both values are 1 (the HSM default).
	if thresholdNeedsSetting(thresholdReq) && startStep <= StepAddKMSUser {
		var restarted []CryptoUnit
		for _, cu := range cryptoUnits.CryptoUnits {
			if !canSetThreshold(cu.State) {
				logger.Info("step 4c – skipping threshold for unit %s (state=%s)", cu.ID, cu.State)
				continue
			}
			// A previous run may have applied the threshold already (the unit
			// can then no longer be configured). Skip setting it, but still
			// reconnect below so the session uses the quorum signers.
			if current, err := thresholdsFromUnits([]CryptoUnit{cu}, cu.ID); err == nil && thresholdMatches(current[0], thresholdReq) {
				logger.Info("step 4c – threshold already set for crypto unit %s (signature=%d, revocation=%d)",
					cu.ID, thresholdReq.SignatureThreshold, thresholdReq.RevocationThreshold)
				restarted = append(restarted, cu)
				continue
			}
			if err := keyProtectCryptoUnitAPI.SetThresholdWithContext(ctx, cu.ID, thresholdReq.SignatureThreshold, thresholdReq.RevocationThreshold); err != nil {
				return fmt.Errorf("step 4c – set threshold for crypto unit %s: %w", cu.ID, err)
			}
			logger.Info("step 4c – threshold set for crypto unit %s (signature=%d, revocation=%d)",
				cu.ID, thresholdReq.SignatureThreshold, thresholdReq.RevocationThreshold)
			restarted = append(restarted, cu)
		}

		// The HSM restarts after the threshold is applied, which invalidates the
		// open session. Reopen it so the remaining steps can run. The new session
		// authenticates the quorum signers (ADMIN only when skr.QuorumSigner is
		// set), so commands carry several admins' signatures. Only the first
		// max(signature, revocation) signers are used.
		for _, cu := range restarted {
			if err := keyProtectCryptoUnitAPI.Disconnect(cu.ID); err != nil {
				return fmt.Errorf("step 4c – disconnect crypto unit %s: %w", cu.ID, err)
			}
		}
		if len(restarted) > 0 {
			signers := quorumSessionAuths(skr, adminReq, max(thresholdReq.SignatureThreshold, thresholdReq.RevocationThreshold))
			// validateAdditionalAdmins guarantees at least one signer here.
			logger.Info("step 4c – reconnecting with %d quorum signer(s)", len(signers))
			if err := keyProtectCryptoUnitAPI.reconnectSessions(ctx, restarted, signers[0], signers[1:]...); err != nil {
				return fmt.Errorf("step 4c – reconnect after threshold: %w", err)
			}
		}

		// Confirm the thresholds took effect with the requested values. The
		// units are listed once and all restarted units are checked against it.
		if len(restarted) > 0 {
			if err := keyProtectCryptoUnitAPI.verifyThresholds(ctx, restarted, thresholdReq); err != nil {
				return fmt.Errorf("step 4c – verify threshold: %w", err)
			}
			logger.Info("step 4c – threshold verified for %d crypto unit(s)", len(restarted))
		}
	}

	// ── Step 5: Add KMS user to each unit that is not yet kms-authorized ──────
	// Per-unit guard: units already at kms-authorized or beyond are skipped.
	if startStep <= StepAddKMSUser {
		for _, cu := range cryptoUnits.CryptoUnits {
			cuStep := cryptoUnitStartStep(cu)
			if cuStep > StepAddKMSUser {
				logger.Info("step 5 – skipping AddKMSUser for unit %s (state=%s)", cu.ID, cu.State)
				continue
			}
			if _, err := keyProtectCryptoUnitAPI.AddKMSUser(ctx, cu.ID); err != nil {
				return fmt.Errorf("step 5 – add KMS user for crypto unit %s: %w", cu.ID, err)
			}
			logger.Info("step 5 – KMS user added to crypto unit %s", cu.ID)
		}
	} else {
		logger.Info("step 5 – skipping AddKMSUser phase (all units already kms-authorized or beyond)")
	}

	// ── Step 6: Generate the Master Key parts (local operation) ───────────────
	// Only one unit is used as the generation source; the key is then
	// distributed in Step 7.  Skipped when the caller already has key share
	// files on disk (mbkspec.Exists == true).
	if startStep <= StepGenerateMBK {
		if !mbkspec.Exists {
			baseCryptoUnitID := cryptoUnits.CryptoUnits[0].ID
			str, err := keyProtectCryptoUnitAPI.GenerateMasterKeyWithContext(ctx, baseCryptoUnitID, mbkspec)
			if err != nil {
				return fmt.Errorf("step 6 – generate master key: %w", err)
			}
			logger.Info("step 6 – master key generated: %v", str)
		} else {
			logger.Info("step 6 – using pre-existing master key parts for KMS instance: %s", instanceID)
		}
	} else {
		logger.Info("step 6 – skipping master key generation (all units already past kms-authorized)")
	}

	// ── Step 7: Import the Master Key to every unit that needs it ─────────────
	// Per-unit guard: only units not yet initialized receive the import.
	if startStep <= StepImportMBK {
		// Build the list of unit IDs that still need the MBK imported.
		// Units at initialized/kms-initialized are excluded so that an
		// already-commissioned unit is never overwritten.
		var pendingIDs []string
		for _, cu := range cryptoUnits.CryptoUnits {
			if cryptoUnitStartStep(cu) <= StepImportMBK {
				pendingIDs = append(pendingIDs, cu.ID)
			} else {
				logger.Info("step 7 – skipping MBK import for unit %s (state=%s, already initialized)", cu.ID, cu.State)
			}
		}
		if len(pendingIDs) > 0 {
			if err := keyProtectCryptoUnitAPI.ImportMasterKeyToCryptoUnits(ctx, pendingIDs, mbkspec); err != nil {
				return fmt.Errorf("step 7 – import master key: %w", err)
			}
		}
	} else {
		logger.Info("step 7 – skipping MBK import (all units already initialized)")
	}

	logger.Info("KMS instance %s is ready to use", instanceID)
	return nil
}

// ZeroizeCryptoUnit will erase all data for a specific crypto unit
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) ZeroizeCryptoUnit(cryptoUnitID string) error {
	return keyProtectCryptoUnitAPI.ZeroizeCryptoUnitWithContext(context.Background(), cryptoUnitID)
}

func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) ZeroizeCryptoUnitWithContext(ctx context.Context, cryptoUnitID string) error {
	if err := keyProtectCryptoUnitAPI.Disconnect(cryptoUnitID); err != nil {
		return fmt.Errorf("error trying to disconnecting session for cryptounit %s: %s", cryptoUnitID, err.Error())
	}
	keyProtectCryptoUnitAPI.logger.Debug(fmt.Sprintf("Zeroizing crypto unit %s...\n", cryptoUnitID))
	pathParamsMap := map[string]string{
		"crypto_unit_id": cryptoUnitID,
	}

	builder := core.NewRequestBuilder(core.POST)
	builder = builder.WithContext(ctx)
	_, err := builder.ResolveRequestURL(keyProtectCryptoUnitAPI.Service.Options.URL, `/api/v1/crypto_units/{crypto_unit_id}/zeroize`, pathParamsMap)
	if err != nil {
		err = core.SDKErrorf(err, "", "url-resolve-error", common.GetComponentInfo())
		return err
	}

	sdkHeaders := createHeadersfromContext(ctx, "zeroize-cryptounits", keyProtectCryptoUnitAPI.instanceID)
	sdkHeaders["Crypto-Unit-ID"] = cryptoUnitID
	for headerName, headerValue := range sdkHeaders {
		builder.AddHeader(headerName, headerValue)
	}

	request, err := builder.Build()
	if err != nil {
		err = core.SDKErrorf(err, "", "build-error", common.GetComponentInfo())
		return err
	}

	var rawResponse *string
	response, err := keyProtectCryptoUnitAPI.Service.Request(request, &rawResponse)
	if err != nil {
		err = core.SDKErrorf(err, "", "request-error", common.GetComponentInfo())
		return err
	}
	if response.StatusCode < 200 && response.StatusCode > 299 {
		return core.SDKErrorf(err, "", "request-error", common.GetComponentInfo())
	}
	return nil
}

// SetThreshold configures the signature and revocation thresholds of a crypto unit.
//
// The crypto unit must be in the 'claimed' state, and the threshold can only be
// set once. The client must already be connected to the crypto unit with a user
// that has the admin permission. The thresholds must be between MinThreshold and
// MaxThreshold, and the crypto unit must have at least max(signature, revocation)
// admins.
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) SetThreshold(cryptoUnitID string, signatureThreshold, revocationThreshold int) error {
	return keyProtectCryptoUnitAPI.SetThresholdWithContext(context.Background(), cryptoUnitID, signatureThreshold, revocationThreshold)
}

// SetThresholdWithContext configures the signature and revocation thresholds of a crypto unit with context
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) SetThresholdWithContext(ctx context.Context, cryptoUnitID string, signatureThreshold, revocationThreshold int) error {
	// Detach from the caller's cancellation signal. This operation touches
	// durable HSM state and must not be interrupted mid-flight; values
	// (auth tokens, headers) are still inherited from the parent context.
	ctx = detachContext(ctx)

	logger := keyProtectCryptoUnitAPI.logger
	if err := validateThreshold(signatureThreshold, revocationThreshold); err != nil {
		return err
	}

	sessionID, err := keyProtectCryptoUnitAPI.getSessionID(cryptoUnitID)
	if err != nil {
		return err
	}

	// Make sure enough admins exist to satisfy the thresholds before asking for a signed config
	users, err := keyProtectCryptoUnitAPI.ListUsers(cryptoUnitID)
	if err != nil {
		return fmt.Errorf("failed to list users for crypto unit %s: %w", cryptoUnitID, err)
	}
	if err := validateThresholdAdminCount(users, signatureThreshold, revocationThreshold); err != nil {
		return fmt.Errorf("failed to set threshold: %w", err)
	}

	sdkHeaders := createHeadersfromContext(ctx, "set-threshold", keyProtectCryptoUnitAPI.instanceID)
	sdkHeaders["Crypto-Unit-ID"] = cryptoUnitID
	sdkHeaders["Signature-Threshold"] = strconv.Itoa(signatureThreshold)
	sdkHeaders["Revocation-Threshold"] = strconv.Itoa(revocationThreshold)

	thresholdConfig, err := keyProtectCryptoUnitAPI.getThresholdConfigWithContext(ctx, cryptoUnitID, sdkHeaders)
	if err != nil {
		if strings.Contains(err.Error(), "Threshold configuration can only be performed in 'claimed' state") {
			logger.Warn("If setting the threshold previously failed on a crypto unit, retry setting the threshold specifically for that failed crypto unit.")
		}
		return fmt.Errorf("failed to set threshold: %w", err)
	}

	publicKeyContent, err := base64.StdEncoding.DecodeString(thresholdConfig.PublicKeyContent)
	if err != nil {
		return fmt.Errorf("failed to decode public key content: %w", err)
	}
	signedConfigContent, err := base64.StdEncoding.DecodeString(thresholdConfig.SignedConfigContent)
	if err != nil {
		return fmt.Errorf("failed to decode signed config content: %w", err)
	}

	// Isolated temp dir per crypto unit — prevents name collisions and ensures
	// cleanup of both files even on early return or panic.
	tmpDir, err := os.MkdirTemp("", fmt.Sprintf("threshold-%s-*", cryptoUnitID))
	if err != nil {
		return fmt.Errorf("failed to create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	pubKeyPath := filepath.Join(tmpDir, ThresholdPublicKeyFile)
	if err := os.WriteFile(pubKeyPath, publicKeyContent, 0600); err != nil {
		return fmt.Errorf("failed to write public key file: %w", err)
	}
	// signedConfigContent is a Utimaco Signed Configuration File (.scf), not raw cfg.
	scfPath := filepath.Join(tmpDir, ThresholdSignedCfgFile)
	if err := os.WriteFile(scfPath, signedConfigContent, 0600); err != nil {
		return fmt.Errorf("failed to write signed config file: %w", err)
	}

	if err := callAltMdlSigKeyLoad(sessionID, pubKeyPath, sdkHeaders); err != nil {
		return wrapError(err, fmt.Sprintf("failed to load trusted signing key for crypto unit %s", cryptoUnitID))
	}

	if err := callFileLoad(sessionID, scfPath, sdkHeaders); err != nil {
		return wrapError(err, fmt.Sprintf("failed to load signed config for crypto unit %s", cryptoUnitID))
	}

	if err := callRestart(sessionID, sdkHeaders); err != nil {
		return wrapError(err, fmt.Sprintf("failed to restart crypto unit %s", cryptoUnitID))
	}

	logger.Info("Threshold configuration applied and HSM restarting for crypto unit %s: signature-threshold=%d, revocation-threshold=%d",
		cryptoUnitID, signatureThreshold, revocationThreshold)
	return nil
}

// GetThreshold returns the signature and revocation thresholds of the crypto
// units in the instance. When cryptoUnitID is empty all crypto units are
// returned, otherwise only the given one (an error is returned if it is not
// found). A threshold of 0 means it has not been configured.
//
// This reads the management API only, so no crypto unit session is required.
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) GetThreshold(cryptoUnitID string) ([]CryptoUnitThreshold, error) {
	return keyProtectCryptoUnitAPI.GetThresholdWithContext(context.Background(), cryptoUnitID)
}

// GetThresholdWithContext returns the thresholds of the crypto units with context
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) GetThresholdWithContext(ctx context.Context, cryptoUnitID string) ([]CryptoUnitThreshold, error) {
	cryptoUnits, _, err := keyProtectCryptoUnitAPI.ListCryptoUnitsWithContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get crypto units: %w", err)
	}
	return thresholdsFromUnits(cryptoUnits.CryptoUnits, cryptoUnitID)
}

// Internal Functions

// getThresholdConfigWithContext requests the signed threshold configuration from the Key Protect management API
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) getThresholdConfigWithContext(ctx context.Context, cryptoUnitID string, headers map[string]string) (*ThresholdConfigResponse, error) {
	builder := core.NewRequestBuilder(core.POST)
	builder = builder.WithContext(ctx)
	_, err := builder.ResolveRequestURL(keyProtectCryptoUnitAPI.Service.Options.URL, `/api/v1/crypto_units/threshold_config`, nil)
	if err != nil {
		return nil, core.SDKErrorf(err, "", "url-resolve-error", common.GetComponentInfo())
	}

	for headerName, headerValue := range headers {
		builder.AddHeader(headerName, headerValue)
	}

	request, err := builder.Build()
	if err != nil {
		return nil, core.SDKErrorf(err, "", "build-error", common.GetComponentInfo())
	}

	var rawResponse *string
	response, err := keyProtectCryptoUnitAPI.Service.Request(request, &rawResponse)
	if err != nil {
		return nil, core.SDKErrorf(err, "", "request-error", common.GetComponentInfo())
	}

	jsonBytesPtr, ok := response.Result.(*string)
	if !ok {
		return nil, fmt.Errorf("unexpected response type: %T", response.Result)
	}

	var thresholdConfig ThresholdConfigResponse
	if err := json.Unmarshal([]byte(*jsonBytesPtr), &thresholdConfig); err != nil {
		return nil, fmt.Errorf("failed to unmarshal threshold config: %w", err)
	}

	return &thresholdConfig, nil
}

// getCryptoUserMetadata retrieves crypto user metadata from the Key Protect management API
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) getCryptoUserMetadataWithContext(ctx context.Context) (*CryptoUserMetadata, error) {
	builder := core.NewRequestBuilder(core.GET)
	builder = builder.WithContext(ctx)
	_, err := builder.ResolveRequestURL(keyProtectCryptoUnitAPI.Service.Options.URL, `/api/v1/cryptouser/metadata`, nil)
	if err != nil {
		return nil, core.SDKErrorf(err, "", "url-resolve-error", common.GetComponentInfo())
	}

	sdkHeaders := common.GetSdkHeaders(DefaultServiceName, "v1", "GetCryptoUserMetadata")
	for headerName, headerValue := range sdkHeaders {
		builder.AddHeader(headerName, headerValue)
	}
	builder.AddHeader("Instance-ID", keyProtectCryptoUnitAPI.instanceID)

	request, err := builder.Build()
	if err != nil {
		return nil, core.SDKErrorf(err, "", "build-error", common.GetComponentInfo())
	}

	var rawResponse *string
	response, err := keyProtectCryptoUnitAPI.Service.Request(request, &rawResponse)
	if err != nil {
		return nil, core.SDKErrorf(err, "", "request-error", common.GetComponentInfo())
	}

	jsonBytesPtr, ok := response.Result.(*string)
	if !ok {
		return nil, fmt.Errorf("unexpected response type: %T", response.Result)
	}
	// Parse the response
	var metadata CryptoUserMetadata

	err = json.Unmarshal([]byte(*jsonBytesPtr), &metadata)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal crypto user metadata: %w", err)
	}
	return &metadata, nil
}

// Master Key slots. Slot 3 is the active slot; slots 8-12 hold backups.
const (
	MBKSlotActive = 3
	MBKSlotBackup = 8
)

// rotationSlots is the fixed cycle of backup slots used by rotation, indexed by
// rotation_count % 5, so consecutive rotations never overwrite the same slot.
var rotationSlots = [5]int{9, 10, 11, 12, 8}

// backupSlots are all slots that may hold a backup Master Key.
var backupSlots = []int{8, 9, 10, 11, 12}

// hsmGenerationDateLayout is the date+time format of the HSM master key list output.
const hsmGenerationDateLayout = "2006/01/02 15:04:05"

// Actions reported by SyncMasterKeyRecord.
const (
	RecordSyncActionSeeded   = "seeded"   // hashed_mbk written for the first time
	RecordSyncActionRepaired = "repaired" // DB updated after the HSM rotation completed
	RecordSyncActionNoOp     = "no-op"    // nothing to repair
)

// Errors returned by rotation and record-sync. Use errors.Is to test for them.
var (
	// ErrMBKRotationIncomplete means the HSM state could not be confirmed or is
	// partially updated. Running rotate again completes or recovers it.
	ErrMBKRotationIncomplete = errors.New("master key rotation could not be completed or confirmed; re-run the rotation")

	// ErrMBKRecordSyncRequired means the rotation finished on the HSM but the
	// database record was not updated. Run SyncMasterKeyRecord to repair it.
	ErrMBKRecordSyncRequired = errors.New("master key rotation completed on the hardware but the database record is out of date; run record-sync")

	// ErrMBKOutOfSync means the crypto units were not all updated, so their
	// rotation counts differ. Re-running rotate syncs all crypto units.
	ErrMBKOutOfSync = errors.New("master key rotation aborted; the crypto units are not in sync, re-run the rotation to sync them")

	// ErrMBKSeedFailed is returned as a warning by ImportMasterKey when the
	// import succeeded but the database record could not be seeded. Run
	// SyncMasterKeyRecord to repair it; rotation is blocked until then.
	ErrMBKSeedFailed = errors.New("master key import succeeded but the database record could not be updated; run record-sync")
)

// CryptoUnitMBKState is the Master Key state of a crypto unit held by the
// management service (GET /api/v1/crypto_units/{id}/master_key).
type CryptoUnitMBKState struct {
	// HashedMBK is nil when the DB column is NULL (not yet seeded).
	HashedMBK             *string    `json:"hashed_MK"`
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

// MBKRotationResult is the outcome of rotating the Master Key of one crypto unit.
type MBKRotationResult struct {
	CryptoUnitID     string
	RotationCount    int
	TargetBackupSlot int
	NewHashedMBK     string
}

// RecordSyncResult is the outcome of SyncMasterKeyRecord for one crypto unit.
type RecordSyncResult struct {
	CryptoUnitID  string
	Action        string // one of the RecordSyncAction constants
	Message       string
	RotationCount int
}

// rotateMBKRequest is the body of POST .../master_key/rotate.
//
// Preflight: empty body, CMS validates and locks the unit (allow_import=false).
// Commit: NewHashedMBK and SlotHashes after both HSM imports succeeded.
// Abort: Aborted=true only releases the preflight lock.
// Sync: SkipValidation=true with BaseRotationCount lands every unit on the same count.
type rotateMBKRequest struct {
	NewHashedMBK      string            `json:"newHashedMK"`
	SlotHashes        map[string]string `json:"slotHashes"`
	Aborted           bool              `json:"aborted,omitempty"`
	SkipValidation    bool              `json:"skipValidation,omitempty"`
	BaseRotationCount *int              `json:"baseRotationCount,omitempty"`
}

type rotateMBKResponse struct {
	RotationCount    int    `json:"rotationCount"`
	TargetBackupSlot int    `json:"targetBackupSlot"`
	NewHashedMBK     string `json:"newHashedMK"`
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
	RotationCount  int                `json:"rotationCount,omitempty"`
	OldHashedMBK   string             `json:"oldHashedMBK,omitempty"`
}

type recordSyncResponse struct {
	RotationCount int    `json:"rotationCount"`
	Message       string `json:"message"`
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
// value, plus the slot 3 generation date. Each data row is:
//
//	slot name len algo type k YYYY/MM/DD HH:MM:SS keyCheckValue
func parseSlotHashes(raw string) (map[int]string, time.Time, error) {
	hashes := make(map[int]string)
	var slot3Date time.Time
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "slot") || strings.HasPrefix(line, "-") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 9 {
			continue
		}
		slot, err := strconv.Atoi(fields[0])
		if err != nil {
			continue
		}
		hashes[slot] = fields[8]
		if slot == MBKSlotActive {
			d, err := time.Parse(hsmGenerationDateLayout, fields[6]+" "+fields[7])
			if err != nil {
				return nil, time.Time{}, fmt.Errorf("failed to parse slot 3 generation date %q %q: %w", fields[6], fields[7], err)
			}
			slot3Date = d
		}
	}
	if len(hashes) == 0 {
		return nil, time.Time{}, errors.New("could not parse any master key slots from the HSM list output")
	}
	return hashes, slot3Date, nil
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

// rotationPlan is the path chosen from the Master Key state of all crypto units.
type rotationPlan struct {
	// syncMode: rotation counts differ. Every unit is rotated as if its count
	// were leader.RotationCount-1, with validation skipped.
	syncMode bool
	leader   CryptoUnitMBKState
	// singlePartial: exactly one unit, locked with no committed rotation.
	singlePartial bool
}

// planRotation decides how to rotate the given units from their states.
func planRotation(ids []string, states map[string]CryptoUnitMBKState) rotationPlan {
	var p rotationPlan
	if len(ids) == 0 {
		return p
	}
	p.leader = states[ids[0]]
	for _, id := range ids[1:] {
		s := states[id]
		if s.RotationCount != p.leader.RotationCount {
			p.syncMode = true
		}
		if s.RotationCount > p.leader.RotationCount {
			p.leader = s
		}
	}
	if p.syncMode {
		// The first loop may have missed a unit surpassed after a leader change.
		for _, id := range ids {
			if s := states[id]; s.RotationCount > p.leader.RotationCount {
				p.leader = s
			}
		}
		return p
	}
	p.singlePartial = len(ids) == 1 && isFreshRotationState(states[ids[0]])
	return p
}

// mbkOps is what the rotate and record-sync flows need from the client. It is
// an interface so the flows can be tested without an HSM or management service.
type mbkOps interface {
	// rotateRecord calls POST .../master_key/rotate.
	rotateRecord(ctx context.Context, cuID string, req rotateMBKRequest) (*rotateMBKResponse, error)
	// syncRecord calls POST .../master_key/record/sync.
	syncRecord(ctx context.Context, cuID string, req recordSyncRequest) (*recordSyncResponse, error)
	// importKey imports the key shares into a slot of the unit.
	importKey(ctx context.Context, cuID, keyspec string, slot, authenticatedAdmins int, isRotate bool) error
	// listSlots reads slot -> hash and the slot 3 generation date from the HSM.
	listSlots(cuID string) (map[int]string, time.Time, error)
	// authenticatedAdmins returns the number of authenticated admins of the session.
	authenticatedAdmins(cuID string) (int, error)
}

// seedMasterKeyRecord reads the slot hashes from the HSM and seeds the database
// record of the unit (scenario 2). rotation_count is not touched by CMS.
func seedMasterKeyRecord(ctx context.Context, ops mbkOps, cuID string) (*recordSyncResponse, error) {
	hashes, genDate, err := ops.listSlots(cuID)
	if err != nil {
		return nil, err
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
	var base *int
	if plan.syncMode {
		b := plan.leader.RotationCount - 1
		base = &b
		current.RotationCount = b
	}
	target := targetBackupSlot(current.RotationCount)

	// Single unit left locked by an earlier attempt: compare slot 3 with the
	// target backup slot to find out whether the rotation reached the HSM.
	if plan.singlePartial {
		hashes, _, err := ops.listSlots(cuID)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrMBKRotationIncomplete, err)
		}
		slot3, backup := hashes[MBKSlotActive], hashes[target]
		if slot3 != "" && backup != "" && slot3 == backup {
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

	// Step 0: preflight. CMS validates the import gate and locks the unit
	// (is_import_successful=FALSE, allow_import=FALSE) before any HSM write.
	if _, err := ops.rotateRecord(ctx, cuID, rotateMBKRequest{SkipValidation: skipValidation, BaseRotationCount: base}); err != nil {
		return nil, err
	}

	adminCount, err := ops.authenticatedAdmins(cuID)
	if err != nil {
		abortRotation(ctx, ops, logger, cuID)
		return nil, fmt.Errorf("failed to retrieve authenticated admin count: %w", err)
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
				if h, ok := hashes[MBKSlotActive]; ok {
					active = h
				}
				detail = fmt.Sprintf(" (backup slot %d holds the new master key hash=%s, active slot: %s)", target, backupHash, active)
			}
		}
		return nil, fmt.Errorf("%w: the new master key was stored but could not be activated%s: %v", ErrMBKRotationIncomplete, detail, err)
	}

	// Step 3: read back the slot hashes.
	hashes, _, err := ops.listSlots(cuID)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMBKRotationIncomplete, err)
	}
	newHash, ok := hashes[MBKSlotActive]
	if !ok {
		return nil, fmt.Errorf("%w: slot %d not found after import", ErrMBKRotationIncomplete, MBKSlotActive)
	}

	// Step 4: the active key must match one of the backup slots.
	found := false
	for _, s := range backupSlots {
		if h, exists := hashes[s]; exists && h == newHash {
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("%w: the active master key matches no backup slot", ErrMBKRotationIncomplete)
	}

	// Step 5: commit atomically to the database.
	slotHashes := make(map[string]string, len(hashes))
	for slot, h := range hashes {
		slotHashes[strconv.Itoa(slot)] = h
	}
	resp, err := ops.rotateRecord(ctx, cuID, rotateMBKRequest{
		NewHashedMBK:      newHash,
		SlotHashes:        slotHashes,
		SkipValidation:    skipValidation,
		BaseRotationCount: base,
	})
	if err != nil {
		// With several units the right recovery is to re-run rotate; record-sync
		// is only correct for a single unit.
		if cuCount > 1 {
			return nil, fmt.Errorf("%w: %v", ErrMBKOutOfSync, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrMBKRecordSyncRequired, err)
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
	plan := planRotation(cuIDs, states)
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
	slot3, ok := hashes[MBKSlotActive]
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
			return nil, fmt.Errorf("failed to seed the master key record in CMS: %w", err)
		}
		return &RecordSyncResult{
			CryptoUnitID: cuID,
			Action:       RecordSyncActionSeeded,
			Message:      fmt.Sprintf("Database seeded. hashed_mk=%s, backup slot=%d. %s", slot3, MBKSlotBackup, resp.Message),
		}, nil
	}

	// Repair flow: a single unit, locked, with the rotation done on the HSM
	// but never recorded.
	if cuCount == 1 && isFreshRotationState(state) {
		target := targetBackupSlot(state.RotationCount)
		backup := hashes[target]
		if slot3 != "" && backup != "" && slot3 == backup {
			resp, err := ops.syncRecord(ctx, cuID, recordSyncRequest{
				Scenario:       recordSyncScenarioRepair,
				SlotHashes:     hashes,
				GenerationDate: genDate,
				RotationCount:  state.RotationCount,
				OldHashedMBK:   *state.HashedMBK,
			})
			if err != nil {
				return nil, fmt.Errorf("failed to repair the master key record in CMS: %w", err)
			}
			return &RecordSyncResult{
				CryptoUnitID:  cuID,
				Action:        RecordSyncActionRepaired,
				RotationCount: resp.RotationCount,
				Message:       fmt.Sprintf("Database repaired. rotation_count=%d, backup_slot=%d, hashed_mk=%s", resp.RotationCount, target, slot3),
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
		return fmt.Errorf("crypto unit %s: %w: %v", cuID, ErrMBKSeedFailed, err)
	}
	return nil
}

// Native-call headers read by the management service on a master key import.
const (
	headerAuthenticatedAdminCount = "Authenticated-Admin-Count"
	headerIsRotate                = "Is-Rotate"
)

// ************ Master Key state, rotation and record-sync ************

// GetMasterKeyState returns the Master Key state of a crypto unit as held by the
// management service. It does not need a crypto unit session.
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) GetMasterKeyState(cryptoUnitID string) (*CryptoUnitMBKState, error) {
	return keyProtectCryptoUnitAPI.GetMasterKeyStateWithContext(context.Background(), cryptoUnitID)
}

// GetMasterKeyStateWithContext returns the Master Key state of a crypto unit with context
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) GetMasterKeyStateWithContext(ctx context.Context, cryptoUnitID string) (*CryptoUnitMBKState, error) {
	if cryptoUnitID == "" {
		return nil, fmt.Errorf("cryptoUnitID is required")
	}
	var state CryptoUnitMBKState
	if err := keyProtectCryptoUnitAPI.masterKeyRequest(ctx, core.GET, "", cryptoUnitID, "get-master-key-state", nil, &state); err != nil {
		return nil, fmt.Errorf("failed to read master key state for crypto unit %s: %w", cryptoUnitID, err)
	}
	return &state, nil
}

// SyncMasterKeyRecord repairs or seeds the management service record of one
// crypto unit. See SyncMasterKeyRecordOnCryptoUnits.
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) SyncMasterKeyRecord(cryptoUnitID string) (*RecordSyncResult, error) {
	return keyProtectCryptoUnitAPI.SyncMasterKeyRecordWithContext(context.Background(), cryptoUnitID)
}

// SyncMasterKeyRecordWithContext repairs or seeds the record of one crypto unit with context
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) SyncMasterKeyRecordWithContext(ctx context.Context, cryptoUnitID string) (*RecordSyncResult, error) {
	results, err := keyProtectCryptoUnitAPI.SyncMasterKeyRecordOnCryptoUnits(ctx, []string{cryptoUnitID})
	if len(results) == 0 {
		return nil, err
	}
	return &results[0], err
}

// SyncMasterKeyRecordOnCryptoUnits implements the 'master-key record-sync' CLI
// command. For each unit it reads the slot hashes from the HSM and either seeds
// the record (hashed_mbk is NULL), repairs it (a single-unit instance whose
// rotation finished on the HSM but was never recorded), or does nothing. The
// client must be connected to every given crypto unit.
func (keyProtectCryptoUnitAPI *KeyProtectCryptoUnitAPI) SyncMasterKeyRecordOnCryptoUnits(ctx context.Context, cryptoUnitIDs []string) ([]RecordSyncResult, error) {
	ctx = detachContext(ctx)

	if len(cryptoUnitIDs) == 0 {
		return nil, fmt.Errorf("at least one crypto unit ID is required")
	}
	// The repair flow only applies when the instance has exactly one unit.
	all, _, err := keyProtectCryptoUnitAPI.ListCryptoUnitsWithContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list crypto units: %w", err)
	}
	cuCount := len(all.CryptoUnits)

	results := make([]RecordSyncResult, 0, len(cryptoUnitIDs))
	for _, id := range cryptoUnitIDs {
		state, err := keyProtectCryptoUnitAPI.GetMasterKeyStateWithContext(ctx, id)
		if err != nil {
			return results, err
		}
		res, err := syncMasterKeyRecord(ctx, keyProtectCryptoUnitAPI, id, *state, cuCount)
		if err != nil {
			return results, fmt.Errorf("record-sync of crypto unit %s: %w", id, err)
		}
		keyProtectCryptoUnitAPI.logger.Info("%s", res.Message)
		results = append(results, *res)
	}
	return results, nil
}

// validateRotateSpec checks the key shares of a rotation and returns the
// comma-separated keyspec. Like the CLI, rotation never generates key shares.
func validateRotateSpec(spec *MasterKeyPartsSpec) (string, error) {
	if spec == nil {
		return "", fmt.Errorf("master key parts spec cannot be nil")
	}
	if len(spec.KeyShareFiles) == 0 {
		return "", fmt.Errorf("KeyShareFiles is required and cannot be empty")
	}
	for _, file := range spec.KeyShareFiles {
		path, _ := splitKeyFileSpec(file)
		if _, err := os.Stat(path); err != nil {
			return "", fmt.Errorf("failed to find key share file %s (generate it first with GenerateMasterKey): %w", path, err)
		}
	}
	return strings.Join(spec.KeyShareFiles, ","), nil
}

// ************ mbkOps implementation ************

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

// ************ management service REST helper ************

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

// copyHeaders returns a copy so per-call headers (Is-Rotate, Crypto-Unit-ID)
// never leak into a header map shared through the caller's context.
func copyHeaders(in map[string]string) map[string]string {
	out := make(map[string]string, len(in)+2)
	for k, v := range in {
		out[k] = v
	}
	return out
}
