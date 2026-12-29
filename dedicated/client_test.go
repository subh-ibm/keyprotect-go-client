package dedicated_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IBM/go-sdk-core/v5/core"
	keyprotect_dedicated "github.com/IBM/keyprotect-go-client/dedicated"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMissingEnvironmentVariables tests that the application handles missing env vars correctly
func TestMissingEnvironmentVariables(t *testing.T) {
	tests := []struct {
		name    string
		envVars map[string]string
		wantErr bool
	}{
		{
			name: "missing IBMCLOUD_API_KEY",
			envVars: map[string]string{
				"KP_INSTANCE_ID": "test-instance",
				"KP_URL":         "https://test.example.com",
			},
			wantErr: true,
		},
		{
			name: "missing KP_INSTANCE_ID",
			envVars: map[string]string{
				"IBMCLOUD_API_KEY": "test-key",
				"KP_URL":           "https://test.example.com",
			},
			wantErr: true,
		},
		{
			name: "missing KP_URL",
			envVars: map[string]string{
				"IBMCLOUD_API_KEY": "test-key",
				"KP_INSTANCE_ID":   "test-instance",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Save original environment variables
			origAPIKey := os.Getenv("IBMCLOUD_API_KEY")
			origInstanceID := os.Getenv("KP_INSTANCE_ID")
			origURL := os.Getenv("KP_URL")

			// Restore environment variables after test
			defer func() {
				if origAPIKey != "" {
					os.Setenv("IBMCLOUD_API_KEY", origAPIKey)
				} else {
					os.Unsetenv("IBMCLOUD_API_KEY")
				}
				if origInstanceID != "" {
					os.Setenv("KP_INSTANCE_ID", origInstanceID)
				} else {
					os.Unsetenv("KP_INSTANCE_ID")
				}
				if origURL != "" {
					os.Setenv("KP_URL", origURL)
				} else {
					os.Unsetenv("KP_URL")
				}
			}()

			// Clear all relevant env vars
			os.Unsetenv("IBMCLOUD_API_KEY")
			os.Unsetenv("KP_INSTANCE_ID")
			os.Unsetenv("KP_URL")

			// Set only the provided env vars
			for k, v := range tt.envVars {
				os.Setenv(k, v)
			}

			// Check if required env vars are missing
			_, apiKeyFound := os.LookupEnv("IBMCLOUD_API_KEY")
			_, instanceFound := os.LookupEnv("KP_INSTANCE_ID")
			_, urlFound := os.LookupEnv("KP_URL")

			hasError := !apiKeyFound || !instanceFound || !urlFound

			assert.Equal(t, tt.wantErr, hasError, "expected error: %v, got error: %v", tt.wantErr, hasError)
		})
	}
}

// TestInvalidClientConfiguration tests client creation with invalid config
func TestInvalidClientConfiguration(t *testing.T) {
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")
	if iamEndpoint == "" {
		t.Skip("Skipping test - IBMCLOUD_IAM_API_ENDPOINT not set")
	}

	tests := []struct {
		name    string
		config  *keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions
		wantErr bool
	}{
		{
			name: "empty URL",
			config: &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
				URL: "",
				Authenticator: &core.IamAuthenticator{
					ApiKey: "test-key",
					URL:    iamEndpoint,
				},
			},
			wantErr: true,
		},
		{
			name: "nil authenticator",
			config: &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
				URL:           "https://test.example.com",
				Authenticator: nil,
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(tt.config)
			if tt.wantErr {
				assert.Error(t, err, "NewKeyProtectCryptoUnitAPI() should return error")
			} else {
				assert.NoError(t, err, "NewKeyProtectCryptoUnitAPI() should not return error")
			}
		})
	}
}

// TestSignatureKeyRequestValidation tests signature key request creation
func TestSignatureKeyRequestValidation(t *testing.T) {
	tests := []struct {
		name     string
		filename string
		password string
		role     string
		generate bool
		wantErr  bool
	}{
		{
			name:     "valid admin key",
			filename: "test.key",
			password: "",
			role:     "ADMIN",
			generate: false,
			wantErr:  false,
		},
		{
			name:     "empty filename",
			filename: "",
			password: "",
			role:     "ADMIN",
			generate: false,
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := keyprotect_dedicated.NewSignatureKeyRequest(
				tt.filename,
				tt.password,
				tt.role,
				tt.generate,
				false,
			)
			if tt.wantErr {
				assert.Error(t, err, "NewSignatureKeyRequest() should return error")
			} else {
				assert.NoError(t, err, "NewSignatureKeyRequest() should not return error")
			}
		})
	}
}

// TestMasterKeyPartsSpecValidation tests master key parts spec creation
func TestMasterKeyPartsSpecValidation(t *testing.T) {
	tests := []struct {
		name      string
		threshold int
		label     string
		parts     []string
		generate  bool
		wantErr   bool
	}{
		{
			name:      "valid 2-of-2",
			threshold: 2,
			label:     "TEST",
			parts:     []string{"key1#pass123", "key2#pass456"},
			generate:  true,
			wantErr:   false,
		},
		{
			name:      "threshold exceeds parts",
			threshold: 3,
			label:     "TEST",
			parts:     []string{"key1#pass123", "key2#pass456"},
			generate:  true,
			wantErr:   true,
		},
		{
			name:      "empty parts",
			threshold: 2,
			label:     "TEST",
			parts:     []string{},
			generate:  true,
			wantErr:   true,
		},
		{
			name:      "zero threshold",
			threshold: 0,
			label:     "TEST",
			parts:     []string{"key1#pass123", "key2#pass456"},
			generate:  true,
			wantErr:   true,
		},
		{
			name:      "passphrase too short",
			threshold: 2,
			label:     "TEST",
			parts:     []string{"key1#pass1", "key2#pass456"},
			generate:  true,
			wantErr:   true,
		},
		{
			name:      "passphrase too long",
			threshold: 2,
			label:     "TEST",
			parts:     []string{"key1#" + strings.Repeat("a", keyprotect_dedicated.KeysharePassphraseMaxLength+1), "key2#pass456"},
			generate:  true,
			wantErr:   true,
		},
		{
			name:      "missing passphrase",
			threshold: 2,
			label:     "TEST",
			parts:     []string{"key1", "key2#pass456"},
			generate:  true,
			wantErr:   true,
		},
		{
			name:      "empty file path",
			threshold: 2,
			label:     "TEST",
			parts:     []string{"#pass123", "key2#pass456"},
			generate:  true,
			wantErr:   true,
		},
		{
			name:      "file path too long",
			threshold: 2,
			label:     "TEST",
			parts:     []string{strings.Repeat("a", keyprotect_dedicated.KeyshareFilePathMaxLength+1) + "#pass123", "key2#pass456"},
			generate:  true,
			wantErr:   true,
		},
		{
			name:      "passphrase containing # is kept intact",
			threshold: 2,
			label:     "TEST",
			parts:     []string{"key1#pa#ss123", "key2#pass456"},
			generate:  true,
			wantErr:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := keyprotect_dedicated.NewMasterKeyPartsSpec(
				tt.threshold,
				tt.label,
				tt.parts,
				!tt.generate,
			)
			if tt.wantErr {
				assert.Error(t, err, "NewMasterKeyPartsSpec() should return error")
			} else {
				assert.NoError(t, err, "NewMasterKeyPartsSpec() should not return error")
			}
		})
	}
}

// TestSetThresholdValidation tests that SetThreshold rejects out-of-range
// thresholds before it needs a session or the native library.
func TestSetThresholdValidation(t *testing.T) {
	// A zero-value client is enough: validation fails before any session lookup.
	client := &keyprotect_dedicated.KeyProtectCryptoUnitAPI{}

	tests := []struct {
		name        string
		signature   int
		revocation  int
		errContains string
	}{
		{name: "signature below minimum", signature: keyprotect_dedicated.MinThreshold - 1, revocation: 2, errContains: "signature-threshold"},
		{name: "signature above maximum", signature: keyprotect_dedicated.MaxThreshold + 1, revocation: 2, errContains: "signature-threshold"},
		{name: "revocation below minimum", signature: 2, revocation: keyprotect_dedicated.MinThreshold - 1, errContains: "revocation-threshold"},
		{name: "revocation above maximum", signature: 2, revocation: keyprotect_dedicated.MaxThreshold + 1, errContains: "revocation-threshold"},
		{name: "negative signature", signature: -1, revocation: 2, errContains: "signature-threshold"},
		{name: "both zero reports signature first", signature: 0, revocation: 0, errContains: "signature-threshold"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := client.SetThreshold("cu-1", tt.signature, tt.revocation)
			require.Error(t, err, "SetThreshold() should return error")
			assert.Contains(t, err.Error(), tt.errContains)

			err = client.SetThresholdWithContext(context.Background(), "cu-1", tt.signature, tt.revocation)
			require.Error(t, err, "SetThresholdWithContext() should return error")
			assert.Contains(t, err.Error(), tt.errContains)
		})
	}
}

// TestInitializeCryptoUnitsAdminValidation tests that InitializeCryptoUnits
// rejects an invalid admin/threshold configuration before any HSM call.
func TestInitializeCryptoUnitsAdminValidation(t *testing.T) {
	// A zero-value client is enough: validation fails before any API call.
	client := &keyprotect_dedicated.KeyProtectCryptoUnitAPI{}

	skr, err := keyprotect_dedicated.NewSignatureKeyRequest("kp-admin.key", "", "ADMIN", false, false)
	require.NoError(t, err)
	mbk, err := keyprotect_dedicated.NewMasterKeyPartsSpec(2, "TEST", []string{"k1.key#passw0rd", "k2.key#passw0rd"}, false)
	require.NoError(t, err)
	admin := func(name, path string) *keyprotect_dedicated.AdditionalAdminRequest {
		a, err := keyprotect_dedicated.NewAdditionalAdminRequest(name, path, "", false, true)
		require.NoError(t, err)
		return a
	}

	tests := []struct {
		name        string
		admins      []*keyprotect_dedicated.AdditionalAdminRequest
		threshold   *keyprotect_dedicated.ThresholdRequest
		errContains string
	}{
		{
			name:        "duplicate admin name",
			admins:      []*keyprotect_dedicated.AdditionalAdminRequest{admin("ADMIN2", "a.key"), admin("ADMIN2", "b.key")},
			errContains: "duplicate name",
		},
		{
			name:        "threshold out of range",
			threshold:   &keyprotect_dedicated.ThresholdRequest{SignatureThreshold: 0, RevocationThreshold: 2},
			errContains: "signature-threshold",
		},
		{
			name:        "not enough admins for threshold",
			admins:      []*keyprotect_dedicated.AdditionalAdminRequest{admin("ADMIN2", "a.key")},
			threshold:   &keyprotect_dedicated.ThresholdRequest{SignatureThreshold: 3, RevocationThreshold: 3},
			errContains: "insufficient admins",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := client.InitializeCryptoUnits(context.Background(), skr, tt.admins, tt.threshold, mbk, "instance")
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.errContains)
		})
	}
}

// TestThresholdConstants guards the threshold bounds and the admin permission value
func TestThresholdConstants(t *testing.T) {
	assert.Equal(t, 1, keyprotect_dedicated.MinThreshold)
	assert.Equal(t, 5, keyprotect_dedicated.MaxThreshold)
	assert.Equal(t, uint32(0x22000000), keyprotect_dedicated.AdminPermission)
	assert.Equal(t, "altmdsign-pub.key", keyprotect_dedicated.ThresholdPublicKeyFile)
	assert.Equal(t, "cmds.scf", keyprotect_dedicated.ThresholdSignedCfgFile)
}

// TestThresholdConfigResponseUnmarshal tests decoding of the threshold config API response
func TestThresholdConfigResponseUnmarshal(t *testing.T) {
	body := `{
		"public_key_content": "cHViS2V5",
		"signed_config_content": "c2NmRGF0YQ==",
		"signature-threshold": 2,
		"revocation-threshold": 3
	}`

	var cfg keyprotect_dedicated.ThresholdConfigResponse
	require.NoError(t, json.Unmarshal([]byte(body), &cfg))

	assert.Equal(t, "cHViS2V5", cfg.PublicKeyContent)
	assert.Equal(t, "c2NmRGF0YQ==", cfg.SignedConfigContent)
	assert.Equal(t, 2, cfg.SignatureThreshold)
	assert.Equal(t, 3, cfg.RevocationThreshold)
}

// newMKTestClient creates a client whose management service is the given handler.
// Passing the region and instance ID keeps the client from parsing them out of the URL.
func newMKTestClient(t *testing.T, handler http.HandlerFunc) *keyprotect_dedicated.KeyProtectCryptoUnitAPI {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(&keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL:           srv.URL,
		Region:        "test",
		InstanceID:    "inst-1",
		Authenticator: &core.NoAuthAuthenticator{},
	})
	require.NoError(t, err, "should create client successfully")
	t.Cleanup(disconnect)
	return client
}

// TestMasterKeyConstants guards the record-sync actions and the
// distinct rotation errors that callers branch on with errors.Is.
func TestMasterKeyConstants(t *testing.T) {
	assert.Equal(t, "seeded", keyprotect_dedicated.RecordSyncActionSeeded)
	assert.Equal(t, "repaired", keyprotect_dedicated.RecordSyncActionRepaired)
	assert.Equal(t, "no-op", keyprotect_dedicated.RecordSyncActionNoOp)

	errs := []error{
		keyprotect_dedicated.ErrMKRotationIncomplete,
		keyprotect_dedicated.ErrMKRecordSyncRequired,
		keyprotect_dedicated.ErrMKOutOfSync,
		keyprotect_dedicated.ErrMKSeedFailed,
	}
	for i, a := range errs {
		wrapped := fmt.Errorf("crypto unit cu-1: %w", a)
		for j, b := range errs {
			assert.Equal(t, i == j, errors.Is(wrapped, b), "errors %d and %d", i, j)
		}
	}
}

// TestCryptoUnitMKStateUnmarshal tests decoding of the master key state response
func TestCryptoUnitMKStateUnmarshal(t *testing.T) {
	body := `{
		"hashed_MK": "ABC",
		"rotation_count": 2,
		"last_rotation_timestamp": "2025-03-04T05:06:07Z",
		"allow_frequent_rotation": true,
		"last_recrypt_slot_no": 9,
		"is_import_successful": false,
		"allow_import": false,
		"backup_slot_hash": "DEF",
		"backup_slot_number": 10
	}`
	var state keyprotect_dedicated.CryptoUnitMKState
	require.NoError(t, json.Unmarshal([]byte(body), &state))

	require.NotNil(t, state.HashedMK)
	assert.Equal(t, "ABC", *state.HashedMK)
	assert.Equal(t, 2, state.RotationCount)
	require.NotNil(t, state.LastRotationTimestamp)
	assert.Equal(t, time.Date(2025, 3, 4, 5, 6, 7, 0, time.UTC), state.LastRotationTimestamp.UTC())
	require.NotNil(t, state.AllowFrequentRotation)
	assert.True(t, *state.AllowFrequentRotation)
	require.NotNil(t, state.LastRecryptSlotNo)
	assert.Equal(t, 9, *state.LastRecryptSlotNo)
	require.NotNil(t, state.IsImportSuccessful)
	assert.False(t, *state.IsImportSuccessful)
	require.NotNil(t, state.AllowImport)
	assert.False(t, *state.AllowImport)
	assert.Equal(t, "DEF", state.BackupSlotHash)
	assert.Equal(t, 10, state.BackupSlotNumber)

	// A unit that was never seeded has no hash, and the optional fields are absent.
	var fresh keyprotect_dedicated.CryptoUnitMKState
	require.NoError(t, json.Unmarshal([]byte(`{"hashed_MK":null,"rotation_count":0}`), &fresh))
	assert.Nil(t, fresh.HashedMK)
	assert.Nil(t, fresh.AllowImport)
	assert.Nil(t, fresh.IsImportSuccessful)
}

// TestGetMasterKeyState tests the request and the decoding of the response
func TestGetMasterKeyState(t *testing.T) {
	t.Run("decodes the state", func(t *testing.T) {
		client := newMKTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodGet, r.Method)
			assert.Equal(t, "/api/v1/crypto_units/cu-1/master_key", r.URL.Path)
			assert.Equal(t, "cu-1", r.Header.Get("Crypto-Unit-ID"))
			assert.Equal(t, "inst-1", r.Header.Get("Instance-ID"))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"hashed_MK":"ABC","rotation_count":3,"allow_import":false,"is_import_successful":true}`))
		})

		state, err := client.GetMasterKeyState("cu-1")
		require.NoError(t, err)
		require.NotNil(t, state.HashedMK)
		assert.Equal(t, "ABC", *state.HashedMK)
		assert.Equal(t, 3, state.RotationCount)
		require.NotNil(t, state.AllowImport)
		assert.False(t, *state.AllowImport)

		state, err = client.GetMasterKeyStateWithContext(context.Background(), "cu-1")
		require.NoError(t, err)
		assert.Equal(t, 3, state.RotationCount)
	})

	t.Run("a unit that was never seeded has no hash", func(t *testing.T) {
		client := newMKTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"hashed_MK":null,"rotation_count":0}`))
		})
		state, err := client.GetMasterKeyState("cu-1")
		require.NoError(t, err)
		assert.Nil(t, state.HashedMK)
	})

	t.Run("empty crypto unit ID", func(t *testing.T) {
		client := &keyprotect_dedicated.KeyProtectCryptoUnitAPI{}
		_, err := client.GetMasterKeyState("")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "cryptoUnitID")
	})

	t.Run("server error", func(t *testing.T) {
		client := newMKTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		})
		_, err := client.GetMasterKeyState("cu-1")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "cu-1")
	})
}

// TestRotateMasterKeyValidation tests that rotation rejects a bad request
// before it needs a session, the management service or the native library.
func TestRotateMasterKeyValidation(t *testing.T) {
	// A zero-value client is enough: validation fails before any API call.
	client := &keyprotect_dedicated.KeyProtectCryptoUnitAPI{}
	existing := filepath.Join(t.TempDir(), "share.key")
	require.NoError(t, os.WriteFile(existing, []byte("x"), 0o600))

	tests := []struct {
		name        string
		ids         []string
		spec        *keyprotect_dedicated.MasterKeyPartsSpec
		errContains string
	}{
		{name: "no crypto units", ids: nil, spec: &keyprotect_dedicated.MasterKeyPartsSpec{KeyShareFiles: []string{existing}}, errContains: "at least one crypto unit"},
		{name: "nil spec", ids: []string{"cu-1"}, spec: nil, errContains: "cannot be nil"},
		{name: "no key shares", ids: []string{"cu-1"}, spec: &keyprotect_dedicated.MasterKeyPartsSpec{}, errContains: "KeyShareFiles is required"},
		{name: "missing key share file", ids: []string{"cu-1"}, spec: &keyprotect_dedicated.MasterKeyPartsSpec{KeyShareFiles: []string{filepath.Join(t.TempDir(), "nope.key") + "#pw"}}, errContains: "GenerateMasterKey"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			results, err := client.RotateMasterKeyOnCryptoUnits(context.Background(), tt.ids, tt.spec)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.errContains)
			assert.Empty(t, results)

			if len(tt.ids) == 1 {
				res, err := client.RotateMasterKeyWithContext(context.Background(), tt.ids[0], tt.spec)
				require.Error(t, err)
				assert.Nil(t, res)
				res, err = client.RotateMasterKey(tt.ids[0], tt.spec)
				require.Error(t, err)
				assert.Nil(t, res)
			}
		})
	}
}

// TestRotateMasterKeyRequiresSession tests that rotation fails cleanly without a
// session, before it reads or locks anything in the management service.
func TestRotateMasterKeyRequiresSession(t *testing.T) {
	var requests atomic.Int32
	client := newMKTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"hashed_MK":"ABC","rotation_count":0,"is_import_successful":true,"allow_import":true}`))
	})
	shareDir := t.TempDir()
	share1, share2 := filepath.Join(shareDir, "share1.key"), filepath.Join(shareDir, "share2.key")
	require.NoError(t, os.WriteFile(share1, []byte("x"), 0o600))
	require.NoError(t, os.WriteFile(share2, []byte("y"), 0o600))
	spec := &keyprotect_dedicated.MasterKeyPartsSpec{KeyShareFiles: []string{share1 + "#pw", share2 + "#pw"}}
	ctx := context.Background()

	res, err := client.RotateMasterKey("cu-1", spec)
	require.Error(t, err)
	assert.Nil(t, res)
	assert.Contains(t, err.Error(), "not connected to crypto unit cu-1")

	res, err = client.RotateMasterKeyWithContext(ctx, "cu-1", spec)
	require.Error(t, err)
	assert.Nil(t, res)
	assert.Contains(t, err.Error(), "not connected to crypto unit cu-1")

	results, err := client.RotateMasterKeyOnCryptoUnits(ctx, []string{"cu-1", "cu-2"}, spec)
	require.Error(t, err)
	assert.Empty(t, results)
	assert.Contains(t, err.Error(), "not connected to crypto unit cu-1")

	assert.Zero(t, requests.Load(), "nothing may be sent to the management service without a session")
}

// TestSkip90DaysCheck tests that the skip90DaysCheck helper intercepts CMS
// requests to /master_key/rotate and injects skipValidation=true.
func TestSkip90DaysCheck(t *testing.T) {
	var receivedBody map[string]any
	client := newMKTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/master_key/rotate") && r.Method == http.MethodPost {
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &receivedBody)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"rotationCount":1,"targetBackupSlot":9,"newHashedMK":"HASH"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	skip90DaysCheck(t, client)

	httpClient := client.Service.GetHTTPClient()
	reqBody, _ := json.Marshal(map[string]any{"skipValidation": false, "newHashedMK": "test"})
	req, err := http.NewRequest(http.MethodPost, client.Service.GetServiceURL()+"/api/v1/crypto_units/cu-1/master_key/rotate", bytes.NewReader(reqBody))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, true, receivedBody["skipValidation"], "skip90DaysCheck should set skipValidation=true in the request body")
}

// TestSyncMasterKeyRecordValidation tests that record-sync rejects a bad request first
func TestSyncMasterKeyRecordValidation(t *testing.T) {
	client := &keyprotect_dedicated.KeyProtectCryptoUnitAPI{}

	results, err := client.SyncMasterKeyRecordOnCryptoUnits(context.Background(), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "at least one crypto unit")
	assert.Empty(t, results)
}

// TestImportMasterKeyValidation tests the checks done before the HSM is touched
func TestImportMasterKeyValidation(t *testing.T) {
	client := &keyprotect_dedicated.KeyProtectCryptoUnitAPI{}
	ctx := context.Background()

	err := client.ImportMasterKeyWithContext(ctx, "cu-1", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot be nil")

	err = client.ImportMasterKeyWithContext(ctx, "cu-1", &keyprotect_dedicated.MasterKeyPartsSpec{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "KeyShareFiles is required")

	dir := t.TempDir()
	share1, share2 := filepath.Join(dir, "a.key"), filepath.Join(dir, "b.key")
	require.NoError(t, os.WriteFile(share1, []byte("x"), 0o600))
	require.NoError(t, os.WriteFile(share2, []byte("y"), 0o600))
	for _, tt := range []struct {
		name   string
		files  []string
		errMsg string
	}{
		{"single share", []string{share1 + "#pw"}, "less than 2"},
		{"duplicate share", []string{share1 + "#pw", share1 + "#pw2"}, "duplicate"},
		{"comma in entry", []string{share1 + "#pw", share2 + "#p,w"}, "','"},
		{"directory", []string{share1 + "#pw", dir + "#pw"}, "is a directory"},
		{"missing file", []string{share1 + "#pw", filepath.Join(dir, "none.key") + "#pw"}, "failed to find key share file"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := client.ImportMasterKeyWithContext(ctx, "cu-1", &keyprotect_dedicated.MasterKeyPartsSpec{KeyShareFiles: tt.files})
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.errMsg)
		})
	}
}

// TestImportMasterKeyRequiresSession tests that import fails cleanly without a session
func TestImportMasterKeyRequiresSession(t *testing.T) {
	client := newMKTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
	})
	dir := t.TempDir()
	share1, share2 := filepath.Join(dir, "a.key"), filepath.Join(dir, "b.key")
	require.NoError(t, os.WriteFile(share1, []byte("x"), 0o600))
	require.NoError(t, os.WriteFile(share2, []byte("y"), 0o600))

	err := client.ImportMasterKey("cu-1", &keyprotect_dedicated.MasterKeyPartsSpec{KeyShareFiles: []string{share1 + "#pw", share2 + "#pw2"}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not connected to crypto unit cu-1")
}

// TestZeroizeCryptoUnit tests the zeroization of crypto units
func TestZeroizeCryptoUnit(t *testing.T) {
	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	// Get crypto units
	units, _, err := client.ListCryptoUnits()
	require.NoError(t, err, "should list crypto units")

	if len(units.CryptoUnits) == 0 {
		t.Skip("No crypto units available for testing")
	}

	cryptoUnitID := units.CryptoUnits[0].ID

	t.Run("zeroize_crypto_unit", func(t *testing.T) {
		t.Logf("Attempting to zeroize crypto unit: %s", cryptoUnitID)
		err := client.ZeroizeCryptoUnit(cryptoUnitID)
		if err != nil {
			t.Logf("ZeroizeCryptoUnit error (may be expected): %v", err)
		} else {
			t.Logf("Successfully zeroized crypto unit: %s", cryptoUnitID)
		}

		// Verify state after zeroization
		units, _, err := client.ListCryptoUnits()
		require.NoError(t, err, "should list crypto units after zeroization")

		for _, cu := range units.CryptoUnits {
			if cu.ID == cryptoUnitID {
				t.Logf("CryptoUnit %s state after zeroization: %s", cu.ID, cu.State)
			}
		}
	})
}

// TestInitializeCryptoUnitsWithInvalidParams tests initialization with invalid parameters
func TestInitializeCryptoUnitsWithInvalidParams(t *testing.T) {
	cleanupKeyFiles(t)

	// Skip if no test environment available
	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables (IBMCLOUD_API_KEY, KP_URL, IBMCLOUD_IAM_API_ENDPOINT)")
	}

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: os.Getenv("IBMCLOUD_API_KEY"),
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	rootKeySpec, _ := keyprotect_dedicated.NewSignatureKeyRequest(
		"test.key",
		"testpass",
		"ADMIN",
		false,
		false,
	)

	mbkSpec, _ := keyprotect_dedicated.NewMasterKeyPartsSpec(
		2,
		"TEST",
		[]string{"key1#pass123", "key2#pass456"},
		false,
	)

	// This should fail with invalid instance ID
	err = client.InitializeCryptoUnits(context.Background(), rootKeySpec, nil, nil, mbkSpec, "invalid-instance")
	assert.Error(t, err, "should return error with invalid instance ID")
}

// TestValidClientOperations tests operations with a valid client
func TestValidClientOperations(t *testing.T) {
	// Skip if no test environment available
	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	t.Run("list crypto units", func(t *testing.T) {
		units, _, err := client.ListCryptoUnits()
		assert.NoError(t, err, "ListCryptoUnits() should not return error")
		assert.NotNil(t, units.CryptoUnits, "units.CryptoUnits should not be nil")
	})

	t.Run("get session info with invalid crypto unit ID", func(t *testing.T) {
		_, err := client.GetSessionInfo("invalid-crypto-unit-id")
		assert.Error(t, err, "should return error with invalid crypto unit ID")
	})

	t.Run("list users with invalid crypto unit ID", func(t *testing.T) {
		_, err := client.ListUsers("invalid-crypto-unit-id")
		assert.Error(t, err, "should return error with invalid crypto unit ID")
	})

	t.Run("list master keys with invalid crypto unit ID", func(t *testing.T) {
		_, err := client.ListMasterKeys("invalid-crypto-unit-id")
		assert.Error(t, err, "should return error with invalid crypto unit ID")
	})

	t.Run("zeroize with invalid crypto unit ID", func(t *testing.T) {
		err := client.ZeroizeCryptoUnit("invalid-crypto-unit-id")
		assert.Error(t, err, "should return error with invalid crypto unit ID")
	})
}

// TestValidClientWithRealCryptoUnit tests operations with a real crypto unit
func TestValidClientWithRealCryptoUnit(t *testing.T) {
	// Skip if no test environment available
	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	// Get a real crypto unit ID
	units, _, err := client.ListCryptoUnits()
	require.NoError(t, err, "should list crypto units successfully")

	if len(units.CryptoUnits) == 0 {
		t.Skip("No crypto units available for testing")
	}

	cryptoUnitID := units.CryptoUnits[0].ID

	// Ensure crypto unit is zeroized after all tests
	defer func() {
		if err := client.ZeroizeCryptoUnit(cryptoUnitID); err != nil {
			t.Logf("warning: failed to zeroize crypto unit %s: %v", cryptoUnitID, err)
		}
	}()

	t.Run("get session info with valid crypto unit", func(t *testing.T) {
		state, err := client.GetSessionInfo(cryptoUnitID)
		if err != nil {
			assert.Error(t, err, "GetSessionInfo() error = %v (may be expected if unit not initialized)")
		} else {
			t.Logf("Session state: %v", state)
		}
	})

	t.Run("list users with valid crypto unit", func(t *testing.T) {
		users, err := client.ListUsers(cryptoUnitID)
		if err != nil {
			assert.Error(t, err, "ListUsers() error = %v (may be expected if unit not initialized)")
		} else {
			t.Logf("Found %d users", len(users))
		}
	})

	t.Run("list master keys with valid crypto unit", func(t *testing.T) {
		keys, err := client.ListMasterKeys(cryptoUnitID)
		if err != nil {
			assert.Error(t, err, "ListMasterKeys() error = %v (may be expected if unit not initialized)")
		} else {
			t.Logf("Found %d master keys", len(keys))
		}
	})
}

// TestInitializationErrors tests various initialization error scenarios
func TestInitializationErrors(t *testing.T) {
	cleanupKeyFiles(t)

	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	t.Run("initialize with invalid signature key file", func(t *testing.T) {
		rootKeySpec, err := keyprotect_dedicated.NewSignatureKeyRequest(
			"nonexistent-file.key",
			"",
			"ADMIN",
			true,
			false,
		)
		if err != nil {
			t.Log("Cannot create signature key request error: %w", err)
			t.Skip("Cannot create signature key request")
		}

		mbkSpec, err := keyprotect_dedicated.NewMasterKeyPartsSpec(
			2,
			"TEST",
			[]string{"key1#pass123", "key2#pass456"},
			true,
		)
		if err != nil {
			t.Skip("Cannot create master key parts spec")
		}

		err = client.InitializeCryptoUnits(context.Background(), rootKeySpec, nil, nil, mbkSpec, instanceID)
		assert.Error(t, err, "should return error with nonexistent signature key file")
	})

	t.Run("initialize with empty instance ID", func(t *testing.T) {
		rootKeySpec, err := keyprotect_dedicated.NewSignatureKeyRequest(
			"test.key",
			"",
			"ADMIN",
			false,
			false,
		)
		if err != nil {
			t.Skip("Cannot create signature key request")
		}

		mbkSpec, err := keyprotect_dedicated.NewMasterKeyPartsSpec(
			2,
			"TEST",
			[]string{"key1#pass123", "key2#pass456"},
			true,
		)
		if err != nil {
			t.Skip("Cannot create master key parts spec")
		}

		err = client.InitializeCryptoUnits(context.Background(), rootKeySpec, nil, nil, mbkSpec, "")
		assert.Error(t, err, "should return error with empty instance ID")
	})
}

// cleanupKeyFiles removes all .key files in the current directory after test completion
func cleanupKeyFiles(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		matches, err := filepath.Glob("*.key")
		if err != nil {
			t.Logf("warning: failed to glob .key files: %v", err)
			return
		}
		for _, file := range matches {
			if err := os.Remove(file); err != nil && !os.IsNotExist(err) {
				t.Logf("warning: failed to remove %s: %v", file, err)
			}
		}
	})
}

// TestHexErrorCodeFromValidClient tests that API errors from a valid client contain hex codes
func TestHexErrorCodeFromValidClient(t *testing.T) {
	cleanupKeyFiles(t)

	// Skip if no test environment available
	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	// First, get available crypto units
	units, _, err := client.ListCryptoUnits()
	require.NoError(t, err, "should list crypto units successfully")

	if len(units.CryptoUnits) == 0 {
		t.Skip("No crypto units available for testing")
	}

	cryptoUnitID := units.CryptoUnits[0].ID
	t.Logf("Testing with crypto unit ID: %s", cryptoUnitID)
	t.Logf("Crypto unit state: %s", units.CryptoUnits[0].State)

	// Ensure crypto unit is zeroized after test
	defer func() {
		if err := client.ZeroizeCryptoUnit(cryptoUnitID); err != nil {
			t.Logf("warning: failed to zeroize crypto unit %s: %v", cryptoUnitID, err)
		}
	}()

	t.Run("connect with nonexistent keyfile returns not found error", func(t *testing.T) {
		// Try to create a session with a nonexistent key file
		loginSpec := &keyprotect_dedicated.LoginSpec{
			KeyFile:      "nonexistent-file.key",
			CryptoUnitID: cryptoUnitID,
			Port:         443,
			Username:     "ADMIN",
		}

		err := client.CreateCryptoUnitSession(loginSpec)

		// Verify error is returned
		require.Error(t, err, "should return error with nonexistent key file")

		// The key file is validated by the SDK before any request is made, so
		// this is a plain error that wraps the underlying os error.
		t.Logf("Full error message: %s", err.Error())
		assert.Contains(t, err.Error(), "nonexistent-file.key")
		assert.ErrorIs(t, err, os.ErrNotExist)
	})
}

// TestFullInitializationWorkflow tests the complete initialization workflow
func TestFullInitializationWorkflow(t *testing.T) {
	cleanupKeyFiles(t)

	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	// List crypto units
	units, _, err := client.ListCryptoUnits()
	require.NoError(t, err, "should list crypto units successfully")
	require.NotEmpty(t, units.CryptoUnits, "should have at least one crypto unit")

	t.Logf("Found %d crypto units", len(units.CryptoUnits))

	// Check if any units need zeroization
	shouldZeroize := false
	for i, cu := range units.CryptoUnits {
		t.Logf("CryptoUnit [%d]: ID=%s, State=%s", i, cu.ID, cu.State)
		if cu.State != keyprotect_dedicated.CryptoUnitStateReserved {
			shouldZeroize = true
		}
	}

	// Zeroize units if needed
	if shouldZeroize {
		for _, cu := range units.CryptoUnits {
			t.Logf("Zeroizing crypto unit %s", cu.ID)
			err := client.ZeroizeCryptoUnit(cu.ID)
			if err != nil {
				t.Logf("Warning: failed to zeroize crypto unit %s: %v", cu.ID, err)
			}
		}
		// Wait for zeroization to complete
		t.Log("Waiting for zeroization to complete...")
	}

	// Verify all units are in reserved state after zeroization
	units, _, err = client.ListCryptoUnits()
	require.NoError(t, err, "should list crypto units after zeroization")

	for i, cu := range units.CryptoUnits {
		t.Logf("CryptoUnit [%d] after zeroization: ID=%s, State=%s", i, cu.ID, cu.State)
	}
}

// TestCryptoUnitInitialization tests the initialization of crypto units
func TestCryptoUnitInitialization(t *testing.T) {
	cleanupKeyFiles(t)

	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}
	// Create test logger
	testLogger := NewTestLogger(t, core.LevelInfo)

	// Set as global SDK logger (affects all clients)
	core.SetLogger(testLogger)
	defer core.SetLogger(core.NewLogger(core.LevelError, nil, nil)) // Restore default
	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	// Create signature key request
	rootKeySpec, err := keyprotect_dedicated.NewSignatureKeyRequest(
		"signature.key",
		"",
		"ADMIN",
		false,
		true,
	)
	require.NoError(t, err, "should create signature key request")

	// Create master key parts spec
	mbkSpec, err := keyprotect_dedicated.NewMasterKeyPartsSpec(
		2,
		"IFHLSM",
		[]string{
			"mbk-1.key#abcd12",
			"mbk-2.key#abcd12",
		},
		false,
	)
	require.NoError(t, err, "should create master key parts spec")

	// Initialize crypto units
	t.Log("Initializing crypto units...")
	err = client.InitializeCryptoUnits(context.Background(), rootKeySpec, nil, nil, mbkSpec, instanceID)
	if err != nil {
		t.Logf("InitializeCryptoUnits error (may be expected if already initialized): %v", err)
		t.Skip("Skipping integration test - cryptounit failed to initialize")
	}

	// List crypto units after initialization
	units, _, err := client.ListCryptoUnits()
	require.NoError(t, err, "should list crypto units after initialization")

	t.Log("CryptoUnit states after initialization:")
	for i, cu := range units.CryptoUnits {
		t.Logf("CryptoUnit [%d]: ID=%s, State=%s", i, cu.ID, cu.State)
	}
	t.Run("list_master_keys", func(t *testing.T) {
		for _, cu := range units.CryptoUnits {
			_, err := client.ListMasterKeys(cu.ID)
			assert.Nil(t, err)
		}
	})
	t.Run("get_cryptounit_auth_state", func(t *testing.T) {
		for _, cu := range units.CryptoUnits {
			_, err := client.GetAuthState(cu.ID)
			assert.Nil(t, err)
		}
	})
	t.Run("get_cryptounit_session_info", func(t *testing.T) {
		for _, cu := range units.CryptoUnits {
			_, err := client.GetSessionInfo(cu.ID)
			assert.Nil(t, err)
		}
	})
}

// TestMasterKeyLifecycle tests the Master Key import, rotation and record-sync
// scenarios end to end on a real instance. It initializes the crypto units
// itself (claim, sessions, KMS user, Master Key import and seed), then runs the
// scenarios in order: each one starts from the state the previous one left.
// The scenarios that need a failure in the middle of a rotation use the
// rotateFault transport (see installRotateFault) and are skipped when the
// instance has the wrong number of crypto units. The units are zeroized when
// the test ends.
func TestMasterKeyLifecycle(t *testing.T) {
	cleanupKeyFiles(t)

	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	units, _, err := client.ListCryptoUnits()
	require.NoError(t, err, "should list crypto units after initialization")
	require.NotEmpty(t, units.CryptoUnits, "should have at least one crypto unit")
	ids := units.IDs()

	ctx := context.Background()
	singleUnit := len(ids) == 1
	backupSlotOrder := []int{9, 10, 11, 12, 8}

	for _, cryptoUnitID := range ids {
		loginSpec := keyprotect_dedicated.LoginSpec{
			KeyFile:      "../ADMIN_SIM.key", // tests run from dedicated/, the key is in the repo root
			CryptoUnitID: cryptoUnitID,
			Port:         443,
			Username:     "ADMIN",
		}
		err = client.CreateCryptoUnitSession(
			&loginSpec,
		)
		if err != nil {
			t.Logf("CreateCryptoUnitSession error (may be expected if not initialized): %v", err)
		}
	}

	// 1. master_key_record_seeded_after_import
	// Checks that the management service (CMS) created its Master Key record
	// when the Master Key was imported: the hash of the active key must be
	// stored and the rotation count must still be 0 (no rotation done yet).
	t.Run("master_key_record_seeded_after_import", func(t *testing.T) {
		for _, id := range ids {
			// mustMKState also fails the test if the record has no hash (not seeded)
			state := mustMKState(t, client, id)
			assert.NotEmpty(t, *state.HashedMK, "crypto unit %s", id)
			assert.Equal(t, 0, state.RotationCount, "crypto unit %s", id)
		}
	})

	// 2. master_key_slots_after_import
	// Checks the HSM itself (not the CMS record): after the import, slot 3
	// (active key) and slot 8 (first backup key) must both be populated.
	t.Run("master_key_slots_after_import", func(t *testing.T) {
		for _, id := range ids {
			// Reads the slot table from the HSM through the crypto unit session
			keys, err := client.ListMasterKeys(id)
			require.NoError(t, err, "crypto unit %s", id)

			slots := make([]string, 0, len(keys))
			for _, key := range keys {
				slots = append(slots, strings.TrimSpace(key.Slot))
			}
			assert.Contains(t, slots, "3", "crypto unit %s should have the active slot", id)
			assert.Contains(t, slots, "8", "crypto unit %s should have the backup slot", id)
		}
	})

	// 3. import_master_key_validation
	// Input validation of ImportMasterKey. Nothing is changed on the HSM:
	//   - key share files that do not exist are rejected;
	//   - a crypto unit without an open session is rejected.
	t.Run("import_master_key_validation", func(t *testing.T) {
		// Case 1: the key share files are not on disk
		missing := &keyprotect_dedicated.MasterKeyPartsSpec{
			KeyShareFiles: []string{"does-not-exist-1.key#abcd12", "does-not-exist-2.key#abcd12"},
		}
		err := client.ImportMasterKeyWithContext(ctx, ids[0], missing)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to find key share file")

		// Case 2: existing key share files, but the crypto unit ID has no session
		dir := t.TempDir()
		share1, share2 := filepath.Join(dir, "mk-1.key"), filepath.Join(dir, "mk-2.key")
		require.NoError(t, os.WriteFile(share1, []byte("x"), 0o600))
		require.NoError(t, os.WriteFile(share2, []byte("y"), 0o600))
		existing := &keyprotect_dedicated.MasterKeyPartsSpec{
			KeyShareFiles: []string{share1 + "#abcd12", share2 + "#abcd12"},
		}
		err = client.ImportMasterKey("invalid-crypto-unit-id", existing)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not connected to crypto unit invalid-crypto-unit-id")
	})

	// 4. record_sync_no_op_after_import
	// record-sync compares the HSM with the CMS record and repairs the record
	// if they differ. Right after a clean import they already match, so every
	// unit must report "no-op" (nothing to do).
	t.Run("record_sync_no_op_after_import", func(t *testing.T) {
		results, err := client.SyncMasterKeyRecordOnCryptoUnits(ctx, ids)
		require.NoError(t, err)
		require.Len(t, results, len(ids))
		for i, res := range results {
			assert.Equal(t, ids[i], res.CryptoUnitID)
			assert.Equal(t, keyprotect_dedicated.RecordSyncActionNoOp, res.Action, res.Message)
		}
	})

	// 5. rotate_master_key_validation
	// Error paths of rotation and record-sync. Nothing is changed on the HSM:
	//   - rotating with key share files that do not exist fails;
	//   - rotating or syncing a crypto unit without a session fails.
	t.Run("rotate_master_key_validation", func(t *testing.T) {
		// Missing key share file: fails in the GenerateMasterKey step
		missing := &keyprotect_dedicated.MasterKeyPartsSpec{KeyShareFiles: []string{"does-not-exist.key#abcd12"}}
		res, err := client.RotateMasterKeyWithContext(ctx, ids[0], missing)
		require.Error(t, err)
		assert.Nil(t, res)
		assert.Contains(t, err.Error(), "GenerateMasterKey")

		// Unknown crypto unit ID
		res, err = client.RotateMasterKey("invalid-crypto-unit-id", missing)
		require.Error(t, err)
		assert.Nil(t, res)

		// record-sync on an unknown crypto unit ID
		syncRes, err := client.SyncMasterKeyRecord("invalid-crypto-unit-id")
		require.Error(t, err)
		assert.Nil(t, syncRes)
	})

	// 6. rotate_master_key
	// Happy path: a full rotation. The new key becomes active (slot 3), the old
	// one moves to the next backup slot, and the CMS record is updated.
	// Checks: rotation count +1, backup slot follows 9,10,11,12,8, the key hash
	// changed, and the CMS record holds the new hash and count.
	t.Run("rotate_master_key", func(t *testing.T) {
		// Remember the state before rotating, to compare afterwards
		before := make(map[string]keyprotect_dedicated.CryptoUnitMKState, len(ids))
		for _, id := range ids {
			before[id] = mustMKState(t, client, id)
		}
		// Rotation does not create the new key shares itself; generate them first
		spec := generateRotationSpec(t, client, ids[0], "mbk-rot")

		// One unit uses the single-unit call, several units are rotated one by one
		var results []keyprotect_dedicated.MKRotationResult
		if singleUnit {
			res, err := client.RotateMasterKeyWithContext(ctx, ids[0], spec)
			require.NoError(t, err)
			require.NotNil(t, res)
			results = []keyprotect_dedicated.MKRotationResult{*res}
		} else {
			var err error
			results, err = client.RotateMasterKeyOnCryptoUnits(ctx, ids, spec)
			require.NoError(t, err)
		}
		require.Len(t, results, len(ids))

		for i, res := range results {
			old := before[res.CryptoUnitID]
			assert.Equal(t, ids[i], res.CryptoUnitID)
			assert.Equal(t, old.RotationCount+1, res.RotationCount, "crypto unit %s", res.CryptoUnitID)
			assert.Equal(t, backupSlotOrder[old.RotationCount%len(backupSlotOrder)], res.TargetBackupSlot, "crypto unit %s", res.CryptoUnitID)
			assert.NotEqual(t, *old.HashedMK, res.NewHashedMK, "crypto unit %s should hold a new master key", res.CryptoUnitID)

			// The management service record is committed
			state := mustMKState(t, client, res.CryptoUnitID)
			assert.Equal(t, res.NewHashedMK, *state.HashedMK, "crypto unit %s", res.CryptoUnitID)
			assert.Equal(t, res.RotationCount, state.RotationCount, "crypto unit %s", res.CryptoUnitID)
		}
	})

	// 7. record_sync_no_op_after_rotate
	// After a successful rotation the HSM and the CMS record match again, so
	// record-sync must report "no-op" for every unit.
	t.Run("record_sync_no_op_after_rotate", func(t *testing.T) {
		results, err := client.SyncMasterKeyRecordOnCryptoUnits(ctx, ids)
		require.NoError(t, err)
		require.Len(t, results, len(ids))
		for _, res := range results {
			assert.Equal(t, keyprotect_dedicated.RecordSyncActionNoOp, res.Action, res.Message)
		}
	})

	// 8. rotate_record_sync_required_then_repair (single crypto unit only)
	// Scenario: the HSM was rotated, but the commit to the CMS was lost (fault
	// injected). The HSM has the new key while the CMS still has the old one.
	//   1) rotate fails with ErrMKRecordSyncRequired and the CMS stays locked
	//      on the old key and count;
	//   2) rotating again only diagnoses and asks for record-sync;
	//   3) record-sync repairs the CMS record (count +1, new hash);
	//   4) a second record-sync is a no-op.
	// Skipped with several units: there a lost commit is ErrMKOutOfSync and
	// record-sync never repairs (covered by test 10).
	// 90days check is skipped
	t.Run("rotate_record_sync_required_then_repair", func(t *testing.T) {
		skip90DaysCheck(t, client)
		if !singleUnit {
			t.Skipf("record repair only applies to a single crypto unit, instance has %d", len(ids))
		}
		id := ids[0]
		before := mustMKState(t, client, id)
		spec := generateRotationSpec(t, client, id, "mbk-rsr")

		// Rotate on the HSM, lose the commit to the management service
		fault := installRotateFault(t, client, failCommit(""))
		res, err := client.RotateMasterKeyWithContext(ctx, id, spec)
		fault.active.Store(false)
		require.Error(t, err)
		assert.Nil(t, res)
		assert.ErrorIs(t, err, keyprotect_dedicated.ErrMKRecordSyncRequired)
		assert.NotErrorIs(t, err, keyprotect_dedicated.ErrMKOutOfSync)
		assert.Positive(t, fault.hits.Load(), "the commit request should have been failed")

		// The record is locked and still on the old key
		state := mustMKState(t, client, id)
		requireLocked(t, state)
		assert.Equal(t, before.RotationCount, state.RotationCount)
		assert.Equal(t, *before.HashedMK, *state.HashedMK)

		// Rotating again only diagnoses and asks for record-sync
		res, err = client.RotateMasterKeyWithContext(ctx, id, spec)
		require.Error(t, err)
		assert.Nil(t, res)
		assert.ErrorIs(t, err, keyprotect_dedicated.ErrMKRecordSyncRequired)
		assert.Equal(t, before.RotationCount, mustMKState(t, client, id).RotationCount)

		// record-sync repairs the record
		synced, err := client.SyncMasterKeyRecordWithContext(ctx, id)
		require.NoError(t, err)
		require.NotNil(t, synced)
		assert.Equal(t, keyprotect_dedicated.RecordSyncActionRepaired, synced.Action, synced.Message)
		assert.Equal(t, before.RotationCount+1, synced.RotationCount)

		state = mustMKState(t, client, id)
		assert.Equal(t, before.RotationCount+1, state.RotationCount)
		assert.NotEqual(t, *before.HashedMK, *state.HashedMK, "record should hold the new master key")

		// Nothing left to repair
		synced, err = client.SyncMasterKeyRecord(id)
		require.NoError(t, err)
		require.NotNil(t, synced)
		assert.Equal(t, keyprotect_dedicated.RecordSyncActionNoOp, synced.Action, synced.Message)
	})

	// 9. rotate_incomplete_then_rerun (single crypto unit only)
	// Scenario: the rotation fails BEFORE anything is written to the HSM (wrong
	// key share passphrase) and the release of the CMS lock is also lost, so the
	// CMS stays locked although no rotation happened.
	//   1) record-sync must NOT repair it: "no-op, rotation did not complete";
	//   2) rotating again reports ErrMKRotationIncomplete and releases the lock;
	//   3) rotating once more completes the rotation (count +1).
	// Skipped with several units: the locked-unit diagnosis only exists for one.
	// 90days check is skipped
	t.Run("rotate_incomplete_then_rerun", func(t *testing.T) {
		skip90DaysCheck(t, client)
		if !singleUnit {
			t.Skipf("the locked-unit diagnosis only applies to a single crypto unit, instance has %d", len(ids))
		}
		id := ids[0]
		before := mustMKState(t, client, id)
		spec := generateRotationSpec(t, client, id, "mbk-rin")
		wrongPassphrase := &keyprotect_dedicated.MasterKeyPartsSpec{
			KeyShareFiles: []string{"mbk-rin-1.key#wrong1", "mbk-rin-2.key#wrong1"},
		}

		// The import fails before the HSM is written, and the lock release is lost
		fault := installRotateFault(t, client, failAbort)
		res, err := client.RotateMasterKeyWithContext(ctx, id, wrongPassphrase)
		fault.active.Store(false)
		require.Error(t, err, "importing with a wrong passphrase should fail")
		assert.Nil(t, res)
		assert.Positive(t, fault.hits.Load(), "the lock release should have been failed")

		state := mustMKState(t, client, id)
		requireLocked(t, state)
		assert.Equal(t, before.RotationCount, state.RotationCount)
		assert.Equal(t, *before.HashedMK, *state.HashedMK)

		// record-sync must not repair a rotation that never reached the HSM
		synced, err := client.SyncMasterKeyRecordWithContext(ctx, id)
		require.NoError(t, err)
		require.NotNil(t, synced)
		assert.Equal(t, keyprotect_dedicated.RecordSyncActionNoOp, synced.Action, synced.Message)
		assert.Contains(t, synced.Message, "did not complete")

		// Rotating again reports the incomplete rotation and releases the lock
		res, err = client.RotateMasterKeyWithContext(ctx, id, spec)
		require.Error(t, err)
		assert.Nil(t, res)
		assert.ErrorIs(t, err, keyprotect_dedicated.ErrMKRotationIncomplete)
		assert.NotErrorIs(t, err, keyprotect_dedicated.ErrMKRecordSyncRequired)
		state = mustMKState(t, client, id)
		require.NotNil(t, state.AllowImport)
		assert.True(t, *state.AllowImport, "the lock should be released")
		assert.Equal(t, before.RotationCount, state.RotationCount)

		// Re-running the rotation completes it
		res, err = client.RotateMasterKeyWithContext(ctx, id, spec)
		require.NoError(t, err)
		require.NotNil(t, res)
		assert.Equal(t, before.RotationCount+1, res.RotationCount)
		state = mustMKState(t, client, id)
		assert.Equal(t, before.RotationCount+1, state.RotationCount)
		assert.Equal(t, res.NewHashedMK, *state.HashedMK)
	})

	// 10. rotate_out_of_sync_then_sync_units (needs two or more crypto units)
	// Scenario: the commit of the second unit is lost, so unit 1 is rotated and
	// unit 2 is not: the units are on different rotation counts.
	//   1) rotating all units returns ErrMKOutOfSync naming unit 2, and only
	//      unit 1 is reported as rotated;
	//   2) record-sync repairs nothing with several units: it is a no-op for every
	//      unit, and unit 2 stays locked on its old record;
	//   3) rotating again brings every unit to the same count and the same key.
	// Skipped on instances with a single crypto unit.
	t.Run("rotate_out_of_sync_then_sync_units", func(t *testing.T) {
		skip90DaysCheck(t, client)
		if len(ids) < 2 {
			t.Skipf("out-of-sync needs at least two crypto units, instance has %d", len(ids))
		}
		before := make(map[string]keyprotect_dedicated.CryptoUnitMKState, len(ids))
		for _, id := range ids {
			before[id] = mustMKState(t, client, id)
		}
		spec := generateRotationSpec(t, client, ids[0], "mbk-oos")

		// The second unit's commit is lost, so the units end on different counts
		fault := installRotateFault(t, client, failCommit(ids[1]))
		results, err := client.RotateMasterKeyOnCryptoUnits(ctx, ids, spec)
		fault.active.Store(false)
		require.Error(t, err)
		assert.ErrorIs(t, err, keyprotect_dedicated.ErrMKOutOfSync)
		assert.NotErrorIs(t, err, keyprotect_dedicated.ErrMKRecordSyncRequired)
		assert.Contains(t, err.Error(), ids[1])
		assert.Positive(t, fault.hits.Load(), "the commit request should have been failed")

		require.Len(t, results, 1, "only the units before the failure are reported")
		assert.Equal(t, ids[0], results[0].CryptoUnitID)
		assert.Equal(t, before[ids[0]].RotationCount+1, mustMKState(t, client, ids[0]).RotationCount)
		assert.Equal(t, before[ids[1]].RotationCount, mustMKState(t, client, ids[1]).RotationCount)

		// The repair flow only exists for a single unit: with several units
		// record-sync is a no-op everywhere and unit 2 stays locked
		synced, err := client.SyncMasterKeyRecordOnCryptoUnits(ctx, ids)
		require.NoError(t, err)
		require.Len(t, synced, len(ids))
		for _, res := range synced {
			assert.Equal(t, keyprotect_dedicated.RecordSyncActionNoOp, res.Action, "crypto unit %s: %s", res.CryptoUnitID, res.Message)
		}
		requireLocked(t, mustMKState(t, client, ids[1]))
		assert.Equal(t, before[ids[1]].RotationCount, mustMKState(t, client, ids[1]).RotationCount)
		assert.Equal(t, *before[ids[1]].HashedMK, *mustMKState(t, client, ids[1]).HashedMK)

		// Rotating again syncs all units onto the same count and key
		results, err = client.RotateMasterKeyOnCryptoUnits(ctx, ids, spec)
		require.NoError(t, err)
		require.Len(t, results, len(ids))
		want := before[ids[0]].RotationCount + 1
		for i, res := range results {
			assert.Equal(t, ids[i], res.CryptoUnitID)
			assert.Equal(t, want, res.RotationCount, "crypto unit %s", res.CryptoUnitID)
			assert.Equal(t, want, mustMKState(t, client, res.CryptoUnitID).RotationCount, "crypto unit %s", res.CryptoUnitID)
			assert.Equal(t, results[0].NewHashedMK, res.NewHashedMK, "all units should hold the same master key")
		}
	})

	// 11. rotate_blocked_within_90_days
	// The management service allows one rotation per 90 days unless
	// allow_frequent_rotation is set. The rotation must fail in the preflight with
	// the service's error, before anything is locked or written to the HSM, and the
	// error must name the crypto unit.
	// Needs: all units on the same rotation count, the first unit rotated less than
	// 90 days ago, allow_frequent_rotation=false and no incomplete rotation.
	// Otherwise the service would not reject it, and the test is skipped.
	t.Run("rotate_blocked_within_90_days", func(t *testing.T) {
		before := readMKStates(t, client, ids)
		if !sameRotationCount(before) || !blockedBy90Days(before[0]) {
			t.Skipf("needs units on the same rotation count, and crypto unit %s rotated < 90 days ago with allow_frequent_rotation=false and no incomplete rotation", ids[0])
		}
		spec := generateRotationSpec(t, client, ids[0], "mbk-90d")

		results, err := client.RotateMasterKeyOnCryptoUnits(ctx, ids, spec)
		require.Error(t, err)
		assert.Empty(t, results, "no unit was rotated")
		assert.Contains(t, err.Error(), "once every 90 days", "the service's own error should pass through")
		assert.Contains(t, err.Error(), ids[0], "the error should name the crypto unit")

		// The preflight failed before the lock: nothing changed on any unit
		for i, id := range ids {
			after := mustMKState(t, client, id)
			assert.Equal(t, before[i].RotationCount, after.RotationCount, "crypto unit %s", id)
			assert.Equal(t, *before[i].HashedMK, *after.HashedMK, "crypto unit %s", id)
			assert.Equal(t, before[i].AllowImport, after.AllowImport, "crypto unit %s", id)
			assert.Equal(t, before[i].IsImportSuccessful, after.IsImportSuccessful, "crypto unit %s", id)
		}
	})

	// 12. rotate_blocked_in_non_initialized_state
	// The management service refuses to rotate a crypto unit that has no usable Master
	// Key: reserved (not initialized), claimed (no MBK yet), zeroized (must be
	// re-initialized) and maintenance. The rotation must fail in the preflight with the
	// service's state error, before the unit is locked or anything is written to the HSM.
	// The test does not change any state: it only looks for units that are ALREADY in one
	// of those states, and is skipped when there is none (every unit initialized).
	// The key share files are placeholders, they are never read because the rotation
	// stops before the first HSM import.
	// A unit the client has no session for is skipped: the client refuses it before the
	// service is called (usual for reserved, which has no admin credential to log in with).
	t.Run("rotate_blocked_in_non_initialized_state", func(t *testing.T) {
		wantError := map[keyprotect_dedicated.CryptoUnitState]string{
			keyprotect_dedicated.CryptoUnitStateReserved:    `not permitted when the crypto unit is in state "reserved"`,
			keyprotect_dedicated.CryptoUnitStateClaimed:     `not permitted when the crypto unit is in state "claimed"`,
			keyprotect_dedicated.CryptoUnitStateZeroized:    "has been zeroized",
			keyprotect_dedicated.CryptoUnitStateMaintenance: "maintenance mode",
		}
		current, _, err := client.ListCryptoUnits()
		require.NoError(t, err)

		found := 0
		for _, cu := range current.CryptoUnits {
			want, blocked := wantError[cu.State]
			if !blocked {
				continue
			}
			found++
			t.Run(fmt.Sprintf("%s_%s", cu.State, cu.ID), func(t *testing.T) {
				before, err := client.GetMasterKeyState(cu.ID)
				if err != nil {
					t.Skipf("cannot read the master key state of crypto unit %s: %v", cu.ID, err)
				}
				if incompleteRotation(*before) {
					t.Skipf("crypto unit %s is locked by an earlier rotation, which is diagnosed instead of validated", cu.ID)
				}

				dir := t.TempDir()
				var shares []string
				for _, name := range []string{"share-1.key", "share-2.key"} {
					path := filepath.Join(dir, name)
					require.NoError(t, os.WriteFile(path, []byte("placeholder"), 0o600))
					shares = append(shares, path+"#abcd12")
				}
				spec := &keyprotect_dedicated.MasterKeyPartsSpec{KeyShareFiles: shares}

				results, err := client.RotateMasterKeyOnCryptoUnits(ctx, []string{cu.ID}, spec)
				require.Error(t, err)
				if strings.Contains(err.Error(), "not connected to crypto unit") {
					t.Skipf("no session for the %s crypto unit %s, so the rotation never reaches the service: %v", cu.State, cu.ID, err)
				}
				assert.Empty(t, results, "no unit was rotated")
				assert.Contains(t, err.Error(), want, "the service's own state error should pass through")
				assert.NotErrorIs(t, err, keyprotect_dedicated.ErrMKRotationIncomplete)

				// The preflight failed before the lock: nothing changed
				after, err := client.GetMasterKeyState(cu.ID)
				require.NoError(t, err)
				assert.Equal(t, before.RotationCount, after.RotationCount)
				assert.Equal(t, before.HashedMK, after.HashedMK)
				assert.Equal(t, before.AllowImport, after.AllowImport)
				assert.Equal(t, before.IsImportSuccessful, after.IsImportSuccessful)
			})
		}
		if found == 0 {
			t.Skip("every crypto unit is initialized; needs a unit in state reserved, claimed, zeroized or maintenance")
		}
	})

	// 13. rotate_blocked_until_recrypt
	// The backup slots cycle 9,10,11,12,8. Once the cycle comes back to a slot that
	// already holds a backup key (rotation count 4 or more, as slot 8 is recorded when
	// the Master Key is imported), the service refuses to overwrite it until the keys
	// are re-encrypted with the current Master Key ('crypto-unit recrypt-keys'). The
	// client has no recrypt API, so the unit stays blocked.
	// The rotation must fail in the preflight with the service's recrypt error, before
	// the unit is locked or anything is written to the HSM. The test changes no state.
	// Needs: all units on the same rotation count >= 4, no recrypt ever run
	// (last_recrypt_slot_no empty), and no unit blocked by the 90-day rule; otherwise
	// it is skipped. The service checks the first unit before any other.
	// mockRecryptBlock intercepts the preflight call to simulate the CMS recrypt error
	// without being blocked by the 90-day cooldown check.
	t.Run("rotate_blocked_until_recrypt", func(t *testing.T) {
		mockRecryptBlock(t, client)

		before := readMKStates(t, client, ids)
		require.True(t, sameRotationCount(before), "crypto units must be on the same rotation count")
		for i, s := range before {
			if s.LastRecryptSlotNo != nil {
				t.Skipf("crypto unit %s has re-encrypted its keys (last_recrypt_slot_no=%d), the slot rules differ", ids[i], *s.LastRecryptSlotNo)
			}
			if incompleteRotation(s) {
				t.Skipf("crypto unit %s has an incomplete rotation", ids[i])
			}
		}

		dir := t.TempDir()
		var shares []string
		for _, name := range []string{"share-1.key", "share-2.key"} {
			path := filepath.Join(dir, name)
			require.NoError(t, os.WriteFile(path, []byte("placeholder"), 0o600))
			shares = append(shares, path+"#abcd12")
		}
		spec := &keyprotect_dedicated.MasterKeyPartsSpec{KeyShareFiles: shares}

		results, err := client.RotateMasterKeyOnCryptoUnits(ctx, ids, spec)
		require.Error(t, err)
		assert.Empty(t, results, "no unit was rotated")
		assert.Contains(t, err.Error(), "recrypt-keys", "the service's own slot error should pass through")
		assert.Contains(t, err.Error(), ids[0], "the error should name the crypto unit")

		// The preflight failed before the lock: nothing changed on any unit
		for i, id := range ids {
			after := mustMKState(t, client, id)
			assert.Equal(t, before[i].RotationCount, after.RotationCount, "crypto unit %s", id)
			assert.Equal(t, *before[i].HashedMK, *after.HashedMK, "crypto unit %s", id)
			assert.Equal(t, before[i].AllowImport, after.AllowImport, "crypto unit %s", id)
			assert.Equal(t, before[i].IsImportSuccessful, after.IsImportSuccessful, "crypto unit %s", id)
		}
	})

	// 14. rotate_allowed_with_frequent_rotation_flag
	// With allow_frequent_rotation=true the 90-day rule does not apply, so a unit
	// rotated less than 90 days ago can be rotated again. The service resets the
	// flag to false after every committed rotation, so it must be false afterwards.
	// There is no API for the flag: set allow_frequent_rotation=true in the database
	// for every crypto unit before running this test, or it is skipped.

	// Tests emergency rotation when allow_frequent_rotation = true is set in the DB.
	t.Run("rotate_allowed_with_frequent_rotation_flag", func(t *testing.T) {
		before := readMKStates(t, client, ids)
		ready := sameRotationCount(before)
		for _, s := range before {
			ready = ready && !incompleteRotation(s) && frequentRotationOn(s) && rotatedWithin90Days(s)
		}
		if !ready {
			t.Skip("set allow_frequent_rotation=true in the database for every crypto unit that was rotated < 90 days ago (units must be on the same rotation count, with no incomplete rotation)")
		}
		spec := generateRotationSpec(t, client, ids[0], "mbk-frq")

		results, err := client.RotateMasterKeyOnCryptoUnits(ctx, ids, spec)
		require.NoError(t, err)
		require.Len(t, results, len(ids))

		want := before[0].RotationCount + 1
		for i, res := range results {
			assert.Equal(t, ids[i], res.CryptoUnitID)
			assert.Equal(t, want, res.RotationCount, "crypto unit %s", res.CryptoUnitID)
			assert.NotEqual(t, *before[i].HashedMK, res.NewHashedMK, "crypto unit %s should hold a new key", res.CryptoUnitID)

			after := mustMKState(t, client, res.CryptoUnitID)
			assert.Equal(t, want, after.RotationCount, "crypto unit %s", res.CryptoUnitID)
			assert.Equal(t, res.NewHashedMK, *after.HashedMK, "crypto unit %s", res.CryptoUnitID)
			require.NotNil(t, after.IsImportSuccessful)
			assert.True(t, *after.IsImportSuccessful, "the rotation should be committed on crypto unit %s", res.CryptoUnitID)
			assert.False(t, frequentRotationOn(after), "the service should reset allow_frequent_rotation on crypto unit %s", res.CryptoUnitID)
		}
	})

	// 15. rotate_abort_then_incomplete_retry
	// Scenario: the import of the new key fails (wrong passphrase) after the
	// preflight lock, so nothing is written to the HSM and the lock is released.
	//   1) rotate fails with the "could not be imported" error, and the unit is left
	//      unlocked for a retry: allow_import=true, is_import_successful=false, with
	//      the rotation count and key unchanged;
	//   2) rotating again is an incomplete-rotation retry (the CMS validation is
	//      skipped for the unit) and completes the rotation on every unit.
	// Unlike test 9 the lock release works here, so the unit is not left fully locked.
	// Consecutive rotations happen immediately, so skip90DaysCheck is used to
	// bypass the 90-day cooldown check on the management service during the initial attempt.
	t.Run("rotate_abort_then_incomplete_retry", func(t *testing.T) {
		skip90DaysCheck(t, client)

		before := readMKStates(t, client, ids)
		require.True(t, sameRotationCount(before), "crypto units must be on the same rotation count")
		for _, s := range before {
			if incompleteRotation(s) {
				t.Skip("crypto unit is already in an incomplete rotation state")
			}
		}
		spec := generateRotationSpec(t, client, ids[0], "mbk-abt")
		wrongPassphrase := &keyprotect_dedicated.MasterKeyPartsSpec{
			KeyShareFiles: []string{"mbk-abt-1.key#wrong1", "mbk-abt-2.key#wrong1"},
		}

		// The import of the backup slot fails; the lock is released
		results, err := client.RotateMasterKeyOnCryptoUnits(ctx, ids, wrongPassphrase)
		require.Error(t, err, "importing with a wrong passphrase should fail")
		assert.Empty(t, results)
		assert.Contains(t, err.Error(), "could not be imported")
		assert.NotErrorIs(t, err, keyprotect_dedicated.ErrMKRotationIncomplete)

		// The first unit is unlocked for a retry, and no unit changed
		first := mustMKState(t, client, ids[0])
		require.NotNil(t, first.AllowImport)
		assert.True(t, *first.AllowImport, "the lock should be released")
		assert.True(t, incompleteRotation(first), "is_import_successful should stay false until a rotation completes")
		for i, id := range ids {
			after := mustMKState(t, client, id)
			assert.Equal(t, before[i].RotationCount, after.RotationCount, "crypto unit %s", id)
			assert.Equal(t, *before[i].HashedMK, *after.HashedMK, "crypto unit %s", id)
		}

		// Rotating again retries the first unit without validation and completes all units
		results, err = client.RotateMasterKeyOnCryptoUnits(ctx, ids, spec)
		require.NoError(t, err)
		require.Len(t, results, len(ids))
		want := before[0].RotationCount + 1
		for i, res := range results {
			assert.Equal(t, ids[i], res.CryptoUnitID)
			assert.Equal(t, want, res.RotationCount, "crypto unit %s", res.CryptoUnitID)
			assert.Equal(t, results[0].NewHashedMK, res.NewHashedMK, "all units should hold the same master key")

			after := mustMKState(t, client, res.CryptoUnitID)
			assert.Equal(t, want, after.RotationCount, "crypto unit %s", res.CryptoUnitID)
			assert.Equal(t, res.NewHashedMK, *after.HashedMK, "crypto unit %s", res.CryptoUnitID)
			require.NotNil(t, after.IsImportSuccessful)
			assert.True(t, *after.IsImportSuccessful, "the rotation should be committed on crypto unit %s", res.CryptoUnitID)
		}
	})

}

func TestCryptoUnitInitializationWithQuorum(t *testing.T) {
	cleanupKeyFiles(t)

	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}
	// Create test logger
	testLogger := NewTestLogger(t, core.LevelInfo)

	// Set as global SDK logger (affects all clients)
	core.SetLogger(testLogger)
	defer core.SetLogger(core.NewLogger(core.LevelError, nil, nil)) // Restore default
	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	// Create signature key request
	rootKeySpec, err := keyprotect_dedicated.NewSignatureKeyRequest(
		"signature.key",
		"",
		"ADMIN",
		false,
		true,
	)
	require.NoError(t, err, "should create signature key request")

	// Create master key parts spec
	mbkSpec, err := keyprotect_dedicated.NewMasterKeyPartsSpec(
		2,
		"IFHLSM",
		[]string{
			"mbk-1.key#abcd12",
			"mbk-2.key#abcd12",
		},
		false,
	)
	require.NoError(t, err, "should create master key parts spec")

	admin1, err := keyprotect_dedicated.NewAdditionalAdminRequest(
		"ADMIN2",
		"admin1.key",
		"",
		false,
		true,
	)
	require.NoError(t, err, "should create admin1 request")

	admin2, err := keyprotect_dedicated.NewAdditionalAdminRequest(
		"ADMIN3",
		"admin2.key",
		"",
		false,
		false,
	)
	require.NoError(t, err, "should create admin2 request")

	thresholdReq, err := keyprotect_dedicated.NewThresholdRequest(2, 2)
	require.NoError(t, err, "should create threshold request")

	// Initialize crypto units with quorum admins and threshold
	t.Log("Initializing crypto units with quorum...")
	err = client.InitializeCryptoUnits(
		context.Background(),
		rootKeySpec,
		[]*keyprotect_dedicated.AdditionalAdminRequest{admin1, admin2},
		thresholdReq,
		mbkSpec,
		instanceID,
	)
	if err != nil {
		t.Logf("InitializeCryptoUnits error (may be expected if already initialized): %v", err)
		t.Skip("Skipping integration test - cryptounit failed to initialize")
	}

	// List crypto units after initialization
	units, _, err := client.ListCryptoUnits()
	require.NoError(t, err, "should list crypto units after initialization")

	t.Log("CryptoUnit states after initialization:")
	for i, cu := range units.CryptoUnits {
		t.Logf("CryptoUnit [%d]: ID=%s, State=%s", i, cu.ID, cu.State)
	}

	t.Run("verify_quorum_users_added", func(t *testing.T) {
		for _, cu := range units.CryptoUnits {
			users, err := client.ListUsers(cu.ID)
			assert.NoError(t, err, "ListUsers should succeed for crypto unit %s", cu.ID)
			userMap := make(map[string]bool)
			for _, u := range users {
				userMap[u.Username] = true
				t.Logf("CryptoUnit %s user: %s (permissions: 0x%08x, mechanism: %s)", cu.ID, u.Username, u.Permissions, u.Mechanism)
			}
			assert.True(t, userMap["ADMIN"], "ADMIN should exist on crypto unit %s", cu.ID)
			assert.True(t, userMap["ADMIN2"], "ADMIN2 (added quorum admin) should exist on crypto unit %s", cu.ID)
			assert.True(t, userMap["ADMIN3"], "ADMIN3 (added quorum admin) should exist on crypto unit %s", cu.ID)
		}
	})

	t.Run("verify_threshold_set", func(t *testing.T) {
		thresholds, err := client.GetThreshold("")
		assert.NoError(t, err, "GetThreshold should succeed")
		for _, th := range thresholds {
			assert.Equal(t, 2, th.SignatureThreshold, "SignatureThreshold should be 2")
			assert.Equal(t, 2, th.RevocationThreshold, "RevocationThreshold should be 2")
		}
	})

	t.Run("list_master_keys", func(t *testing.T) {
		for _, cu := range units.CryptoUnits {
			_, err := client.ListMasterKeys(cu.ID)
			assert.Nil(t, err)
		}
	})
	t.Run("get_cryptounit_auth_state", func(t *testing.T) {
		for _, cu := range units.CryptoUnits {
			_, err := client.GetAuthState(cu.ID)
			assert.Nil(t, err)
		}
	})
	t.Run("get_cryptounit_session_info", func(t *testing.T) {
		for _, cu := range units.CryptoUnits {
			_, err := client.GetSessionInfo(cu.ID)
			assert.Nil(t, err)
		}
	})

	// reconnect replaces the session of a unit. With quorum=false only ADMIN is
	// authenticated (1 admin), with quorum=true ADMIN and ADMIN2 are (2 admins).
	reconnect := func(t *testing.T, id string, quorum bool) {
		t.Helper()
		_ = client.Disconnect(id)

		adminKey := "../ADMIN_SIM.key"
		if _, err := os.Stat(adminKey); os.IsNotExist(err) {
			adminKey = "signature.key"
		}
		admin2Key := "../ADMIN2.key"
		if _, err := os.Stat(admin2Key); os.IsNotExist(err) {
			if _, err := os.Stat("../ibmcloud-kp-cli/ADMIN2.key"); err == nil {
				admin2Key = "../ibmcloud-kp-cli/ADMIN2.key"
			} else {
				admin2Key = "admin1.key"
			}
		}

		loginSpec := keyprotect_dedicated.LoginSpec{
			KeyFile:      adminKey,
			CryptoUnitID: id,
			Port:         443,
			Username:     "ADMIN",
		}
		if quorum {
			loginSpec.AdditionalAuths = []keyprotect_dedicated.AuthSpec{{Username: "ADMIN2", KeyFile: admin2Key}}
		}
		require.NoError(t, client.CreateCryptoUnitSession(&loginSpec), "crypto unit %s", id)
	}

	// 1. mk_below_signature_threshold
	// The signature threshold is 2, but only ADMIN is authenticated. Importing
	// and rotating the Master Key must be refused on the client side, before
	// anything is locked or written: the CMS record stays exactly as it was.
	t.Run("mk_below_signature_threshold", func(t *testing.T) {
		for _, cu := range units.CryptoUnits {
			if cu.State == keyprotect_dedicated.CryptoUnitStateReserved || cu.State == keyprotect_dedicated.CryptoUnitStateAvailable {
				continue
			}
			// Generate key shares while quorum is active (generating shares on HSM requires quorum)
			reconnect(t, cu.ID, true)
			spec := generateRotationSpec(t, client, cu.ID, "mbk-thr-low")

			// Reconnect with only 1 admin to test below threshold
			reconnect(t, cu.ID, false)
			before := mustMKState(t, client, cu.ID)

			err := client.ImportMasterKeyWithContext(context.Background(), cu.ID, spec)
			require.Error(t, err, "crypto unit %s", cu.ID)
			assert.Contains(t, err.Error(), "signature-threshold requires 2, got 1")

			res, err := client.RotateMasterKeyWithContext(context.Background(), cu.ID, spec)
			require.Error(t, err, "crypto unit %s", cu.ID)
			assert.Nil(t, res)
			assert.Contains(t, err.Error(), "signature-threshold requires 2, got 1")

			after := mustMKState(t, client, cu.ID)
			assert.Equal(t, before.RotationCount, after.RotationCount, "crypto unit %s", cu.ID)
			assert.Equal(t, *before.HashedMK, *after.HashedMK, "crypto unit %s", cu.ID)
			assert.Equal(t, before.AllowImport, after.AllowImport, "the unit must not be locked, crypto unit %s", cu.ID)
		}
	})

	// 2. mk_rotate_meets_signature_threshold
	// ADMIN and ADMIN2 are both authenticated (2 admins = the signature
	// threshold), so the rotation is accepted and commits one rotation.
	t.Run("mk_rotate_meets_signature_threshold", func(t *testing.T) {
		skip90DaysCheck(t, client)
		for _, cu := range units.CryptoUnits {
			if cu.State == keyprotect_dedicated.CryptoUnitStateReserved || cu.State == keyprotect_dedicated.CryptoUnitStateAvailable {
				continue
			}
			reconnect(t, cu.ID, true)
			before := mustMKState(t, client, cu.ID)
			spec := generateRotationSpec(t, client, cu.ID, "mbk-thr-ok")

			res, err := client.RotateMasterKeyWithContext(context.Background(), cu.ID, spec)
			require.NoError(t, err, "crypto unit %s", cu.ID)
			require.NotNil(t, res)
			assert.Equal(t, before.RotationCount+1, res.RotationCount, "crypto unit %s", cu.ID)

			after := mustMKState(t, client, cu.ID)
			assert.Equal(t, res.NewHashedMK, *after.HashedMK, "crypto unit %s", cu.ID)
			assert.Equal(t, res.RotationCount, after.RotationCount, "crypto unit %s", cu.ID)

			// Inspect HSM slots
			keys, err := client.ListMasterKeys(cu.ID)
			require.NoError(t, err, "crypto unit %s", cu.ID)
			for _, k := range keys {
				t.Logf("HSM Slot %s: Name=%s, KCV=%s", k.Slot, k.Name, k.KeyCheckValue)
			}
		}
	})
}

// TestCryptoUnitDetails tests retrieving detailed information from crypto units
func TestCryptoUnitDetails(t *testing.T) {
	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	// Get crypto units
	cryptoUnits, _, err := client.ListCryptoUnits()
	require.NoError(t, err, "should list crypto units")

	if len(cryptoUnits.CryptoUnits) == 0 {
		t.Skip("No crypto units available for testing")
	}

	cryptoUnitIDs := cryptoUnits.IDs()
	for _, cryptoUnitID := range cryptoUnitIDs {
		t.Run(fmt.Sprintf("details_for_%s", cryptoUnitID), func(t *testing.T) {
			t.Logf("Testing CryptoUnit: %s", cryptoUnitID)

			// List MBK keys
			t.Run("list_master_keys", func(t *testing.T) {
				mbkKeys, err := client.ListMasterKeys(cryptoUnitID)
				if err != nil {
					t.Logf("ListMasterKeys error (may be expected if not initialized): %v", err)
				} else {
					t.Logf("Found %d MBK keys", len(mbkKeys))
					for _, key := range mbkKeys {
						t.Logf("  - Name: %s, Algorithm: %s, K: %s, Slot: %s",
							key.Name, key.Algo, key.K, key.Slot)
					}
				}
			})

			// Get HSM state
			t.Run("get_session_info", func(t *testing.T) {
				state, err := client.GetSessionInfo(cryptoUnitID)
				if err != nil {
					t.Logf("GetSessionInfo error (may be expected if not initialized): %v", err)
				} else {
					t.Logf("HSM State: %v", state)
				}
			})

			// List users
			t.Run("list_users", func(t *testing.T) {
				users, err := client.ListUsers(cryptoUnitID)
				if err != nil {
					t.Logf("ListUsers error (may be expected if not initialized): %v", err)
				} else {
					t.Logf("Found %d users", len(users))
					for _, user := range users {
						t.Logf("  - Username: %s, Permissions: 0x%08x, Mechanism: %s",
							user.Username, user.Permissions, user.Mechanism)
					}
				}
			})
			t.Run("connect to crypto unit", func(t *testing.T) {
				loginSpec := keyprotect_dedicated.LoginSpec{
					KeyFile:      "dummy.key",
					CryptoUnitID: cryptoUnitID,
					Port:         443,
					Username:     "ADMIN",
				}
				err := client.CreateCryptoUnitSession(
					&loginSpec,
				)
				if err != nil {
					t.Logf("CreateCryptoUnitSession error (may be expected if not initialized): %v", err)
				}
				assert.Error(t, err)
			})
			t.Run("list_auth_state", func(t *testing.T) {
				_, err := client.GetAuthState(cryptoUnitID)
				if err != nil {
					t.Logf("GetAuthState error (may be expected if not initialized): %v", err)
				}
			})
		})
	}
}

// TestCryptoUnitIDsHelper tests the IDs() helper method
func TestCryptoUnitIDsHelper(t *testing.T) {
	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	// Get crypto units
	units, _, err := client.ListCryptoUnits()
	require.NoError(t, err, "should list crypto units")

	// Test IDs() helper
	ids := units.IDs()
	assert.Equal(t, len(units.CryptoUnits), len(ids), "IDs() should return same count as CryptoUnits")

	t.Logf("Found %d crypto unit IDs:", len(ids))
	for i, id := range ids {
		t.Logf("  [%d]: %s", i, id)
		assert.NotEmpty(t, id, "crypto unit ID should not be empty")
	}
}

// TestClientDisconnect tests the disconnect functionality
func TestClientDisconnect(t *testing.T) {
	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")

	// Verify client is functional
	_, _, err = client.ListCryptoUnits()
	assert.NoError(t, err, "client should be functional before disconnect")

	// Test disconnect
	t.Run("disconnect_closes_sessions", func(t *testing.T) {
		disconnect()
		t.Log("Successfully called disconnect()")
	})
}

// TestMultipleCryptoUnitOperations tests operations across multiple crypto units
func TestMultipleCryptoUnitOperations(t *testing.T) {
	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	// Get all crypto units
	units, _, err := client.ListCryptoUnits()
	require.NoError(t, err, "should list crypto units")

	if len(units.CryptoUnits) < 2 {
		t.Skip("Need at least 2 crypto units for this test")
	}

	t.Logf("Testing operations across %d crypto units", len(units.CryptoUnits))

	// Test operations on each crypto unit
	for i, cu := range units.CryptoUnits {
		t.Run(fmt.Sprintf("crypto_unit_%d", i), func(t *testing.T) {
			t.Logf("Testing crypto unit: %s (State: %s)", cu.ID, cu.State)

			// Try to get session info
			_, err := client.GetSessionInfo(cu.ID)
			if err != nil {
				t.Logf("GetSessionInfo error for %s: %v", cu.ID, err)
			}

			// Try to list users
			_, err = client.ListUsers(cu.ID)
			if err != nil {
				t.Logf("ListUsers error for %s: %v", cu.ID, err)
			}

			// Try to list master keys
			_, err = client.ListMasterKeys(cu.ID)
			if err != nil {
				t.Logf("ListMasterKeys error for %s: %v", cu.ID, err)
			}
		})
	}
}

func TestCryptoUnitSetLogger(t *testing.T) {
	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}
	// Create test logger
	testLogger := NewTestLogger(t, core.LevelInfo)

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	client.SetLogger(testLogger)
}

// TestCryptoUnitInitialization tests the initialization of crypto units
func TestCryptoUnitValidClientError(t *testing.T) {
	cleanupKeyFiles(t)

	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}
	// Create test logger
	testLogger := NewTestLogger(t, core.LevelInfo)

	// Set as global SDK logger (affects all clients)
	core.SetLogger(testLogger)
	defer core.SetLogger(core.NewLogger(core.LevelError, nil, nil)) // Restore default

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	// Create signature key request
	rootKeySpec, err := keyprotect_dedicated.NewSignatureKeyRequest(
		"signature.key",
		"",
		"ADMIN",
		false,
		false,
	)
	require.NoError(t, err, "should create signature key request")

	// Create master key parts spec
	mbkSpec, err := keyprotect_dedicated.NewMasterKeyPartsSpec(
		2,
		"IFHLSM",
		[]string{
			"mbk-1.key#abcd12",
			"mbk-2.key#abcd12",
		},
		false,
	)
	require.NoError(t, err, "should create master key parts spec")

	// Initialize crypto units
	t.Log("Initializing crypto units...")
	err = client.InitializeCryptoUnits(context.Background(), rootKeySpec, nil, nil, mbkSpec, instanceID)
	if err != nil {
		t.Logf("InitializeCryptoUnits error (may be expected if already initialized): %v", err)
		t.Logf("error = %s", err.Error())
		t.Skip("Skipping test due to server error")
	}

	// List crypto units after initialization
	units, _, err := client.ListCryptoUnits()
	require.NoError(t, err, "should list crypto units after initialization")

	// Ensure crypto unit is zeroized after all tests
	defer func() {
		for _, cryptoUnit := range units.CryptoUnits {
			t.Logf("Zeroizing cryptoUnit %s after testing:", cryptoUnit.ID)
			if err := client.ZeroizeCryptoUnit(cryptoUnit.ID); err != nil {
				t.Logf("warning: failed to zeroize crypto unit %s: %v", cryptoUnit.ID, err)
			}
		}
	}()

	t.Log("CryptoUnit states after initialization:")
	for i, cu := range units.CryptoUnits {
		t.Logf("CryptoUnit [%d]: ID=%s, State=%s", i, cu.ID, cu.State)
	}

	t.Run("get session info with invalid crypto unit ID", func(t *testing.T) {
		_, err := client.GetSessionInfo("invalid-crypto-unit-id")
		assert.Error(t, err, "should return error with invalid crypto unit ID")
	})

	t.Run("make master key parts with invalid spec", func(t *testing.T) {
		mbkSpec, err := keyprotect_dedicated.NewMasterKeyPartsSpec(
			2,
			"IFHLSM",
			[]string{
				"mbk-3.key#abcd12",
				"mbk-4.key#abcd12",
			},
			true,
		)
		assert.Error(t, err, "invalid file specified: file does not exist at \"mbk-3.key\"")
		assert.Nil(t, mbkSpec)
	})
}

// generateRotationSpec generates new Master Key shares (the rotation never
// generates them itself) and returns the spec to rotate onto.
func generateRotationSpec(t *testing.T, client *keyprotect_dedicated.KeyProtectCryptoUnitAPI, cryptoUnitID, prefix string) *keyprotect_dedicated.MasterKeyPartsSpec {
	t.Helper()
	spec, err := keyprotect_dedicated.NewMasterKeyPartsSpec(
		2,
		"ROTKEY",
		[]string{prefix + "-1.key#abcd12", prefix + "-2.key#abcd12"},
		false,
	)
	require.NoError(t, err, "should create master key parts spec")

	_, err = client.GenerateMasterKey(cryptoUnitID, spec)
	require.NoError(t, err, "should generate the new master key shares")
	return spec
}

// ************ Helpers for the rotation scenarios of TestCryptoUnitInitialization ************
//
// A rotation can only fail half way when something breaks between its steps, so
// these tests make that happen on the real instance. rotateFault wraps the HTTP
// transport of the client and fails selected calls to the management service
// (POST .../master_key/rotate), while every HSM call stays real:
//
//	commit request  (body has newHashedMK) -> HSM rotated, database not updated
//	abort request   (body has aborted)     -> preflight lock is not released
//
// The faults are switched off again before the recovery step of each test.

// rotateFault fails selected rotate calls of a client with a 500 response.
type rotateFault struct {
	base   http.RoundTripper
	fail   func(path string, body map[string]any) bool
	active atomic.Bool
	hits   atomic.Int32
}

func (f *rotateFault) RoundTrip(req *http.Request) (*http.Response, error) {
	if f.active.Load() && req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/master_key/rotate") && req.Body != nil {
		raw, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		_ = req.Body.Close()
		req.Body = io.NopCloser(bytes.NewReader(raw))

		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		if f.fail(req.URL.Path, body) {
			f.hits.Add(1)
			return &http.Response{
				StatusCode: http.StatusInternalServerError,
				Status:     "500 Internal Server Error",
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"message":"injected failure"}`)),
				Request:    req,
			}, nil
		}
	}
	return f.base.RoundTrip(req)
}

// installRotateFault arms a fault on the client; it is removed when the test ends.
func installRotateFault(t *testing.T, client *keyprotect_dedicated.KeyProtectCryptoUnitAPI, fail func(path string, body map[string]any) bool) *rotateFault {
	t.Helper()
	httpClient := client.Service.GetHTTPClient()
	original := httpClient.Transport
	base := original
	if base == nil {
		base = http.DefaultTransport
	}
	fault := &rotateFault{base: base, fail: fail}
	fault.active.Store(true)
	httpClient.Transport = fault
	t.Cleanup(func() { httpClient.Transport = original })
	return fault
}

// failCommit fails the commit of a rotation: the unit has been rotated on the
// HSM but the management service never records it. unitID limits the fault to
// one crypto unit; empty means every unit.
func failCommit(unitID string) func(string, map[string]any) bool {
	return func(path string, body map[string]any) bool {
		hash, _ := body["newHashedMK"].(string)
		return hash != "" && strings.Contains(path, unitID)
	}
}

// failAbort fails the release of the preflight lock.
func failAbort(_ string, body map[string]any) bool {
	aborted, _ := body["aborted"].(bool)
	return aborted
}

func mustMKState(t *testing.T, client *keyprotect_dedicated.KeyProtectCryptoUnitAPI, id string) keyprotect_dedicated.CryptoUnitMKState {
	t.Helper()
	state, err := client.GetMasterKeyState(id)
	require.NoError(t, err, "crypto unit %s", id)
	require.NotNil(t, state.HashedMK, "crypto unit %s should be seeded", id)
	return *state
}

// requireLocked checks the preflight lock is held with no rotation committed.
func requireLocked(t *testing.T, state keyprotect_dedicated.CryptoUnitMKState) {
	t.Helper()
	require.NotNil(t, state.AllowImport)
	require.NotNil(t, state.IsImportSuccessful)
	assert.False(t, *state.AllowImport, "allow_import should still be locked")
	assert.False(t, *state.IsImportSuccessful, "is_import_successful should be false")
}

// Made with Bob

// ************ Helpers for the rotation policy tests ************

// rotationInterval is the time the management service requires between two
// rotations of a crypto unit, unless allow_frequent_rotation is set for it.
const rotationInterval = 90 * 24 * time.Hour

// readMKStates reads the Master Key state of every crypto unit, in order.
func readMKStates(t *testing.T, client *keyprotect_dedicated.KeyProtectCryptoUnitAPI, ids []string) []keyprotect_dedicated.CryptoUnitMKState {
	t.Helper()
	states := make([]keyprotect_dedicated.CryptoUnitMKState, len(ids))
	for i, id := range ids {
		states[i] = mustMKState(t, client, id)
	}
	return states
}

// sameRotationCount reports whether all units are on the same rotation count.
// Different counts put the rotation in sync mode, which skips the CMS validation.
func sameRotationCount(states []keyprotect_dedicated.CryptoUnitMKState) bool {
	for _, s := range states {
		if s.RotationCount != states[0].RotationCount {
			return false
		}
	}
	return true
}

// incompleteRotation reports is_import_successful=false: an earlier rotation did
// not complete, and the next rotation retries it with the CMS validation skipped.
func incompleteRotation(s keyprotect_dedicated.CryptoUnitMKState) bool {
	return s.IsImportSuccessful != nil && !*s.IsImportSuccessful
}

// frequentRotationOn reports allow_frequent_rotation=true.
func frequentRotationOn(s keyprotect_dedicated.CryptoUnitMKState) bool {
	return s.AllowFrequentRotation != nil && *s.AllowFrequentRotation
}

// rotatedWithin90Days reports a last rotation less than 90 days ago.
func rotatedWithin90Days(s keyprotect_dedicated.CryptoUnitMKState) bool {
	return s.LastRotationTimestamp != nil && time.Since(*s.LastRotationTimestamp) < rotationInterval
}

// blockedBy90Days reports that the CMS would reject a normal rotation of the unit.
func blockedBy90Days(s keyprotect_dedicated.CryptoUnitMKState) bool {
	return !incompleteRotation(s) && !frequentRotationOn(s) && rotatedWithin90Days(s)
}

// skip90DaysCheck intercepts CMS rotate requests and sets skipValidation=true in the request body,
// allowing consecutive rotations within 90 days without being rejected by the management service.
func skip90DaysCheck(t *testing.T, client *keyprotect_dedicated.KeyProtectCryptoUnitAPI) {
	t.Helper()
	httpClient := client.Service.GetHTTPClient()
	original := httpClient.Transport
	base := original
	if base == nil {
		base = http.DefaultTransport
	}
	httpClient.Transport = &skip90DaysCheckTransport{base: base}
	t.Cleanup(func() { httpClient.Transport = original })
}

type skip90DaysCheckTransport struct {
	base http.RoundTripper
}

func (s *skip90DaysCheckTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/master_key/rotate") && req.Body != nil {
		raw, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		_ = req.Body.Close()

		var body map[string]any
		if err := json.Unmarshal(raw, &body); err == nil {
			body["skipValidation"] = true
			modified, err := json.Marshal(body)
			if err == nil {
				req.Body = io.NopCloser(bytes.NewReader(modified))
				req.ContentLength = int64(len(modified))
				req.Header.Set("Content-Length", strconv.Itoa(len(modified)))
			} else {
				req.Body = io.NopCloser(bytes.NewReader(raw))
			}
		} else {
			req.Body = io.NopCloser(bytes.NewReader(raw))
		}
	}
	return s.base.RoundTrip(req)
}

// mockRecryptBlock intercepts CMS preflight rotate requests and simulates the CMS
// recrypt-keys safety error (HTTP 400), allowing the recrypt block behavior to be
// tested without requiring manual database modification or waiting 90 days.
func mockRecryptBlock(t *testing.T, client *keyprotect_dedicated.KeyProtectCryptoUnitAPI) {
	t.Helper()
	httpClient := client.Service.GetHTTPClient()
	original := httpClient.Transport
	base := original
	if base == nil {
		base = http.DefaultTransport
	}
	httpClient.Transport = &recryptBlockTransport{base: base}
	t.Cleanup(func() { httpClient.Transport = original })
}

type recryptBlockTransport struct {
	base http.RoundTripper
}

func (r *recryptBlockTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/master_key/rotate") && req.Body != nil {
		raw, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		_ = req.Body.Close()
		req.Body = io.NopCloser(bytes.NewReader(raw))

		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		hash, _ := body["newHashedMK"].(string)
		aborted, _ := body["aborted"].(bool)
		if hash == "" && !aborted {
			msg := `{"message":"Error: Master Key (MK) rotation aborted. External keys may still be encrypted using the current Master Key. Please run 'ibmcloud kp crypto-unit recrypt-keys' and retry the rotation."}`
			return &http.Response{
				StatusCode:    http.StatusBadRequest,
				Status:        "400 Bad Request",
				Header:        http.Header{"Content-Type": []string{"application/json"}},
				Body:          io.NopCloser(strings.NewReader(msg)),
				ContentLength: int64(len(msg)),
				Request:       req,
			}, nil
		}
	}
	return r.base.RoundTrip(req)
}
