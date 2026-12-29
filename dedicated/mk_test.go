package dedicated

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/IBM/go-sdk-core/v5/core"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func quietLogger() core.Logger {
	l := log.New(io.Discard, "", 0)
	return core.NewLogger(core.LevelError, l, l)
}

func boolPtr(b bool) *bool { return &b }

// ************ pure helpers ************

func TestTargetBackupSlot(t *testing.T) {
	want := []int{9, 10, 11, 12, 8, 9, 10}
	for count, slot := range want {
		assert.Equal(t, slot, targetBackupSlot(count), "rotation count %d", count)
	}
	assert.Equal(t, 9, targetBackupSlot(-1))
}

func TestParseSlotHashes(t *testing.T) {
	raw := `slot name len algo type k date time kcv
-----------------------------------------
3 MBK 32 AES SECRET 1 2025/03/04 05:06:07 AAAA1111
8 MBK 32 AES SECRET 1 2025/03/04 05:06:07 AAAA1111
10 MBK 32 AES SECRET 1 2024/01/01 00:00:00 BBBB2222
not a row
`
	hashes, date, err := parseSlotHashes(raw)
	require.NoError(t, err)
	assert.Equal(t, map[int]string{3: "AAAA1111", 8: "AAAA1111", 10: "BBBB2222"}, hashes)
	assert.Equal(t, time.Date(2025, 3, 4, 5, 6, 7, 0, time.UTC), date)

	_, _, err = parseSlotHashes("slot header only\n")
	assert.Error(t, err)

	_, _, err = parseSlotHashes("slot name len algo type k date time kcv\n---\n3 MBK 32 AES SECRET 1 not-a-date 05:06:07 AAAA1111")
	assert.Error(t, err)

	// A row without a key check value is not a usable slot.
	_, _, err = parseSlotHashes("slot name len algo type k date time kcv\n---\n3 MBK 32 AES SECRET 1 2025/03/04 05:06:07\n")
	assert.Error(t, err)
}

func TestPlanRotation(t *testing.T) {
	locked := CryptoUnitMKState{RotationCount: 1, AllowImport: boolPtr(false), IsImportSuccessful: boolPtr(false)}

	t.Run("equal counts", func(t *testing.T) {
		p, err := planRotation([]string{"a", "b"}, map[string]CryptoUnitMKState{"a": {RotationCount: 2}, "b": {RotationCount: 2}})
		require.NoError(t, err)
		assert.False(t, p.syncMode)
		assert.False(t, p.singlePartial)
	})
	t.Run("differing counts pick the highest as leader", func(t *testing.T) {
		p, err := planRotation([]string{"a", "b", "c"}, map[string]CryptoUnitMKState{
			"a": {RotationCount: 1}, "b": {RotationCount: 3}, "c": {RotationCount: 2},
		})
		require.NoError(t, err)
		assert.True(t, p.syncMode)
		assert.Equal(t, 3, p.leader.RotationCount)
	})
	t.Run("single locked unit", func(t *testing.T) {
		p, err := planRotation([]string{"a"}, map[string]CryptoUnitMKState{"a": locked})
		require.NoError(t, err)
		assert.True(t, p.singlePartial)
		assert.False(t, p.syncMode)
	})
	t.Run("locked unit among several is not single-partial", func(t *testing.T) {
		p, err := planRotation([]string{"a", "b"}, map[string]CryptoUnitMKState{"a": locked, "b": locked})
		require.NoError(t, err)
		assert.False(t, p.singlePartial)
	})
	t.Run("no units", func(t *testing.T) {
		p, err := planRotation(nil, nil)
		require.NoError(t, err)
		assert.Equal(t, rotationPlan{}, p)
	})
}

func TestValidateKeyShareFiles(t *testing.T) {
	_, err := validateKeyShareFiles(nil)
	assert.Error(t, err)
	_, err = validateKeyShareFiles(&MasterKeyPartsSpec{})
	assert.Error(t, err)
	_, err = validateKeyShareFiles(&MasterKeyPartsSpec{KeyShareFiles: []string{"/does/not/exist.key#pw"}})
	assert.Error(t, err)

	dir := t.TempDir()
	f1, f2 := dir+"/a.key", dir+"/b.key"
	require.NoError(t, os.WriteFile(f1, []byte("x"), 0o600))
	require.NoError(t, os.WriteFile(f2, []byte("y"), 0o600))
	spec, err := validateKeyShareFiles(&MasterKeyPartsSpec{KeyShareFiles: []string{f1 + "#pw", f2 + "#pw2"}})
	require.NoError(t, err)
	assert.Equal(t, f1+"#pw,"+f2+"#pw2", spec)

	for _, tt := range []struct {
		name   string
		files  []string
		errMsg string
	}{
		{"blank entry", []string{f1 + "#pw", "   "}, "cannot be empty"},
		{"empty path", []string{f1 + "#pw", "#pw"}, "file path cannot be empty"},
		{"leading whitespace", []string{f1 + "#pw", " " + f2 + "#pw"}, "whitespace"},
		{"trailing whitespace", []string{f1 + "#pw", f2 + "#pw "}, "whitespace"},
		{"whitespace before #", []string{f1 + "#pw", f2 + " #pw"}, "whitespace"},
		{"comma in entry", []string{f1 + "#pw", f2 + "#p,w"}, "','"},
		{"directory", []string{f1 + "#pw", dir + "#pw"}, "is a directory"},
		{"duplicate path", []string{f1 + "#pw", f1 + "#pw2"}, "duplicate"},
		{"duplicate path, unclean", []string{f1 + "#pw", dir + "/./a.key#pw"}, "duplicate"},
		{"single share", []string{f1 + "#pw"}, "less than 2"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := validateKeyShareFiles(&MasterKeyPartsSpec{KeyShareFiles: tt.files})
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.errMsg)
		})
	}
}

// ************ REST helper ************

func newTestAPI(t *testing.T, handler http.HandlerFunc) *KeyProtectCryptoUnitAPI {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	svc, err := core.NewBaseService(&core.ServiceOptions{URL: srv.URL, Authenticator: &core.NoAuthAuthenticator{}})
	require.NoError(t, err)
	return &KeyProtectCryptoUnitAPI{Service: svc, instanceID: "inst-1", logger: quietLogger()}
}

func TestRotateAndSyncRecordRequests(t *testing.T) {
	var gotPath string
	var gotBody map[string]any
	api := newTestAPI(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		gotPath = r.URL.Path
		gotBody = nil
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"rotationCount":4,"targetBackupSlot":8,"newHashedMK":"H","message":"done"}`))
	})

	base := 2
	resp, err := api.rotateRecord(context.Background(), "cu-1", rotateMKRequest{
		NewHashedMK: "H", SlotHashes: map[int]string{3: "H"}, SkipValidation: true, BaseRotationCount: &base,
	})
	require.NoError(t, err)
	assert.Equal(t, "/api/v1/crypto_units/cu-1/master_key/rotate", gotPath)
	assert.Equal(t, "H", gotBody["newHashedMK"])
	assert.Equal(t, true, gotBody["skipValidation"])
	assert.EqualValues(t, 2, gotBody["baseRotationCount"])
	assert.NotContains(t, gotBody, "aborted")
	assert.Equal(t, rotateMKResponse{RotationCount: 4, TargetBackupSlot: 8, NewHashedMK: "H"}, *resp)

	_, err = api.rotateRecord(context.Background(), "cu-1", rotateMKRequest{Aborted: true})
	require.NoError(t, err)
	assert.Equal(t, true, gotBody["aborted"])
	assert.NotContains(t, gotBody, "baseRotationCount")

	count := 4
	sync, err := api.syncRecord(context.Background(), "cu-1", recordSyncRequest{
		Scenario: recordSyncScenarioRepair, SlotHashes: map[int]string{3: "H"},
		GenerationDate: time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC), RotationCount: &count, OldHashedMK: "O",
	})
	require.NoError(t, err)
	assert.Equal(t, "/api/v1/crypto_units/cu-1/master_key/record/sync", gotPath)
	assert.EqualValues(t, 1, gotBody["scenario"])
	assert.Equal(t, map[string]any{"3": "H"}, gotBody["slotHashes"])
	assert.EqualValues(t, 4, gotBody["rotationCount"])
	assert.Equal(t, "O", gotBody["oldHashedMBK"])
	assert.Equal(t, "done", sync.Message)

	// A rotation count of 0 is valid for the repair scenario and must be sent.
	zero := 0
	_, err = api.syncRecord(context.Background(), "cu-1", recordSyncRequest{
		Scenario: recordSyncScenarioRepair, SlotHashes: map[int]string{3: "H"},
		GenerationDate: time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC), RotationCount: &zero, OldHashedMK: "O",
	})
	require.NoError(t, err)
	assert.Contains(t, gotBody, "rotationCount")
	assert.EqualValues(t, 0, gotBody["rotationCount"])

	// The seed scenario does not send a rotation count.
	_, err = api.syncRecord(context.Background(), "cu-1", recordSyncRequest{
		Scenario: recordSyncScenarioSeed, SlotHashes: map[int]string{3: "H"},
		GenerationDate: time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC),
	})
	require.NoError(t, err)
	assert.NotContains(t, gotBody, "rotationCount")
}

func TestCopyHeadersDoesNotMutateInput(t *testing.T) {
	in := map[string]string{"A": "1"}
	out := copyHeaders(in)
	out["B"] = "2"
	assert.NotContains(t, in, "B")
	assert.Equal(t, "1", out["A"])
}

func TestRotateRecord_EmptyBodySucceeds(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusNoContent} {
		api := newTestAPI(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
		})
		resp, err := api.rotateRecord(context.Background(), "cu-1", rotateMKRequest{})
		require.NoError(t, err, "status %d", status)
		assert.Equal(t, rotateMKResponse{}, *resp)
	}
}
