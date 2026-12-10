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

	_, _, err = parseSlotHashes("3 MBK 32 AES SECRET 1 not-a-date 05:06:07 AAAA1111")
	assert.Error(t, err)
}

func TestCountAuthenticatedAdmins(t *testing.T) {
	users := []UserInfo{
		{Username: "ADMIN1", Permissions: AdminPermission},
		{Username: "ADMIN2", Permissions: AdminPermission},
		{Username: "KMS", Permissions: 0x1},
		{Username: "ADMIN3", Permissions: AdminPermission},
	}
	assert.Equal(t, 2, countAuthenticatedAdmins(users, "ADMIN1, ADMIN3"))
	assert.Equal(t, 1, countAuthenticatedAdmins(users, "ADMIN2,KMS"))
	assert.Equal(t, 0, countAuthenticatedAdmins(users, ""))
}

func TestPlanRotation(t *testing.T) {
	locked := CryptoUnitMBKState{RotationCount: 1, AllowImport: boolPtr(false), IsImportSuccessful: boolPtr(false)}

	t.Run("equal counts", func(t *testing.T) {
		p := planRotation([]string{"a", "b"}, map[string]CryptoUnitMBKState{"a": {RotationCount: 2}, "b": {RotationCount: 2}})
		assert.False(t, p.syncMode)
		assert.False(t, p.singlePartial)
	})
	t.Run("differing counts pick the highest as leader", func(t *testing.T) {
		p := planRotation([]string{"a", "b", "c"}, map[string]CryptoUnitMBKState{
			"a": {RotationCount: 1}, "b": {RotationCount: 3}, "c": {RotationCount: 2},
		})
		assert.True(t, p.syncMode)
		assert.Equal(t, 3, p.leader.RotationCount)
	})
	t.Run("single locked unit", func(t *testing.T) {
		p := planRotation([]string{"a"}, map[string]CryptoUnitMBKState{"a": locked})
		assert.True(t, p.singlePartial)
		assert.False(t, p.syncMode)
	})
	t.Run("locked unit among several is not single-partial", func(t *testing.T) {
		p := planRotation([]string{"a", "b"}, map[string]CryptoUnitMBKState{"a": locked, "b": locked})
		assert.False(t, p.singlePartial)
	})
	t.Run("no units", func(t *testing.T) {
		assert.Equal(t, rotationPlan{}, planRotation(nil, nil))
	})
}

func TestValidateRotateSpec(t *testing.T) {
	_, err := validateRotateSpec(nil)
	assert.Error(t, err)
	_, err = validateRotateSpec(&MasterKeyPartsSpec{})
	assert.Error(t, err)
	_, err = validateRotateSpec(&MasterKeyPartsSpec{KeyShareFiles: []string{"/does/not/exist.key#pw"}})
	assert.Error(t, err)

	f := t.TempDir() + "/a.key"
	require.NoError(t, os.WriteFile(f, []byte("x"), 0o600))
	spec, err := validateRotateSpec(&MasterKeyPartsSpec{KeyShareFiles: []string{f + "#pw", f + "#pw2"}})
	require.NoError(t, err)
	assert.Equal(t, f+"#pw,"+f+"#pw2", spec)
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
	resp, err := api.rotateRecord(context.Background(), "cu-1", rotateMBKRequest{
		NewHashedMBK: "H", SlotHashes: map[string]string{"3": "H"}, SkipValidation: true, BaseRotationCount: &base,
	})
	require.NoError(t, err)
	assert.Equal(t, "/api/v1/crypto_units/cu-1/master_key/rotate", gotPath)
	assert.Equal(t, "H", gotBody["newHashedMK"])
	assert.Equal(t, true, gotBody["skipValidation"])
	assert.EqualValues(t, 2, gotBody["baseRotationCount"])
	assert.NotContains(t, gotBody, "aborted")
	assert.Equal(t, rotateMBKResponse{RotationCount: 4, TargetBackupSlot: 8, NewHashedMBK: "H"}, *resp)

	_, err = api.rotateRecord(context.Background(), "cu-1", rotateMBKRequest{Aborted: true})
	require.NoError(t, err)
	assert.Equal(t, true, gotBody["aborted"])
	assert.NotContains(t, gotBody, "baseRotationCount")

	sync, err := api.syncRecord(context.Background(), "cu-1", recordSyncRequest{
		Scenario: recordSyncScenarioRepair, SlotHashes: map[int]string{3: "H"},
		GenerationDate: time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC), RotationCount: 4, OldHashedMBK: "O",
	})
	require.NoError(t, err)
	assert.Equal(t, "/api/v1/crypto_units/cu-1/master_key/record/sync", gotPath)
	assert.EqualValues(t, 1, gotBody["scenario"])
	assert.Equal(t, map[string]any{"3": "H"}, gotBody["slotHashes"])
	assert.Equal(t, "O", gotBody["oldHashedMBK"])
	assert.Equal(t, "done", sync.Message)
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
		resp, err := api.rotateRecord(context.Background(), "cu-1", rotateMBKRequest{})
		require.NoError(t, err, "status %d", status)
		assert.Equal(t, rotateMBKResponse{}, *resp)
	}
}
