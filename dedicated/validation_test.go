package dedicated

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestValidateAdditionalAdmins tests list-level validation of additional admins
func TestValidateAdditionalAdmins(t *testing.T) {
	admin := func(name, path string) *AdditionalAdminRequest {
		a, err := NewAdditionalAdminRequest(name, path, "", false, true)
		require.NoError(t, err)
		return a
	}
	initial, err := NewSignatureKeyRequest("kp-admin.key", "", "ADMIN", false, false)
	require.NoError(t, err)
	initial.QuorumSigner = true
	threshold, err := NewThresholdRequest(2, 3)
	require.NoError(t, err)

	tests := []struct {
		name        string
		admins      []*AdditionalAdminRequest
		initial     *SignatureKeyRequest
		threshold   *ThresholdRequest
		errContains string
	}{
		{
			name:      "valid",
			admins:    []*AdditionalAdminRequest{admin("ADMIN2", "kp-admin2.key"), admin("ADMIN3", "kp-admin3.key")},
			initial:   initial,
			threshold: threshold,
		},
		{
			name:        "duplicate name",
			admins:      []*AdditionalAdminRequest{admin("ADMIN2", "a.key"), admin("ADMIN2", "b.key")},
			errContains: "duplicate name",
		},
		{
			name:        "duplicate path",
			admins:      []*AdditionalAdminRequest{admin("ADMIN2", "a.key"), admin("ADMIN3", "a.key")},
			errContains: "duplicate key file path",
		},
		{
			name:        "path reuses initial admin key",
			admins:      []*AdditionalAdminRequest{admin("ADMIN2", "kp-admin.key")},
			initial:     initial,
			errContains: "duplicate key file path",
		},
		{
			name:        "name reserved for initial admin",
			admins:      []*AdditionalAdminRequest{admin(initialAdminUsername, "a.key")},
			errContains: "reserved",
		},
		{
			name:        "nil admin",
			admins:      []*AdditionalAdminRequest{nil},
			errContains: "cannot be nil",
		},
		{
			name:        "insufficient admins for threshold",
			admins:      []*AdditionalAdminRequest{admin("ADMIN2", "a.key")},
			initial:     initial,
			threshold:   threshold,
			errContains: "insufficient admins",
		},
		{
			name: "insufficient quorum signers for threshold",
			admins: []*AdditionalAdminRequest{
				admin("ADMIN2", "a.key"),
				{Name: "ADMIN3", FilePath: "b.key"},
			},
			initial:     initial,
			threshold:   threshold,
			errContains: "insufficient quorum signers",
		},
		{
			name:      "initial admin not a quorum signer",
			admins:    []*AdditionalAdminRequest{admin("ADMIN2", "a.key"), admin("ADMIN3", "b.key")},
			initial:   &SignatureKeyRequest{FilePath: "kp-admin.key"},
			threshold: &ThresholdRequest{SignatureThreshold: 2, RevocationThreshold: 2},
		},
		{
			name:        "initial admin not a quorum signer, too few signers",
			admins:      []*AdditionalAdminRequest{admin("ADMIN2", "a.key")},
			initial:     &SignatureKeyRequest{FilePath: "kp-admin.key"},
			threshold:   &ThresholdRequest{SignatureThreshold: 2, RevocationThreshold: 2},
			errContains: "insufficient",
		},
		{
			name:      "quorum signers not required for default threshold",
			admins:    []*AdditionalAdminRequest{{Name: "ADMIN2", FilePath: "a.key"}},
			initial:   &SignatureKeyRequest{FilePath: "kp-admin.key"},
			threshold: &ThresholdRequest{SignatureThreshold: 1, RevocationThreshold: 1},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateAdditionalAdmins(tt.admins, tt.initial, tt.threshold)
			if tt.errContains == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.errContains)
		})
	}
}

// TestUserExists tests the case-insensitive user lookup used to make adding
// additional admins safe to repeat.
func TestUserExists(t *testing.T) {
	users := []UserInfo{{Username: "ADMIN"}, {Username: "Admin2"}}

	assert.True(t, userExists(users, "ADMIN"))
	assert.True(t, userExists(users, "admin2"))
	assert.False(t, userExists(users, "ADMIN3"))
	assert.False(t, userExists(nil, "ADMIN"))
}

// TestCanSetThreshold tests that only units not yet past 'claimed' are eligible.
func TestCanSetThreshold(t *testing.T) {
	for _, s := range []CryptoUnitState{CryptoUnitStateAvailable, CryptoUnitStateReserved, CryptoUnitStateClaimed} {
		assert.True(t, canSetThreshold(s), string(s))
	}
	for _, s := range []CryptoUnitState{CryptoUnitStateKMSAuthorized, CryptoUnitStateInitialized, CryptoUnitStateKMSInitialized} {
		assert.False(t, canSetThreshold(s), string(s))
	}
}

// TestThresholdsFromUnits tests the conversion of listed crypto units into
// their threshold configuration.
func TestThresholdsFromUnits(t *testing.T) {
	intPtr := func(v int) *int { return &v }
	units := []CryptoUnit{
		{ID: "cu-1", State: CryptoUnitStateKMSInitialized, SignatureThreshold: intPtr(2), RevocationThreshold: intPtr(3)},
		{ID: "cu-2", State: CryptoUnitStateClaimed},
		{ID: "cu-3", State: CryptoUnitStateClaimed, SignatureThreshold: intPtr(0), RevocationThreshold: intPtr(-1)},
		{ID: "cu-4", State: CryptoUnitStateReserved},
	}

	t.Run("all units", func(t *testing.T) {
		got, err := thresholdsFromUnits(units, "")
		require.NoError(t, err)
		require.Len(t, got, 4)

		assert.Equal(t, CryptoUnitThreshold{CryptoUnitID: "cu-1", State: CryptoUnitStateKMSInitialized, SignatureThreshold: 2, RevocationThreshold: 3}, got[0])
		assert.True(t, got[0].Configured())

		// Missing and non-positive values default to 1 once the unit is claimed.
		assert.Equal(t, CryptoUnitThreshold{CryptoUnitID: "cu-2", State: CryptoUnitStateClaimed, SignatureThreshold: 1, RevocationThreshold: 1}, got[1])
		assert.True(t, got[1].Configured())
		assert.Equal(t, CryptoUnitThreshold{CryptoUnitID: "cu-3", State: CryptoUnitStateClaimed, SignatureThreshold: 1, RevocationThreshold: 1}, got[2])
		assert.True(t, got[2].Configured())

		// A unit that is not yet claimed has no threshold configured (0).
		assert.Equal(t, CryptoUnitThreshold{CryptoUnitID: "cu-4", State: CryptoUnitStateReserved}, got[3])
		assert.False(t, got[3].Configured())
	})

	t.Run("single unit", func(t *testing.T) {
		got, err := thresholdsFromUnits(units, "cu-1")
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, "cu-1", got[0].CryptoUnitID)
		assert.Equal(t, 2, got[0].SignatureThreshold)
		assert.Equal(t, 3, got[0].RevocationThreshold)
	})

	t.Run("unknown unit", func(t *testing.T) {
		got, err := thresholdsFromUnits(units, "cu-404")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "cu-404 not found")
		assert.Nil(t, got)
	})

	t.Run("no units", func(t *testing.T) {
		got, err := thresholdsFromUnits(nil, "")
		require.NoError(t, err)
		assert.Empty(t, got)
	})
}

// TestCryptoUnitThresholdUnmarshal tests the list-units JSON keys carrying the
// thresholds, including a unit where they are absent.
func TestCryptoUnitThresholdUnmarshal(t *testing.T) {
	body := `[
		{"id": "cu-1", "instanceId": "inst", "state": "kms-initialized", "signatureThreshold": 2, "revocationThreshold": 3},
		{"id": "cu-2", "instanceId": "inst", "state": "claimed"}
	]`

	var units []CryptoUnit
	require.NoError(t, json.Unmarshal([]byte(body), &units))
	require.Len(t, units, 2)

	require.NotNil(t, units[0].SignatureThreshold)
	require.NotNil(t, units[0].RevocationThreshold)
	assert.Equal(t, 2, *units[0].SignatureThreshold)
	assert.Equal(t, 3, *units[0].RevocationThreshold)

	assert.Nil(t, units[1].SignatureThreshold)
	assert.Nil(t, units[1].RevocationThreshold)
}

func TestSplitKeyFileSpec(t *testing.T) {
	p, pw := splitKeyFileSpec("/tmp/a.key#secret")
	assert.Equal(t, "/tmp/a.key", p)
	assert.Equal(t, "secret", pw)

	p, pw = splitKeyFileSpec("/tmp/a.key#")
	assert.Equal(t, "/tmp/a.key", p)
	assert.Empty(t, pw)

	p, pw = splitKeyFileSpec("/tmp/a.key")
	assert.Equal(t, "/tmp/a.key", p)
	assert.Empty(t, pw)
}

func TestSessionUsernames(t *testing.T) {
	assert.Equal(t, "", sessionUsernames(nil))
	assert.Equal(t, "ADMIN,bob", sessionUsernames([]sessionAuth{{User: "ADMIN"}, {User: "bob"}}))
}

func TestQuorumSessionAuths(t *testing.T) {
	admins := []*AdditionalAdminRequest{
		{Name: "a", FilePath: "/k/a", Passphrase: "pa", QuorumSigner: true},
		nil,
		{Name: "b", FilePath: "/k/b"},
		{Name: "c", FilePath: "/k/c", QuorumSigner: true},
	}

	// ADMIN is not a quorum signer: only flagged additional admins.
	initial := &SignatureKeyRequest{FilePath: "/k/admin"}
	assert.Equal(t, []AuthSpec{
		{Username: "a", KeyFile: "/k/a#pa"},
		{Username: "c", KeyFile: "/k/c#"},
	}, quorumSessionAuths(initial, admins, 5))

	// ADMIN is a quorum signer: it comes first.
	initial.QuorumSigner = true
	initial.Passphrase = "pw"
	assert.Equal(t, []AuthSpec{
		{Username: initialAdminUsername, KeyFile: "/k/admin#pw"},
		{Username: "a", KeyFile: "/k/a#pa"},
		{Username: "c", KeyFile: "/k/c#"},
	}, quorumSessionAuths(initial, admins, 5))

	// Surplus signers beyond the limit are dropped, keeping the first ones.
	assert.Equal(t, []AuthSpec{
		{Username: initialAdminUsername, KeyFile: "/k/admin#pw"},
		{Username: "a", KeyFile: "/k/a#pa"},
	}, quorumSessionAuths(initial, admins, 2))

	assert.Empty(t, quorumSessionAuths(nil, nil, 2))
}

func TestCountAdmins(t *testing.T) {
	users := []UserInfo{
		{Username: "ADMIN", Permissions: AdminPermission},
		{Username: "admin2", Permissions: AdminPermission},
		{Username: "kms-user", Permissions: 0x2},
	}
	authed, total := countAdmins(users, []string{"ADMIN", "kms-user"})
	assert.Equal(t, 1, authed) // non-admin users are not counted
	assert.Equal(t, 2, total)

	authed, total = countAdmins(users, []string{"ADMIN", "admin2"})
	assert.Equal(t, 2, authed)
	assert.Equal(t, 2, total)
}

func TestValidateDeleteQuorum(t *testing.T) {
	users := []UserInfo{
		{Username: "ADMIN", Permissions: AdminPermission},
		{Username: "admin2", Permissions: AdminPermission},
		{Username: "kms-user", Permissions: 0x2},
	}

	// Threshold 2 with a single authenticated admin is rejected.
	err := validateDeleteQuorum(users, []string{"ADMIN"}, "kms-user", 2, 2)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "revocation-threshold requires 2, got 1")

	// Both admins authenticated: deleting a non-admin is allowed.
	assert.NoError(t, validateDeleteQuorum(users, []string{"ADMIN", "admin2"}, "kms-user", 2, 2))

	// Deleting an admin would leave fewer admins than the threshold.
	err = validateDeleteQuorum(users, []string{"ADMIN", "admin2"}, "admin2", 2, 2)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "remaining count (1) < required threshold (2)")

	// Unconfigured revocation threshold is not enforced.
	assert.NoError(t, validateDeleteQuorum(users, nil, "admin2", 0, 0))
}
func TestValidateAuthAgainstThreshold(t *testing.T) {
	// Authenticated admins below the signature threshold are rejected.
	err := validateAuthAgainstThreshold(1, 2)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "signature-threshold requires 2, got 1")
	assert.Error(t, validateAuthAgainstThreshold(0, 1))

	// Meeting or exceeding the threshold is accepted.
	assert.NoError(t, validateAuthAgainstThreshold(2, 2))
	assert.NoError(t, validateAuthAgainstThreshold(3, 2))

	// An unconfigured threshold is left to the management service.
	assert.NoError(t, validateAuthAgainstThreshold(0, 0))
}
func TestValidateAllCryptoUnitsGiven(t *testing.T) {
	// 2 of 3 units, and 1 of 3 units, are rejected.
	err := validateAllCryptoUnitsGiven([]string{"cu-1", "cu-2"}, 3)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "all 3 crypto units")
	assert.Error(t, validateAllCryptoUnitsGiven([]string{"cu-1"}, 3))

	// Every unit of the instance is accepted.
	assert.NoError(t, validateAllCryptoUnitsGiven([]string{"cu-1", "cu-2", "cu-3"}, 3))
	assert.NoError(t, validateAllCryptoUnitsGiven([]string{"cu-1"}, 1))
}

func TestRetryWithBackoff(t *testing.T) {
	var waits []time.Duration
	sleep := func(d time.Duration) { waits = append(waits, d) }

	// Succeeds on the third attempt: waits 1s, 2s, 4s.
	calls := 0
	err := retryWithBackoff(5, time.Second, sleep, func() error {
		calls++
		if calls < 3 {
			return errors.New("not ready")
		}
		return nil
	})
	assert.NoError(t, err)
	assert.Equal(t, 3, calls)
	assert.Equal(t, []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}, waits)

	// Never succeeds: all attempts are used and the last error is wrapped.
	waits, calls = nil, 0
	boom := errors.New("boom")
	err = retryWithBackoff(reconnectMaxAttempts, time.Second, sleep, func() error {
		calls++
		return boom
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, boom)
	assert.Equal(t, reconnectMaxAttempts, calls)
	assert.Len(t, waits, reconnectMaxAttempts)
	assert.Equal(t, 16*time.Second, waits[4])
}

func TestThresholdMatches(t *testing.T) {
	want := &ThresholdRequest{SignatureThreshold: 2, RevocationThreshold: 3}
	assert.True(t, thresholdMatches(CryptoUnitThreshold{SignatureThreshold: 2, RevocationThreshold: 3}, want))
	assert.False(t, thresholdMatches(CryptoUnitThreshold{SignatureThreshold: 2, RevocationThreshold: 2}, want))
	assert.False(t, thresholdMatches(CryptoUnitThreshold{SignatureThreshold: 3, RevocationThreshold: 3}, want))
	// Not configured (0/0) never matches a real request.
	assert.False(t, thresholdMatches(CryptoUnitThreshold{}, want))
}
