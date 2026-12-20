package auth

import (
	"testing"
	"time"
)

func TestTOTPRFC6238(t *testing.T) {
	// RFC 6238 test vector (SHA-1, secret "12345678901234567890"), last 6 digits
	secret := b32.EncodeToString([]byte("12345678901234567890"))
	for ts, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 2000000000: "279037"} {
		if got := TOTPCode(secret, time.Unix(ts, 0)); got != want {
			t.Errorf("t=%d: %s want %s", ts, got, want)
		}
	}
}

func TestVerifyTOTPWindowAndReplay(t *testing.T) {
	s := NewTOTPSecret()
	now := time.Now()
	ok, step := VerifyTOTP(s, TOTPCode(s, now), now, 0)
	if !ok {
		t.Fatal("current code rejected")
	}
	if ok, _ := VerifyTOTP(s, TOTPCode(s, now), now, step); ok {
		t.Fatal("replayed code accepted")
	}
	if ok, _ := VerifyTOTP(s, TOTPCode(s, now.Add(-30*time.Second)), now, 0); !ok {
		t.Fatal("previous step should be accepted (clock drift)")
	}
	if ok, _ := VerifyTOTP(s, TOTPCode(s, now.Add(-90*time.Second)), now, 0); ok {
		t.Fatal("old code accepted")
	}
	if ok, _ := VerifyTOTP(s, "12345", now, 0); ok {
		t.Fatal("short code accepted")
	}
}
