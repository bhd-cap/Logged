package release

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func shaHex(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func TestSignAndCheck(t *testing.T) {
	priv := key(t)
	pub := priv.Public().(ed25519.PublicKey)
	bin := []byte("collector build B")
	sig, err := Sign(priv, "1.2.0", "amd64", bin)
	if err != nil {
		t.Fatal(err)
	}
	keys := []ed25519.PublicKey{pub}
	if err := Check(keys, sig, "1.2.0", "amd64", shaHex(bin)); err != nil {
		t.Fatalf("valid signature refused: %v", err)
	}

	other := key(t).Public().(ed25519.PublicKey)
	tampered := strings.Replace(string(sig), "version: 1.2.0", "version: 1.3.0", 1)
	cases := map[string]error{
		"no keys compiled in": Check(nil, sig, "1.2.0", "amd64", shaHex(bin)),
		"wrong key":           Check([]ed25519.PublicKey{other}, sig, "1.2.0", "amd64", shaHex(bin)),
		"other binary":        Check(keys, sig, "1.2.0", "amd64", shaHex([]byte("evil"))),
		"other version":       Check(keys, sig, "1.3.0", "amd64", shaHex(bin)),
		"other arch":          Check(keys, sig, "1.2.0", "arm64", shaHex(bin)),
		"tampered manifest":   Check(keys, []byte(tampered), "1.3.0", "amd64", shaHex(bin)),
		"sha256 file only":    Check(keys, []byte(shaHex(bin)+"  logged-collector-linux-amd64\n"), "1.2.0", "amd64", shaHex(bin)),
		"empty":               Check(keys, nil, "1.2.0", "amd64", shaHex(bin)),
	}
	for name, err := range cases {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a second trusted key (rotation) still accepts the old signature
	if err := Check([]ed25519.PublicKey{other, pub}, sig, "1.2.0", "amd64", shaHex(bin)); err != nil {
		t.Errorf("rotation: %v", err)
	}
}

func TestKeysRoundTrip(t *testing.T) {
	priv := key(t)
	pub := priv.Public().(ed25519.PublicKey)
	keys, err := ParsePublicKeys(" " + EncodePublicKey(pub) + ", ")
	if err != nil || len(keys) != 1 || !keys[0].Equal(pub) {
		t.Fatalf("ParsePublicKeys: %v %v", keys, err)
	}
	if _, err := ParsePublicKeys("bm90IGEga2V5"); err == nil {
		t.Error("short key accepted")
	}
	if ValidVersion("../x") || ValidVersion("") || !ValidVersion("v1.4.0-3-gabc123-dirty") {
		t.Error("ValidVersion")
	}
}
