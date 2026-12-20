// Package release signs and verifies collector builds.
//
// Every collector binary the headend hands out has a signature file next to it
// (logged-collector-linux-<arch>.sig). The signature is an ed25519 signature,
// made with a release key that never leaves the build machine, over a small
// manifest naming the version, the architecture and the binary's SHA-256. The
// matching public key is compiled into the collector and the server:
//
//	go build -ldflags "-X github.com/bhd-cap/logged/internal/release.PublicKeys=<base64>" ...
//
// A collector only installs a binary whose manifest verifies against a
// compiled-in key and whose version, architecture and hash match what it was
// offered and what it downloaded. A checksum served by the same headend is not
// trusted on its own: whoever controls the headend could change both.
package release

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// PublicKeys is a comma-separated list of base64 ed25519 public keys trusted to
// sign releases, set at build time with -ldflags -X. More than one key allows
// rotation: build with old and new keys, move signing to the new key, then drop
// the old one. Empty means self-update is off.
var PublicKeys = ""

// header starts every signature file and the signed message.
const header = "logged-collector-signature-v1"

// versionRe limits versions to path- and header-safe strings (git describe output, semver).
var versionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)

// ValidVersion reports whether v can be used as a release version.
func ValidVersion(v string) bool { return versionRe.MatchString(v) }

// Arches are the collector builds the headend ships.
var Arches = []string{"amd64", "arm64", "arm"}

// ValidArch reports whether a is a shipped architecture.
func ValidArch(a string) bool {
	for _, x := range Arches {
		if x == a {
			return true
		}
	}
	return false
}

// BinaryName is the file name of a collector build.
func BinaryName(arch string) string { return "logged-collector-linux-" + arch }

// Manifest is what a signature vouches for.
type Manifest struct {
	Version string
	Arch    string
	SHA256  string // lowercase hex
}

func (m Manifest) message() []byte {
	return []byte(fmt.Sprintf("%s\nversion: %s\narch: %s\nsha256: %s\n", header, m.Version, m.Arch, m.SHA256))
}

func (m Manifest) validate() error {
	if !ValidVersion(m.Version) {
		return fmt.Errorf("invalid version %q", m.Version)
	}
	if !ValidArch(m.Arch) {
		return fmt.Errorf("invalid arch %q", m.Arch)
	}
	if b, err := hex.DecodeString(m.SHA256); err != nil || len(b) != sha256.Size || strings.ToLower(m.SHA256) != m.SHA256 {
		return errors.New("invalid sha256")
	}
	return nil
}

// KeyID is a short fingerprint of a public key (shown in logs and the dashboard).
func KeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:6])
}

// Sign returns the contents of a signature file for binary.
func Sign(priv ed25519.PrivateKey, version, arch string, binary []byte) ([]byte, error) {
	h := sha256.Sum256(binary)
	m := Manifest{Version: version, Arch: arch, SHA256: hex.EncodeToString(h[:])}
	if err := m.validate(); err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, m.message())
	pub := priv.Public().(ed25519.PublicKey)
	var b bytes.Buffer
	b.Write(m.message())
	fmt.Fprintf(&b, "key: %s\nsignature: %s\n", KeyID(pub), base64.StdEncoding.EncodeToString(sig))
	return b.Bytes(), nil
}

// Parse reads a signature file without checking the signature.
func Parse(sigFile []byte) (Manifest, []byte, error) {
	if len(sigFile) > 4096 {
		return Manifest{}, nil, errors.New("signature file too large")
	}
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(sigFile), "\r\n", "\n")), "\n")
	if len(lines) == 0 || lines[0] != header {
		return Manifest{}, nil, errors.New("not a logged-collector signature file")
	}
	kv := map[string]string{}
	for _, l := range lines[1:] {
		k, v, ok := strings.Cut(l, ": ")
		if !ok {
			return Manifest{}, nil, fmt.Errorf("malformed line %q", l)
		}
		if _, dup := kv[k]; dup {
			return Manifest{}, nil, fmt.Errorf("duplicate %q", k)
		}
		kv[k] = v
	}
	m := Manifest{Version: kv["version"], Arch: kv["arch"], SHA256: kv["sha256"]}
	if err := m.validate(); err != nil {
		return Manifest{}, nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(kv["signature"])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return Manifest{}, nil, errors.New("invalid signature encoding")
	}
	return m, sig, nil
}

// Verify checks a signature file against trusted keys and returns its manifest.
// The caller must still compare the manifest's version, arch and hash with what
// it expects (see Check).
func Verify(keys []ed25519.PublicKey, sigFile []byte) (Manifest, error) {
	if len(keys) == 0 {
		return Manifest{}, errors.New("no release key is compiled into this build")
	}
	m, sig, err := Parse(sigFile)
	if err != nil {
		return Manifest{}, err
	}
	for _, k := range keys {
		if ed25519.Verify(k, m.message(), sig) {
			return m, nil
		}
	}
	return Manifest{}, errors.New("signature does not verify against any trusted release key")
}

// Check verifies sigFile and that it vouches for exactly this version, arch and
// binary hash (hex SHA-256 of the downloaded bytes).
func Check(keys []ed25519.PublicKey, sigFile []byte, version, arch, sha256Hex string) error {
	m, err := Verify(keys, sigFile)
	if err != nil {
		return err
	}
	switch {
	case m.Version != version:
		return fmt.Errorf("signature is for version %q, not %q", m.Version, version)
	case m.Arch != arch:
		return fmt.Errorf("signature is for arch %q, not %q", m.Arch, arch)
	case m.SHA256 != strings.ToLower(sha256Hex):
		return errors.New("binary does not match the signed SHA-256")
	}
	return nil
}

// ParsePublicKeys decodes a comma-separated list of base64 public keys.
func ParsePublicKeys(s string) ([]ed25519.PublicKey, error) {
	var out []ed25519.PublicKey
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(p)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid release public key %q", p)
		}
		out = append(out, ed25519.PublicKey(b))
	}
	return out, nil
}

// TrustedKeys returns the compiled-in release keys (nil if none or malformed).
func TrustedKeys() []ed25519.PublicKey {
	k, err := ParsePublicKeys(PublicKeys)
	if err != nil {
		return nil
	}
	return k
}

// ParsePrivateKey decodes a key file: the base64 32-byte seed written by
// `logged-release keygen` (surrounding whitespace ignored).
func ParsePrivateKey(b []byte) (ed25519.PrivateKey, error) {
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("release key must be a base64 ed25519 seed (from logged-release keygen)")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// EncodePublicKey returns the base64 form used in PublicKeys.
func EncodePublicKey(pub ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(pub) }
