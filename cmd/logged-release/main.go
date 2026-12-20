// Command logged-release makes and checks collector release signatures.
//
//	logged-release keygen -out release.key        # once; keep release.key offline / in CI secrets
//	logged-release pubkey -key release.key        # base64 public key for -ldflags
//	logged-release sign -key release.key -version 1.4.0 -arch amd64 logged-collector-linux-amd64
//	logged-release verify -pubkey <base64> logged-collector-linux-amd64
//
// The key may also come from the LOGGED_RELEASE_KEY environment variable
// (the base64 seed itself) instead of -key.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"os"

	"github.com/bhd-cap/logged/internal/release"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "pubkey":
		err = pubkey(os.Args[2:])
	case "sign":
		err = sign(os.Args[2:])
	case "verify":
		err = verify(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "logged-release:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: logged-release keygen -out FILE | pubkey -key FILE | sign -key FILE -version V -arch A BINARY... | verify [-pubkey B64] BINARY...")
	os.Exit(2)
}

func loadKey(path string) (ed25519.PrivateKey, error) {
	if path == "" {
		if v := os.Getenv("LOGGED_RELEASE_KEY"); v != "" {
			return release.ParsePrivateKey([]byte(v))
		}
		return nil, fmt.Errorf("-key or LOGGED_RELEASE_KEY is required")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return release.ParsePrivateKey(b)
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "", "write the private key here (mode 0600)")
	_ = fs.Parse(args)
	if *out == "" {
		return fmt.Errorf("-out is required")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(f, base64.StdEncoding.EncodeToString(priv.Seed())); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "private key written to %s (key id %s). Keep it off the headend.\n", *out, release.KeyID(pub))
	fmt.Println(release.EncodePublicKey(pub))
	return nil
}

func pubkey(args []string) error {
	fs := flag.NewFlagSet("pubkey", flag.ExitOnError)
	key := fs.String("key", "", "private key file")
	_ = fs.Parse(args)
	priv, err := loadKey(*key)
	if err != nil {
		return err
	}
	fmt.Println(release.EncodePublicKey(priv.Public().(ed25519.PublicKey)))
	return nil
}

func sign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	key := fs.String("key", "", "private key file")
	version := fs.String("version", "", "release version (as the binary reports it)")
	arch := fs.String("arch", "", "amd64, arm64 or arm")
	_ = fs.Parse(args)
	if fs.NArg() == 0 || *version == "" || *arch == "" {
		return fmt.Errorf("sign needs -version, -arch and a binary")
	}
	priv, err := loadKey(*key)
	if err != nil {
		return err
	}
	for _, p := range fs.Args() {
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sig, err := release.Sign(priv, *version, *arch, b)
		if err != nil {
			return err
		}
		if err := os.WriteFile(p+".sig", sig, 0o644); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "signed %s (%s, %s)\n", p, *version, *arch)
	}
	return nil
}

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	pub := fs.String("pubkey", release.PublicKeys, "trusted public keys (comma-separated base64); default: compiled in")
	_ = fs.Parse(args)
	keys, err := release.ParsePublicKeys(*pub)
	if err != nil {
		return err
	}
	for _, p := range fs.Args() {
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sig, err := os.ReadFile(p + ".sig")
		if err != nil {
			return err
		}
		m, err := release.Verify(keys, sig)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		h := sha256.Sum256(b)
		if err := release.Check(keys, sig, m.Version, m.Arch, hex.EncodeToString(h[:])); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		fmt.Printf("%s: OK (version %s, arch %s)\n", p, m.Version, m.Arch)
	}
	return nil
}
