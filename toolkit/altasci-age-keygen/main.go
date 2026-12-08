package main

import (
	"crypto/hmac"
	"crypto/sha512"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"
	"github.com/btcsuite/btcd/btcutil/bech32"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	bip39 "github.com/tyler-smith/go-bip39"
	"golang.org/x/term"
)

const scheme = "AltasCI/age-pqc/bip85-standard-v1/index-101"
const outputDir = "age-keys"
const hardened = uint32(1 << 31)

// deriveSeed implements BIP-85 HEX: hardened BIP-32 path, then HMAC-SHA512
// with key "bip-entropy-from-k", truncated to 32 bytes. Index 100 is
// reserved for the existing AES root; this scheme always uses index 101.
func deriveSeed(mnemonic string, index uint32) ([32]byte, error) {
	var result [32]byte
	words := strings.Fields(mnemonic)
	if len(words) != 24 {
		return result, errors.New("expected exactly 24 English BIP-39 words")
	}
	for _, word := range words {
		for _, r := range word {
			if r < 'a' || r > 'z' {
				return result, errors.New("expected lowercase English BIP-39 words")
			}
		}
	}
	mnemonic = strings.Join(words, " ")
	if !bip39.IsMnemonicValid(mnemonic) {
		return result, errors.New("invalid BIP-39 mnemonic or checksum")
	}
	if index >= hardened {
		return result, errors.New("invalid derivation index")
	}
	seed := bip39.NewSeed(mnemonic, "")
	defer clear(seed)
	key, err := hdkeychain.NewMaster(seed, &chaincfg.MainNetParams)
	if err != nil {
		return result, errors.New("BIP-32 master derivation failed")
	}
	defer key.Zero()
	for _, i := range []uint32{83696968, 128169, 32, index} {
		child, err := key.Derive(i + hardened)
		if err != nil {
			return result, errors.New("BIP-32 child derivation failed; do not change the path")
		}
		defer child.Zero()
		key = child
	}
	priv, err := key.ECPrivKey()
	if err != nil {
		return result, errors.New("BIP-32 private key extraction failed")
	}
	defer priv.Zero()
	raw := priv.Serialize()
	defer clear(raw)
	mac := hmac.New(sha512.New, []byte("bip-entropy-from-k"))
	_, _ = mac.Write(raw)
	digest := mac.Sum(nil)
	defer clear(digest)
	copy(result[:], digest[:32])
	return result, nil
}

func deriveIdentity(mnemonic string) (*age.HybridIdentity, error) {
	seed, err := deriveSeed(mnemonic, 101)
	if err != nil {
		return nil, err
	}
	defer clear(seed[:])
	data, err := bech32.ConvertBits(seed[:], 8, 5, true)
	if err != nil {
		return nil, errors.New("Bech32 conversion failed")
	}
	defer clear(data)
	encoded, err := bech32.Encode("age-secret-key-pq-", data)
	if err != nil {
		return nil, errors.New("Bech32 encoding failed")
	}
	identity, err := age.ParseHybridIdentity(strings.ToUpper(encoded))
	if err != nil {
		return nil, errors.New("official age library rejected derived identity")
	}
	return identity, nil
}

// Files are written only inside a newly created private directory; no
// existing directory or file is overwritten. The caller must trust its parent.
func writeKeys(dir string, identity *age.HybridIdentity) error {
	if err := makePrivateDir(dir); err != nil {
		return fmt.Errorf("cannot create new private output directory: %w", err)
	}
	success := false
	defer func() {
		if !success {
			_ = os.Remove(filepath.Join(dir, "private.key"))
			_ = os.Remove(filepath.Join(dir, "public.key"))
			_ = os.Remove(dir)
		}
	}()
	write := func(name, value string) error {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, err = f.WriteString(value + "\n")
		if err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err != nil {
			return err
		}
		return closeErr
	}
	if err := write("private.key", identity.String()); err != nil {
		return err
	}
	if err := write("public.key", identity.Recipient().String()); err != nil {
		return err
	}
	success = true
	return nil
}

func run() error {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println(scheme)
		return nil
	}
	if len(os.Args) != 1 {
		return errors.New("usage: altasci-age-keygen [--version]; never pass a mnemonic as an argument")
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return errors.New("interactive terminal required; redirected input is not accepted")
	}
	if _, err := os.Lstat(outputDir); err == nil {
		return errors.New("age-keys already exists; use a fresh trusted working directory")
	} else if !os.IsNotExist(err) {
		return errors.New("cannot inspect output directory")
	}
	fmt.Fprintln(os.Stderr, "AltasCI Age PQC Key Generator")
	fmt.Fprint(os.Stderr, "Enter 24 English BIP-39 words (hidden): ")
	input, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	defer clear(input)
	if err != nil || len(input) > 4096 {
		return errors.New("failed to read mnemonic")
	}
	identity, err := deriveIdentity(string(input))
	if err != nil {
		return err
	}
	clear(input)
	if err := writeKeys(outputDir, identity); err != nil {
		return err
	}
	fmt.Println("ML-KEM-768 + X25519 keys created:")
	fmt.Println(filepath.Join(outputDir, "private.key"))
	fmt.Println(filepath.Join(outputDir, "public.key"))
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}
