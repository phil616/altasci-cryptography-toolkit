package main

import (
	"bytes"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
)

// Public, deliberately insecure BIP-39 test mnemonic. Never use for real data.
var testMnemonic = strings.Repeat("abandon ", 23) + "art"

func TestKnownAnswer(t *testing.T) {
	seed, err := deriveSeed(testMnemonic, 101)
	if err != nil {
		t.Fatal(err)
	}
	// Independently calculated using PBKDF2, hardened BIP-32 and HMAC-SHA512.
	const want = "464627a1871cf19bb0b6ea15dcc54151e8d9bbaccae14f4c94b5c0d9c68e9994"
	if hex.EncodeToString(seed[:]) != want {
		t.Fatal("BIP-85 known-answer mismatch")
	}
	id, err := deriveIdentity(testMnemonic)
	if err != nil {
		t.Fatal(err)
	}
	const expected = "AGE-SECRET-KEY-PQ-1GERZ0GV8RNCEHV9KAG2AE32P285DNWAVETS57NY5KHQDN35WNX2Q8Y3UGD"
	if id.String() != expected {
		t.Fatal("age private key known-answer mismatch")
	}
	if !strings.HasPrefix(id.Recipient().String(), "age1pq1") {
		t.Fatal("not an age PQC recipient")
	}
	aes, err := deriveSeed(testMnemonic, 100)
	if err != nil || aes == seed {
		t.Fatal("AES/PQC path separation failed")
	}
}

func TestInvalidMnemonic(t *testing.T) {
	for _, bad := range []string{"", strings.Repeat("abandon ", 24), strings.Repeat("invalid ", 24)} {
		if _, err := deriveIdentity(bad); err == nil {
			t.Fatal("accepted invalid mnemonic")
		}
	}
}

func TestRecoveryAndEncryption(t *testing.T) {
	a, err := deriveIdentity(testMnemonic)
	if err != nil {
		t.Fatal(err)
	}
	b, err := deriveIdentity("  " + strings.ReplaceAll(testMnemonic, " ", "  ") + "  ")
	if err != nil {
		t.Fatal(err)
	}
	if a.String() != b.String() || a.Recipient().String() != b.Recipient().String() {
		t.Fatal("recovery mismatch")
	}
	var ciphertext bytes.Buffer
	w, err := age.Encrypt(&ciphertext, a.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("PQC recovery test")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(ciphertext.Bytes(), []byte("-> mlkem768x25519 ")) {
		t.Fatal("wrong age recipient type")
	}
	r, err := age.Decrypt(&ciphertext, b)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(r)
	if err != nil || string(plain) != "PQC recovery test" {
		t.Fatal("decryption mismatch")
	}
}

func TestOutput(t *testing.T) {
	id, err := deriveIdentity(testMnemonic)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "age-keys")
	if err := writeKeys(dir, id); err != nil {
		t.Fatal(err)
	}
	for name, expected := range map[string]string{
		"private.key": id.String(),
		"public.key": id.Recipient().String(),
	} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(got) != expected+"\n" {
			t.Fatal("output mismatch")
		}
	}
	if err := writeKeys(dir, id); err == nil {
		t.Fatal("overwrote existing output")
	}
}
