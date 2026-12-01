package filecrypt

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex fixture: %v", err)
	}
	return b
}

// TestDeriveKeyVectors validates the hand-rolled PBKDF2 against vectors
// produced by Python's hashlib.pbkdf2_hmac (RFC 6070-style vectors).
func TestDeriveKeyVectors(t *testing.T) {
	cases := []struct {
		password   string
		salt       string
		iterations int
		wantHex    string
	}{
		{"password", "salt", 1, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"},
		{"password", "salt", 2, "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"},
		{"password", "salt", 4096, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"},
		{"", "", 1, "f7ce0b653d2d72a4108cf5abe912ffdd777616dbbb27a70e8204f3ae2d0f6fad"},
	}
	for _, c := range cases {
		got := deriveKey([]byte(c.password), []byte(c.salt), c.iterations, KeySize)
		if !bytes.Equal(got, mustHex(t, c.wantHex)) {
			t.Errorf("deriveKey(%q, %q, %d) = %x, want %s", c.password, c.salt, c.iterations, got, c.wantHex)
		}
	}
}

func roundTrip(t *testing.T, plain []byte) {
	t.Helper()
	var enc bytes.Buffer
	if err := Encrypt(&enc, bytes.NewReader(plain), []byte("correct horse battery staple")); err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	var dec bytes.Buffer
	if err := Decrypt(&dec, bytes.NewReader(enc.Bytes()), []byte("correct horse battery staple")); err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(dec.Bytes(), plain) {
		t.Fatalf("round-trip mismatch: got %d bytes, want %d", dec.Len(), len(plain))
	}
}

func TestRoundTripSizes(t *testing.T) {
	sizes := []int{0, 1, 100, 1024, ChunkSize - 1, ChunkSize, ChunkSize + 1, 3*ChunkSize + 123}
	for _, n := range sizes {
		plain := make([]byte, n)
		if _, err := rand.Read(plain); err != nil {
			t.Fatal(err)
		}
		t.Run("", func(t *testing.T) { roundTrip(t, plain) })
	}
}

func TestEncryptIsRandomized(t *testing.T) {
	plain := []byte("same plaintext every time")
	var a, b bytes.Buffer
	if err := Encrypt(&a, bytes.NewReader(plain), []byte("pw")); err != nil {
		t.Fatal(err)
	}
	if err := Encrypt(&b, bytes.NewReader(plain), []byte("pw")); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Error("two encryptions of the same input produced identical output (salt/nonce must be random)")
	}
}

func TestEncryptWithDeterministic(t *testing.T) {
	var salt [SaltSize]byte
	var nonce [NonceSize]byte
	for i := range salt {
		salt[i] = byte(i)
	}
	for i := range nonce {
		nonce[i] = byte(0xA0 + i)
	}
	plain := []byte("deterministic fixture")
	var a, b bytes.Buffer
	if err := encryptWith(&a, bytes.NewReader(plain), []byte("pw"), salt, nonce); err != nil {
		t.Fatal(err)
	}
	if err := encryptWith(&b, bytes.NewReader(plain), []byte("pw"), salt, nonce); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Error("encryptWith with fixed salt/nonce must be deterministic")
	}
	var dec bytes.Buffer
	if err := Decrypt(&dec, bytes.NewReader(a.Bytes()), []byte("pw")); err != nil {
		t.Fatalf("Decrypt of deterministic output: %v", err)
	}
	if !bytes.Equal(dec.Bytes(), plain) {
		t.Error("deterministic round-trip mismatch")
	}
}

func TestWrongPassphrase(t *testing.T) {
	var enc bytes.Buffer
	if err := Encrypt(&enc, strings.NewReader("secret"), []byte("right")); err != nil {
		t.Fatal(err)
	}
	var dec bytes.Buffer
	err := Decrypt(&dec, bytes.NewReader(enc.Bytes()), []byte("wrong"))
	if !errors.Is(err, ErrAuth) {
		t.Fatalf("Decrypt with wrong passphrase: got %v, want ErrAuth", err)
	}
}

func TestTamperedCiphertext(t *testing.T) {
	plain := make([]byte, 2*ChunkSize+50)
	if _, err := rand.Read(plain); err != nil {
		t.Fatal(err)
	}
	var enc bytes.Buffer
	if err := Encrypt(&enc, bytes.NewReader(plain), []byte("pw")); err != nil {
		t.Fatal(err)
	}
	// Flip a byte inside the second frame's ciphertext.
	tampered := append([]byte(nil), enc.Bytes()...)
	off := headerSize + 4 + ChunkSize + TagSize + 10 // inside frame 2 payload
	tampered[off] ^= 0xFF
	var dec bytes.Buffer
	err := Decrypt(&dec, bytes.NewReader(tampered), []byte("pw"))
	if !errors.Is(err, ErrAuth) {
		t.Fatalf("tampered ciphertext: got %v, want ErrAuth", err)
	}
}

func TestTamperedHeader(t *testing.T) {
	var enc bytes.Buffer
	if err := Encrypt(&enc, strings.NewReader("data"), []byte("pw")); err != nil {
		t.Fatal(err)
	}
	orig := enc.Bytes()

	badMagic := append([]byte(nil), orig...)
	badMagic[0] = 'X'
	if err := Decrypt(&bytes.Buffer{}, bytes.NewReader(badMagic), []byte("pw")); !errors.Is(err, ErrBadMagic) {
		t.Errorf("bad magic: got %v, want ErrBadMagic", err)
	}

	badVersion := append([]byte(nil), orig...)
	badVersion[4] = 0x99
	if err := Decrypt(&bytes.Buffer{}, bytes.NewReader(badVersion), []byte("pw")); !errors.Is(err, ErrUnsupportedVersion) {
		t.Errorf("bad version: got %v, want ErrUnsupportedVersion", err)
	}

	// Flipping a salt byte changes the derived key -> auth failure.
	badSalt := append([]byte(nil), orig...)
	badSalt[7] ^= 0x01
	if err := Decrypt(&bytes.Buffer{}, bytes.NewReader(badSalt), []byte("pw")); !errors.Is(err, ErrAuth) {
		t.Errorf("bad salt: got %v, want ErrAuth", err)
	}
}

func TestTruncated(t *testing.T) {
	plain := make([]byte, 2*ChunkSize+10)
	if _, err := rand.Read(plain); err != nil {
		t.Fatal(err)
	}
	var enc bytes.Buffer
	if err := Encrypt(&enc, bytes.NewReader(plain), []byte("pw")); err != nil {
		t.Fatal(err)
	}
	full := enc.Bytes()
	cuts := []int{
		10,                      // mid-header
		headerSize - 1,          // just before header ends
		headerSize + 2,          // mid first frame-length
		headerSize + 4 + 100,    // mid first frame
		len(full) - TagSize - 5, // mid final frame
		len(full) - 1,           // one byte short
	}
	for _, cut := range cuts {
		err := Decrypt(&bytes.Buffer{}, bytes.NewReader(full[:cut]), []byte("pw"))
		if !errors.Is(err, ErrTruncated) {
			t.Errorf("cut at %d bytes: got %v, want ErrTruncated", cut, err)
		}
	}
}

func TestTrailingData(t *testing.T) {
	var enc bytes.Buffer
	if err := Encrypt(&enc, strings.NewReader("hello"), []byte("pw")); err != nil {
		t.Fatal(err)
	}
	withTrailing := append(append([]byte(nil), enc.Bytes()...), 0x00)
	err := Decrypt(&bytes.Buffer{}, bytes.NewReader(withTrailing), []byte("pw"))
	if !errors.Is(err, ErrAuth) {
		t.Fatalf("trailing data: got %v, want ErrAuth (final flag mismatch)", err)
	}
}

func TestEmptyInput(t *testing.T) {
	roundTrip(t, nil)
	var enc bytes.Buffer
	if err := Encrypt(&enc, bytes.NewReader(nil), []byte("pw")); err != nil {
		t.Fatal(err)
	}
	if enc.Len() != headerSize+4+TagSize {
		t.Errorf("empty file should be header + one empty final frame, got %d bytes", enc.Len())
	}
}

func TestChunkBoundaryFrames(t *testing.T) {
	plain := make([]byte, ChunkSize)
	if _, err := rand.Read(plain); err != nil {
		t.Fatal(err)
	}
	var enc bytes.Buffer
	if err := Encrypt(&enc, bytes.NewReader(plain), []byte("pw")); err != nil {
		t.Fatal(err)
	}
	// Exactly one full chunk: one non-final frame plus one empty final frame.
	_, frames, total, err := Inspect(bytes.NewReader(enc.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if frames != 2 {
		t.Errorf("exactly ChunkSize bytes: got %d frames, want 2", frames)
	}
	if total != int64(enc.Len()) {
		t.Errorf("Inspect total %d != encrypted length %d", total, enc.Len())
	}
}

func TestInspect(t *testing.T) {
	plain := make([]byte, 3*ChunkSize+7)
	if _, err := rand.Read(plain); err != nil {
		t.Fatal(err)
	}
	var enc bytes.Buffer
	if err := Encrypt(&enc, bytes.NewReader(plain), []byte("pw")); err != nil {
		t.Fatal(err)
	}
	h, frames, total, err := Inspect(bytes.NewReader(enc.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if h.Version != Version {
		t.Errorf("header version %d, want %d", h.Version, Version)
	}
	if frames != 4 {
		t.Errorf("got %d frames, want 4", frames)
	}
	if total != int64(enc.Len()) {
		t.Errorf("total %d != encrypted length %d", total, enc.Len())
	}
	if _, _, _, err := Inspect(bytes.NewReader([]byte("garbage"))); !errors.Is(err, ErrTruncated) && !errors.Is(err, ErrBadMagic) {
		t.Errorf("Inspect of garbage: got %v, want ErrTruncated or ErrBadMagic", err)
	}
}

func TestDecryptNonFilecryptInput(t *testing.T) {
	err := Decrypt(&bytes.Buffer{}, strings.NewReader("this is not an encrypted file at all, just plain text"), []byte("pw"))
	if !errors.Is(err, ErrBadMagic) {
		t.Fatalf("plain text input: got %v, want ErrBadMagic", err)
	}
	err = Decrypt(&bytes.Buffer{}, bytes.NewReader(nil), []byte("pw"))
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("empty input: got %v, want ErrTruncated", err)
	}
}
