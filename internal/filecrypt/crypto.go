// Package filecrypt implements passphrase-based file encryption using
// AES-256-GCM over a chunked, streaming framing.
//
// File format (all integers big-endian):
//
//	header:  magic "FC01" (4 bytes) | version 0x01 (1 byte)
//	         | salt (16 bytes) | base nonce (12 bytes)
//	frames:  repeated [uint32 ciphertext length][ciphertext]
//	         where ciphertext = GCM seal of one plaintext chunk plus a
//	         16-byte authentication tag.
//
// The key is derived from the passphrase with PBKDF2-HMAC-SHA256
// (200,000 iterations, 16-byte random salt). Plaintext is processed in
// 64 KiB chunks so files of any size can be encrypted without loading
// them into memory. Each chunk is sealed with its own nonce (the base
// nonce with its last four bytes replaced by the chunk counter) and
// authenticated data that binds the chunk index and a final-chunk flag,
// so reordering, dropping, duplicating, or truncating chunks is detected
// on decrypt.
package filecrypt

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
)

// Format constants.
const (
	Magic      = "FC01"
	Version    = 0x01
	SaltSize   = 16
	NonceSize  = 12
	ChunkSize  = 64 * 1024 // plaintext bytes per frame
	TagSize    = 16        // GCM authentication tag
	Iterations = 200_000   // PBKDF2 iterations
	KeySize    = 32        // AES-256

	headerSize  = 4 + 1 + SaltSize + NonceSize
	maxFrameLen = ChunkSize + TagSize
)

var (
	// ErrBadMagic is returned when the input does not start with Magic.
	ErrBadMagic = errors.New("filecrypt: not a filecrypt file (bad magic)")
	// ErrUnsupportedVersion is returned for a header version we cannot read.
	ErrUnsupportedVersion = errors.New("filecrypt: unsupported format version")
	// ErrAuth is returned when authentication fails: wrong passphrase,
	// tampered ciphertext, or a reordered/duplicated chunk.
	ErrAuth = errors.New("filecrypt: authentication failed (wrong passphrase or tampered data)")
	// ErrTruncated is returned when the file ends before the final chunk.
	ErrTruncated = errors.New("filecrypt: truncated file (final chunk missing)")
	// ErrTrailingData is returned when data follows the final chunk.
	ErrTrailingData = errors.New("filecrypt: trailing data after final chunk")
)

// Header is the parsed 33-byte prefix of an encrypted file.
type Header struct {
	Version byte
	Salt    [SaltSize]byte
	Nonce   [NonceSize]byte
}

// deriveKey implements PBKDF2-HMAC-SHA256. It is written by hand so the
// package has zero external dependencies; it is validated against the
// RFC 6070 test vectors in crypto_test.go.
func deriveKey(passphrase, salt []byte, iterations, keyLen int) []byte {
	prf := hmac.New(sha256.New, passphrase)
	hashLen := prf.Size()
	blocks := (keyLen + hashLen - 1) / hashLen
	out := make([]byte, 0, blocks*hashLen)
	for block := 1; block <= blocks; block++ {
		out = append(out, pbkdf2Block(prf, salt, iterations, block)...)
	}
	return out[:keyLen]
}

func pbkdf2Block(prf hash.Hash, salt []byte, iterations, block int) []byte {
	prf.Reset()
	prf.Write(salt)
	var ctr [4]byte
	binary.BigEndian.PutUint32(ctr[:], uint32(block))
	prf.Write(ctr[:])
	u := prf.Sum(nil)

	t := make([]byte, len(u))
	copy(t, u)
	for i := 1; i < iterations; i++ {
		prf.Reset()
		prf.Write(u)
		u = prf.Sum(nil)
		for j := range t {
			t[j] ^= u[j]
		}
	}
	return t
}

// chunkNonce returns the per-chunk GCM nonce: the base nonce with its
// last four bytes replaced by the chunk counter (big-endian).
func chunkNonce(base [NonceSize]byte, counter uint32) []byte {
	nonce := make([]byte, NonceSize)
	copy(nonce, base[:])
	binary.BigEndian.PutUint32(nonce[NonceSize-4:], counter)
	return nonce
}

// chunkAAD binds a chunk to its position and marks the final chunk, so a
// truncated, reordered, or extended file fails authentication.
func chunkAAD(index uint32, final bool) []byte {
	aad := make([]byte, 0, len(Magic)+9)
	aad = append(aad, Magic...)
	var idx [8]byte
	binary.BigEndian.PutUint64(idx[:], uint64(index))
	aad = append(aad, idx[:]...)
	if final {
		aad = append(aad, 1)
	} else {
		aad = append(aad, 0)
	}
	return aad
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("filecrypt: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("filecrypt: %w", err)
	}
	return gcm, nil
}

// Encrypt reads plaintext from src, derives a key from passphrase, and
// writes a framed ciphertext stream to dst.
func Encrypt(dst io.Writer, src io.Reader, passphrase []byte) error {
	var salt [SaltSize]byte
	var nonce [NonceSize]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return fmt.Errorf("filecrypt: random salt: %w", err)
	}
	if _, err := rand.Read(nonce[:]); err != nil {
		return fmt.Errorf("filecrypt: random nonce: %w", err)
	}
	return encryptWith(dst, src, passphrase, salt, nonce)
}

// encryptWith is Encrypt with caller-supplied salt/nonce, so tests can
// produce deterministic output.
func encryptWith(dst io.Writer, src io.Reader, passphrase []byte, salt [SaltSize]byte, nonce [NonceSize]byte) error {
	key := deriveKey(passphrase, salt[:], Iterations, KeySize)
	gcm, err := newGCM(key)
	if err != nil {
		return err
	}

	header := make([]byte, 0, headerSize)
	header = append(header, Magic...)
	header = append(header, Version)
	header = append(header, salt[:]...)
	header = append(header, nonce[:]...)
	if _, err := dst.Write(header); err != nil {
		return fmt.Errorf("filecrypt: write header: %w", err)
	}

	buf := make([]byte, ChunkSize)
	var index uint32
	for {
		n, readErr := io.ReadFull(src, buf)
		if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
			return fmt.Errorf("filecrypt: read plaintext: %w", readErr)
		}
		final := readErr == io.EOF || readErr == io.ErrUnexpectedEOF
		sealed := gcm.Seal(nil, chunkNonce(nonce, index), buf[:n], chunkAAD(index, final))
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(sealed)))
		if _, err := dst.Write(lenBuf[:]); err != nil {
			return fmt.Errorf("filecrypt: write frame length: %w", err)
		}
		if _, err := dst.Write(sealed); err != nil {
			return fmt.Errorf("filecrypt: write frame: %w", err)
		}
		index++
		if final {
			return nil
		}
	}
}

// ReadHeader parses and validates the header at the start of r. The
// returned reader is positioned just past the header.
func ReadHeader(r io.Reader) (*Header, error) {
	raw := make([]byte, headerSize)
	if _, err := io.ReadFull(r, raw); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil, fmt.Errorf("filecrypt: %w: header too short", ErrTruncated)
		}
		return nil, fmt.Errorf("filecrypt: read header: %w", err)
	}
	if string(raw[:4]) != Magic {
		return nil, ErrBadMagic
	}
	if raw[4] != Version {
		return nil, fmt.Errorf("%w: got %d", ErrUnsupportedVersion, raw[4])
	}
	h := &Header{Version: raw[4]}
	copy(h.Salt[:], raw[5:5+SaltSize])
	copy(h.Nonce[:], raw[5+SaltSize:])
	return h, nil
}

// Decrypt reads a framed ciphertext stream from src, verifies every
// chunk, and writes the recovered plaintext to dst. A file is accepted
// only if it ends exactly after the final chunk: anything missing or
// extra is an error.
func Decrypt(dst io.Writer, src io.Reader, passphrase []byte) error {
	br := bufio.NewReader(src)
	h, err := ReadHeader(br)
	if err != nil {
		return err
	}
	key := deriveKey(passphrase, h.Salt[:], Iterations, KeySize)
	gcm, err := newGCM(key)
	if err != nil {
		return err
	}

	var index uint32
	for {
		var lenBuf [4]byte
		_, err := io.ReadFull(br, lenBuf[:])
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			// The stream ended before any frame: the final chunk never
			// arrived (the loop only reaches here after a non-final
			// frame, or before the first frame).
			return ErrTruncated
		}
		if err != nil {
			return fmt.Errorf("filecrypt: read frame length: %w", err)
		}
		frameLen := binary.BigEndian.Uint32(lenBuf[:])
		if frameLen == 0 || frameLen > maxFrameLen {
			return fmt.Errorf("filecrypt: corrupt frame length %d", frameLen)
		}
		sealed := make([]byte, frameLen)
		if _, err := io.ReadFull(br, sealed); err != nil {
			return fmt.Errorf("filecrypt: %w: frame %d incomplete", ErrTruncated, index)
		}

		// Peek ahead: this frame is final exactly when nothing follows.
		_, peekErr := br.Peek(1)
		final := peekErr == io.EOF
		if peekErr != nil && peekErr != io.EOF {
			return fmt.Errorf("filecrypt: read frame: %w", peekErr)
		}

		plain, err := gcm.Open(nil, chunkNonce(h.Nonce, index), sealed, chunkAAD(index, final))
		if err != nil {
			return ErrAuth
		}
		if _, err := dst.Write(plain); err != nil {
			return fmt.Errorf("filecrypt: write plaintext: %w", err)
		}
		index++
		if final {
			return nil
		}
	}
}

// Inspect reads only the header and frame lengths of src (no decryption)
// and reports how many frames the file contains and its total size.
func Inspect(src io.Reader) (*Header, int, int64, error) {
	br := bufio.NewReader(src)
	h, err := ReadHeader(br)
	if err != nil {
		return nil, 0, 0, err
	}
	frames := 0
	var total int64 = headerSize
	for {
		var lenBuf [4]byte
		_, err := io.ReadFull(br, lenBuf[:])
		if err == io.EOF {
			if frames == 0 {
				return nil, 0, 0, ErrTruncated
			}
			return h, frames, total, nil
		}
		if err == io.ErrUnexpectedEOF {
			return nil, 0, 0, fmt.Errorf("filecrypt: %w: frame %d length incomplete", ErrTruncated, frames)
		}
		if err != nil {
			return nil, 0, 0, fmt.Errorf("filecrypt: read frame length: %w", err)
		}
		frameLen := binary.BigEndian.Uint32(lenBuf[:])
		if frameLen == 0 || frameLen > maxFrameLen {
			return nil, 0, 0, fmt.Errorf("filecrypt: corrupt frame length %d", frameLen)
		}
		if _, err := io.CopyN(io.Discard, br, int64(frameLen)); err != nil {
			return nil, 0, 0, fmt.Errorf("filecrypt: %w: frame %d incomplete", ErrTruncated, frames)
		}
		frames++
		total += 4 + int64(frameLen)
	}
}
