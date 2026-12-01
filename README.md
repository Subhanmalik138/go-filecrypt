# FileCrypt — Passphrase-Based File Encryption CLI

Encrypt any file with a passphrase. Zero dependencies, standard library only.

```sh
filecrypt encrypt --in report.pdf --out report.pdf.fc
filecrypt decrypt --in report.pdf.fc --out report.pdf
filecrypt info    --in report.pdf.fc
```

## The problem

Sharing a sensitive file — a backup, a tax return, a private key — usually
means trusting the channel it travels through. FileCrypt turns that file
into an opaque blob that is useless without the passphrase, using
authenticated encryption so tampering is detected instead of silently
producing garbage.

## How it works

- **Cipher:** AES-256-GCM. Every chunk carries a 16-byte authentication
  tag, so a flipped bit, a wrong passphrase, or a reordered chunk all
  fail loudly instead of decrypting to corrupted data.
- **Key derivation:** PBKDF2-HMAC-SHA256, 200,000 iterations, 16-byte
  random salt. The KDF is implemented by hand in `internal/filecrypt`
  (no external dependencies) and validated against RFC 6070 test vectors.
- **Streaming:** plaintext is processed in 64 KiB chunks, so a 10 GB file
  never needs more than a few hundred kilobytes of memory. Each chunk is
  sealed with its own nonce (base nonce + chunk counter) and
  authenticated data that binds the chunk index and a final-chunk flag —
  truncating, extending, or shuffling the file is detected on decrypt.
- **File format** (all integers big-endian):

  ```
  header: "FC01" | version 0x01 | salt (16 B) | base nonce (12 B)
  frames: [uint32 length][ciphertext + 16-byte GCM tag]  (repeated)
  ```

## Design decisions

1. **Chunked AEAD instead of one big GCM seal.** A single GCM seal over
   the whole file would need the entire file in memory and gives an
   attacker nothing to chew on, but streaming keeps memory flat and
   lets decryption fail fast on the first bad chunk.
2. **Per-chunk nonce + AAD, not a single nonce.** Reusing a GCM nonce
   across chunks would be catastrophic; deriving the nonce from the
   counter and binding the index in the AAD makes each chunk's
   authentication independent of the others.
3. **PBKDF2, hand-rolled.** Argon2 and scrypt live in `golang.org/x/crypto`;
   this project stays zero-dependency. PBKDF2-HMAC-SHA256 is simple
   enough to implement correctly in ~25 lines and is verified against
   known vectors.
4. **No partial output on failure.** A failed decrypt deletes the output
   file, so a half-decrypted file can never be mistaken for the real one.
   Exit code `2` specifically means authentication/integrity failure,
   so scripts and CI can distinguish it from a usage error.

## Usage

```sh
# Encrypt (prompts twice; input is not echoed)
filecrypt encrypt --in notes.txt --out notes.txt.fc

# Decrypt
filecrypt decrypt --in notes.txt.fc --out notes.txt

# Inspect a file without decrypting it
filecrypt info --in notes.txt.fc
# format:      FC01 v1
# kdf:         PBKDF2-HMAC-SHA256, 200000 iterations
# cipher:      AES-256-GCM, 65536-byte chunks
# salt:        ...
# nonce:       ...
# frames:      3
# total size:  197237 bytes
```

Passphrase sources, in order: `--passphrase`, the
`FILECRYPT_PASSPHRASE` environment variable, `--passphrase-file`, or an
interactive prompt. Prefer the prompt or the environment variable — a
`--passphrase` value shows up in the process list.

```sh
FILECRYPT_PASSPHRASE='correct horse battery staple' \
  filecrypt encrypt --in notes.txt --out notes.txt.fc
```

Refusing to overwrite an existing output file is the default; pass
`--force` to allow it.

## Security notes

- This is a personal-use tool, not an audited cryptographic product.
  The KDF iteration count (200,000) is a reasonable default, not a
  guarantee against a weak passphrase — use a long, random one.
- The passphrase is held in memory only for the duration of the run.
- FileCrypt encrypts file *contents* only: filenames, sizes, and
  modification times are not hidden.

## Run the tests

```sh
go test ./...
go vet ./...
```

## Tech stack

- Go 1.23, standard library only — no third-party dependencies.
