// Command filecrypt encrypts and decrypts files with a passphrase.
//
// Usage:
//
//	filecrypt encrypt --in plain.txt --out plain.txt.fc [--force]
//	filecrypt decrypt --in plain.txt.fc --out plain.txt [--force]
//	filecrypt info --in plain.txt.fc
//
// The passphrase is taken from --passphrase, the FILECRYPT_PASSPHRASE
// environment variable, --passphrase-file, or an interactive prompt
// (in that order). Passing a passphrase on the command line exposes it
// in the process list; prefer the prompt or the environment variable.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Subhanmalik138/go-filecrypt/internal/filecrypt"
)

const usageText = `filecrypt — passphrase-based file encryption (AES-256-GCM, chunked AEAD)

Usage:
  filecrypt encrypt --in FILE --out FILE [--force]
  filecrypt decrypt --in FILE --out FILE [--force]
  filecrypt info --in FILE

Passphrase sources, in order: --passphrase, FILECRYPT_PASSPHRASE,
--passphrase-file, interactive prompt. Prefer the prompt or the
environment variable: a --passphrase value is visible in the process list.

Exit codes: 0 success, 1 usage or I/O error, 2 authentication/integrity failure.
`

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usageText)
		return 1
	}
	switch args[0] {
	case "encrypt":
		return cmdEncrypt(args[1:])
	case "decrypt":
		return cmdDecrypt(args[1:])
	case "info":
		return cmdInfo(args[1:])
	case "-h", "--help", "help":
		fmt.Print(usageText)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "filecrypt: unknown command %q\n\n%s", args[0], usageText)
		return 1
	}
}

type passphraseOptions struct {
	value    string
	file     string
	fromFlag bool
}

// resolvePassphrase returns the passphrase from the configured sources.
// When nothing is configured it prompts interactively; encrypt asks
// twice so a typo does not lock the user out of their own file.
func resolvePassphrase(opts passphraseOptions, confirm bool) ([]byte, error) {
	switch {
	case opts.fromFlag:
		if opts.value == "" {
			return nil, errors.New("empty passphrase")
		}
		return []byte(opts.value), nil
	case os.Getenv("FILECRYPT_PASSPHRASE") != "":
		return []byte(os.Getenv("FILECRYPT_PASSPHRASE")), nil
	case opts.file != "":
		raw, err := os.ReadFile(opts.file)
		if err != nil {
			return nil, fmt.Errorf("read passphrase file: %w", err)
		}
		// Strip one trailing newline, as editors and `echo` add one.
		for len(raw) > 0 && (raw[len(raw)-1] == '\n' || raw[len(raw)-1] == '\r') {
			raw = raw[:len(raw)-1]
		}
		if len(raw) == 0 {
			return nil, errors.New("passphrase file is empty")
		}
		return raw, nil
	default:
		first, err := readPassword("Passphrase: ")
		if err != nil {
			return nil, err
		}
		if first == "" {
			return nil, errors.New("empty passphrase")
		}
		if confirm {
			second, err := readPassword("Confirm passphrase: ")
			if err != nil {
				return nil, err
			}
			if first != second {
				return nil, errors.New("passphrases do not match")
			}
		}
		return []byte(first), nil
	}
}

// openOutput creates the output file, refusing to overwrite an existing
// file unless force is set.
func openOutput(path string, force bool) (*os.File, error) {
	flag := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	if !force {
		flag |= os.O_EXCL
	}
	f, err := os.OpenFile(path, flag, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return nil, fmt.Errorf("output %q already exists (use --force to overwrite)", path)
		}
		return nil, err
	}
	return f, nil
}

func cmdEncrypt(args []string) int {
	fs := flag.NewFlagSet("encrypt", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	inPath := fs.String("in", "", "input file to encrypt")
	outPath := fs.String("out", "", "output file (.fc)")
	pass := fs.String("passphrase", "", "passphrase (visible in process list; prefer prompt or env)")
	passFile := fs.String("passphrase-file", "", "file containing the passphrase")
	force := fs.Bool("force", false, "overwrite existing output file")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "filecrypt encrypt: %v\nUsage: filecrypt encrypt --in FILE --out FILE [--force]\n", err)
		return 1
	}
	if *inPath == "" || *outPath == "" {
		fmt.Fprintln(os.Stderr, "filecrypt encrypt: --in and --out are required")
		return 1
	}
	if *inPath == *outPath {
		fmt.Fprintln(os.Stderr, "filecrypt encrypt: input and output must differ")
		return 1
	}
	pw, err := resolvePassphrase(passphraseOptions{value: *pass, file: *passFile, fromFlag: *pass != ""}, true)
	if err != nil {
		fmt.Fprintf(os.Stderr, "filecrypt: %v\n", err)
		return 1
	}
	in, err := os.Open(*inPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "filecrypt: open input: %v\n", err)
		return 1
	}
	defer in.Close()
	out, err := openOutput(*outPath, *force)
	if err != nil {
		fmt.Fprintf(os.Stderr, "filecrypt: %v\n", err)
		return 1
	}
	if err := filecrypt.Encrypt(out, in, pw); err != nil {
		out.Close()
		os.Remove(*outPath)
		fmt.Fprintf(os.Stderr, "filecrypt: %v\n", err)
		return 1
	}
	if err := out.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "filecrypt: close output: %v\n", err)
		return 1
	}
	fmt.Printf("encrypted %s -> %s\n", *inPath, *outPath)
	return 0
}

func cmdDecrypt(args []string) int {
	fs := flag.NewFlagSet("decrypt", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	inPath := fs.String("in", "", "input file to decrypt")
	outPath := fs.String("out", "", "output file")
	pass := fs.String("passphrase", "", "passphrase (visible in process list; prefer prompt or env)")
	passFile := fs.String("passphrase-file", "", "file containing the passphrase")
	force := fs.Bool("force", false, "overwrite existing output file")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "filecrypt decrypt: %v\nUsage: filecrypt decrypt --in FILE --out FILE [--force]\n", err)
		return 1
	}
	if *inPath == "" || *outPath == "" {
		fmt.Fprintln(os.Stderr, "filecrypt decrypt: --in and --out are required")
		return 1
	}
	if *inPath == *outPath {
		fmt.Fprintln(os.Stderr, "filecrypt decrypt: input and output must differ")
		return 1
	}
	pw, err := resolvePassphrase(passphraseOptions{value: *pass, file: *passFile, fromFlag: *pass != ""}, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "filecrypt: %v\n", err)
		return 1
	}
	in, err := os.Open(*inPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "filecrypt: open input: %v\n", err)
		return 1
	}
	defer in.Close()
	out, err := openOutput(*outPath, *force)
	if err != nil {
		fmt.Fprintf(os.Stderr, "filecrypt: %v\n", err)
		return 1
	}
	if err := filecrypt.Decrypt(out, in, pw); err != nil {
		out.Close()
		os.Remove(*outPath) // never leave a half-decrypted file behind
		fmt.Fprintf(os.Stderr, "filecrypt: %v\n", err)
		if errors.Is(err, filecrypt.ErrAuth) || errors.Is(err, filecrypt.ErrTruncated) || errors.Is(err, filecrypt.ErrTrailingData) {
			return 2
		}
		return 1
	}
	if err := out.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "filecrypt: close output: %v\n", err)
		return 1
	}
	fmt.Printf("decrypted %s -> %s\n", *inPath, *outPath)
	return 0
}

func cmdInfo(args []string) int {
	fs := flag.NewFlagSet("info", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	inPath := fs.String("in", "", "encrypted file to inspect")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "filecrypt info: %v\nUsage: filecrypt info --in FILE\n", err)
		return 1
	}
	if *inPath == "" {
		fmt.Fprintln(os.Stderr, "filecrypt info: --in is required")
		return 1
	}
	f, err := os.Open(*inPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "filecrypt: open input: %v\n", err)
		return 1
	}
	defer f.Close()
	h, frames, total, err := filecrypt.Inspect(f)
	if err != nil {
		fmt.Fprintf(os.Stderr, "filecrypt: %v\n", err)
		if errors.Is(err, filecrypt.ErrAuth) || errors.Is(err, filecrypt.ErrTruncated) || errors.Is(err, filecrypt.ErrTrailingData) {
			return 2
		}
		return 1
	}
	fmt.Printf("format:      %s v%d\n", filecrypt.Magic, h.Version)
	fmt.Printf("kdf:         PBKDF2-HMAC-SHA256, %d iterations\n", filecrypt.Iterations)
	fmt.Printf("cipher:      AES-256-GCM, %d-byte chunks\n", filecrypt.ChunkSize)
	fmt.Printf("salt:        %x\n", h.Salt)
	fmt.Printf("nonce:       %x\n", h.Nonce)
	fmt.Printf("frames:      %d\n", frames)
	fmt.Printf("total size:  %d bytes\n", total)
	return 0
}
