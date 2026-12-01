//go:build !linux

package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
)

// stdinReader is shared across prompts: a fresh bufio.Reader per prompt
// would swallow buffered input meant for the next prompt (notably the
// confirm-passphrase prompt when stdin is piped).
var stdinReader = bufio.NewReader(os.Stdin)

// readPassword reads a line from stdin. On non-Linux platforms there is
// no echo suppression; the prompt still works, the passphrase is just
// visible while typing.
func readPassword(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	return readLine()
}

// readLine reads one line from stdin; a final line without a trailing
// newline is accepted rather than reported as EOF.
func readLine() (string, error) {
	line, err := stdinReader.ReadString('\n')
	if err != nil && err != io.EOF {
		return "", fmt.Errorf("read passphrase: %w", err)
	}
	if line == "" && err == io.EOF {
		return "", fmt.Errorf("read passphrase: %w", io.EOF)
	}
	return trimNewline(line), nil
}

func trimNewline(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}
