//go:build linux

package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"syscall"
	"unsafe"
)

// stdinReader is shared across prompts: a fresh bufio.Reader per prompt
// would swallow buffered input meant for the next prompt (notably the
// confirm-passphrase prompt when stdin is piped).
var stdinReader = bufio.NewReader(os.Stdin)

// readPassword reads a line from the terminal without echoing it.
// It falls back to a plain line read when stdin is not a terminal.
func readPassword(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	fd := int(os.Stdin.Fd())

	var oldState syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&oldState)))
	if errno != 0 {
		// Not a terminal (piped stdin): read the line as-is.
		line, err := readLine()
		fmt.Fprintln(os.Stderr)
		return line, err
	}

	newState := oldState
	newState.Lflag &^= syscall.ECHO
	_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&newState)))
	if errno != 0 {
		return "", fmt.Errorf("disable terminal echo: %v", errno)
	}
	defer func() {
		syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&oldState)))
		fmt.Fprintln(os.Stderr)
	}()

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
