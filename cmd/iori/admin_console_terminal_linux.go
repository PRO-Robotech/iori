// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const adminConsoleTTYPrompt = "iori> "

type adminConsoleTerminal struct {
	ctx          context.Context
	input        *os.File
	output       *os.File
	restore      func() error
	controls     []uint8
	buffer       [4096]byte
	queued       []byte
	replay       byte
	hasReplay    bool
	pasteEnabled bool
	pasting      bool
}

func openAdminConsoleTerminal(ctx context.Context, stdin io.Reader, stderr io.Writer) (adminAttachTerminal, error) {
	input, inFile := stdin.(*os.File)
	output, outFile := stderr.(*os.File)
	if !inFile || !outFile {
		return nil, nil
	}
	var in, out unix.Stat_t
	if unix.Fstat(int(input.Fd()), &in) != nil || unix.Fstat(int(output.Fd()), &out) != nil ||
		in.Mode&unix.S_IFMT != unix.S_IFCHR || out.Mode&unix.S_IFMT != unix.S_IFCHR || in.Rdev != out.Rdev {
		return nil, nil
	}
	_, restore, err := openAdminRegistrationTerminal(ctx, input)
	if err != nil {
		return nil, err
	}
	fd := int(input.Fd())
	state, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, errors.Join(errAdminTunnelInput, restore())
	}
	// Keep signal handling, CR translation and kernel echo protection. A
	// single noncanonical reader prevents buffered bytes from crossing a
	// termios transition, which could otherwise expose private typeahead.
	state.Lflag &^= unix.ICANON | unix.IEXTEN
	state.Iflag &^= unix.IXON
	state.Cc[unix.VMIN], state.Cc[unix.VTIME] = 1, 0
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, state); err != nil {
		return nil, errors.Join(errAdminTunnelInput, restore())
	}
	active, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil || active.Lflag&(unix.ECHO|unix.ECHONL|unix.ICANON) != 0 || active.Lflag&unix.ISIG == 0 {
		return nil, errors.Join(errAdminTunnelInput, restore())
	}
	return &adminConsoleTerminal{ctx: ctx, input: input, output: output, restore: restore, controls: active.Cc[:]}, nil
}

func (t *adminConsoleTerminal) Restore() error {
	clear(t.buffer[:])
	t.replay = 0
	err := t.restore()
	if t.pasteEnabled {
		_, _ = io.WriteString(t.output, "\x1b[?2004l")
	}
	return err
}

func (t *adminConsoleTerminal) readByte() (byte, error) {
	if err := t.ctx.Err(); err != nil {
		return 0, err
	}
	if t.hasReplay {
		b := t.replay
		t.replay, t.hasReplay = 0, false
		return b, nil
	}
	if len(t.queued) == 0 {
		n, err := readAdminTerminal(t.ctx, t.input, t.buffer[:])
		if err != nil {
			return 0, err
		}
		t.queued = t.buffer[:n]
	}
	b := t.queued[0]
	t.queued[0] = 0
	t.queued = t.queued[1:]
	return b, nil
}

func (t *adminConsoleTerminal) inputQueueEmpty() bool {
	if len(t.queued) != 0 || t.hasReplay {
		return false
	}
	// A PTY write can still be on its way to the line discipline when
	// TIOCINQ reports zero. Poll first so pending input is accounted for.
	// Retry interrupted checks. Other errors keep input hidden.
	fd := int(t.input.Fd())
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for t.ctx.Err() == nil {
		n, err := unix.Poll(fds, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || n != 0 {
			return false
		}
		queued, err := unix.IoctlGetInt(fd, unix.TIOCINQ)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return err == nil && queued == 0
	}
	return false
}

func (t *adminConsoleTerminal) ReadLine(mode string) ([]byte, error) {
	if err := t.ctx.Err(); err != nil {
		return nil, err
	}
	command := mode == adminConsoleCommandFrame
	// Never display bytes queued before a new command prompt. This includes
	// additional lines from the same write as a command or private input.
	visible := command && !t.pasting && t.inputQueueEmpty()
	if command {
		if !t.pasteEnabled {
			t.pasteEnabled = true
			if _, err := io.WriteString(t.output, "\x1b[?2004h"); err != nil {
				return nil, err
			}
		}
		if _, err := io.WriteString(t.output, adminConsoleTTYPrompt); err != nil {
			return nil, err
		}
	}
	var line [4095]byte
	defer clear(line[:])
	var used, cursor int
	var quoted bool
	for {
		b, err := t.readByte()
		if err != nil {
			return nil, err
		}
		switch {
		case b == 0:
			return nil, errAdminTunnelInput
		case !quoted && (b == '\n' || b == t.controls[unix.VEOF] && !t.pasting):
			if command {
				if visible && !t.pasting {
					if err := t.draw(line[:used], cursor); err != nil {
						return nil, err
					}
				}
				if _, err := io.WriteString(t.output, "\r\n"); err != nil {
					return nil, err
				}
			}
			if b != '\n' {
				return append([]byte(nil), line[:used]...), io.EOF
			}
			line[used] = b
			return append([]byte(nil), line[:used+1]...), nil
		case b == '\x1b' && !quoted:
			sequence, err := t.readEscape()
			if err != nil {
				return nil, err
			}
			switch string(sequence) {
			case "\x1b[200~":
				t.pasting, visible = true, false
			case "\x1b[201~":
				// The preceding pasted line can end in a newline. If only the
				// end marker reached this prompt, resume echo for fresh typing.
				if command && t.pasting && used == 0 && t.inputQueueEmpty() {
					visible = true
				}
				t.pasting = false
			default:
				if command && !t.pasting {
					cursor = editAdminConsoleCursor(sequence, line[:used], cursor)
				} else if len(sequence) >= len(line)-used-1 {
					return nil, errAdminSecretLine
				} else {
					copy(line[cursor+len(sequence):], line[cursor:used])
					copy(line[cursor:], sequence)
					used += len(sequence)
					cursor += len(sequence)
				}
			}
		case b == '\t' && visible && !quoted && !t.pasting && cursor == used && t.inputQueueEmpty():
			// Complete only a visible command typed at this prompt. Private
			// frames and queued or pasted data keep their original bytes.
			if adminConsoleVisiblePrefix(line[:used]) == used {
				suffix, choices := consoleCompletion(string(line[:used]))
				if len(suffix) <= len(line)-2-used {
					used += copy(line[used:], suffix)
					cursor = used
				}
				if choices != "" {
					if _, err := io.WriteString(t.output, "\r\n"+choices+"\r\n"); err != nil {
						return nil, err
					}
				}
			}
		case b == t.controls[unix.VLNEXT] && !quoted && !t.pasting:
			quoted = true
		case b == t.controls[unix.VWERASE] && !quoted && !t.pasting:
			start := len(strings.TrimRightFunc(string(line[:cursor]), unicode.IsSpace))
			for start > 0 {
				r, size := utf8.DecodeLastRune(line[:start])
				if unicode.IsSpace(r) {
					break
				}
				start -= size
			}
			copy(line[start:], line[cursor:used])
			clear(line[used-(cursor-start) : used])
			used -= cursor - start
			cursor = start
		case b == t.controls[unix.VERASE] && !quoted && !t.pasting:
			_, size := utf8.DecodeLastRune(line[:cursor])
			copy(line[cursor-size:], line[cursor:used])
			clear(line[used-size : used])
			cursor -= size
			used -= size
		case b == t.controls[unix.VKILL] && !quoted && !t.pasting:
			clear(line[:used])
			used, cursor = 0, 0
		default:
			// An embedded LF would introduce a protocol line without a fresh
			// input request, so quoted LF fails before anything is submitted.
			if b == '\n' {
				return nil, errAdminTunnelInput
			}
			if used >= len(line)-2 {
				return nil, errAdminSecretLine
			}
			copy(line[cursor+1:], line[cursor:used])
			line[cursor] = b
			used++
			cursor++
			quoted = false
		}
		if visible && !t.pasting && len(t.queued) == 0 && !t.hasReplay {
			if err := t.draw(line[:used], cursor); err != nil {
				return nil, err
			}
		}
	}
}

func (t *adminConsoleTerminal) readEscape() ([]byte, error) {
	sequence := []byte{'\x1b'}
	for len(sequence) < 16 {
		b, err := t.readByte()
		if err != nil {
			return nil, err
		}
		if b < ' ' || b == 0x7f || len(sequence) == 1 && b != '[' && b != 'O' {
			t.replay, t.hasReplay = b, true
			break
		}
		sequence = append(sequence, b)
		if len(sequence) > 2 && b >= '@' && b <= '~' {
			break
		}
	}
	return sequence, nil
}

func editAdminConsoleCursor(sequence, line []byte, cursor int) int {
	switch string(sequence) {
	case "\x1b[D", "\x1bOD":
		_, width := utf8.DecodeLastRune(line[:cursor])
		return cursor - width
	case "\x1b[C", "\x1bOC":
		_, width := utf8.DecodeRune(line[cursor:])
		return cursor + width
	case "\x1b[H", "\x1bOH", "\x1b[1~":
		return 0
	case "\x1b[F", "\x1bOF", "\x1b[4~":
		return len(line)
	}
	return cursor
}

func (t *adminConsoleTerminal) draw(line []byte, cursor int) error {
	width := 80
	if size, err := unix.IoctlGetWinsize(int(t.input.Fd()), unix.TIOCGWINSZ); err == nil && size.Col != 0 {
		width = int(size.Col)
	}
	maxVisible := width - len(adminConsoleTTYPrompt) - 1
	if maxVisible < 2 {
		return nil
	}
	visible := adminConsoleVisiblePrefix(line)
	display := strings.ReplaceAll(string(line[:visible]), "\t", " ")
	if visible < len(line) {
		display += "*"
	}
	position := min(cursor, len(display))
	start := max(0, position-maxVisible)
	end := min(len(display), start+maxVisible)
	_, err := fmt.Fprintf(t.output, "\r\x1b[2K%s%s", adminConsoleTTYPrompt, display[start:end])
	if err == nil && position < end {
		_, err = fmt.Fprintf(t.output, "\x1b[%dD", end-position)
	}
	return err
}
