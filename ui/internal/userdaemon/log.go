//go:build linux || darwin

package userdaemon

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"time"

	"golang.org/x/sys/unix"
)

// The two child streams share one os/exec copy loop. Buffer complete lines
// so credentials and login URLs cannot leak across chunk boundaries.
type journal struct {
	file    *os.File
	size    int64
	partial []byte
	discard bool
}

const logLimit = 2 << 20

var sensitive = regexp.MustCompile(`(?i)token|://|[0-9]{16}|password|authorization`)

func (j *journal) close() {
	if j.file != nil {
		j.file.Close()
		j.file = nil
	}
}
func (j *journal) event(msg string, err error) {
	j.partial = nil
	j.discard = false
	if err != nil {
		msg += " " + err.Error()
	}
	j.line([]byte(msg))
}
func (j *journal) line(line []byte) {
	if sensitive.Match(line) {
		line = []byte("[已隐藏敏感日志]")
	}
	name := path("fastp2p.log")
	if j.size >= logLimit {
		j.close()
		if os.Rename(name, name+".1") != nil {
			return
		}
		j.size = 0
	}
	if j.file == nil {
		f, err := os.OpenFile(name, os.O_CREATE|os.O_APPEND|os.O_WRONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
		if err != nil {
			return
		}
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
			f.Close()
			return
		}
		j.file = f
		j.size = st.Size()
	}
	n, _ := fmt.Fprintf(j.file, "%s %s\n", time.Now().Format(time.RFC3339), line)
	j.size += int64(n)
}
func (j *journal) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		piece, rest, end := bytes.Cut(p, []byte{'\n'})
		if len(j.partial)+len(piece) > 16384 {
			j.discard = true
		}
		if !j.discard {
			j.partial = append(j.partial, piece...)
		}
		if end {
			if !j.discard {
				j.line(j.partial)
			}
			j.partial = nil
			j.discard = false
		}
		p = rest
	}
	return n, nil
}
