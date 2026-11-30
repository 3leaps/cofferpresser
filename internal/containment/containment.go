package containment

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

const (
	DefaultMaxFrameBytes  = 256 * 1024 // 256 KiB
	DefaultMaxStderrBytes = 64 * 1024  // 64 KiB
)

// HashRegularExecutable verifies path is an absolute, non-symlink, regular executable file and returns sha256:<hex>.
func HashRegularExecutable(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("driver executable path must be absolute: %q", path)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("lstat driver executable %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", fmt.Errorf("driver executable %q must be a regular file (not symlink/special)", path)
	}
	if info.Mode()&0o111 == 0 {
		return "", fmt.Errorf("driver executable %q is not executable", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyNotInsideGit walks parent directories of dir and refuses if any .git entry exists.
func VerifyNotInsideGit(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cur := abs
	for {
		if _, err := os.Lstat(filepath.Join(cur, ".git")); err == nil {
			return fmt.Errorf("scratch directory %q lies inside git worktree %q", abs, cur)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil
}

type boundedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	rem := b.max - b.buf.Len()
	if rem <= 0 {
		b.truncated = true
		return origLen, nil
	}
	if len(p) > rem {
		b.truncated = true
		_, _ = b.buf.Write(p[:rem])
		return origLen, nil
	}
	_, _ = b.buf.Write(p)
	return origLen, nil
}

type ProcessSession struct {
	cmd       *exec.Cmd
	stdin     io.WriteCloser
	stdout    io.ReadCloser
	stderrBuf *boundedBuffer
	tempDir   string
	startTime time.Time
}

type ExitOutcome struct {
	ExitCode        int
	Signal          string
	PeakRSSBytes    int64
	RSSNote         string
	WallElapsedMs   int64
	StderrPreview   string
	StderrTruncated bool
}

// SpawnIsolated launches an out-of-process driver in a fresh temp directory with a strict environment allowlist
// (no inherited PATH, LD_PRELOAD, DYLD_INSERT_LIBRARIES, or DYLD_LIBRARY_PATH) and its own Unix process group.
func SpawnIsolated(execPath string, args []string, maxStderr int) (*ProcessSession, error) {
	if _, err := HashRegularExecutable(execPath); err != nil {
		return nil, err
	}
	tmpDir, err := os.MkdirTemp("", "cofferpresser-driver-*")
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(execPath, args...)
	cmd.Dir = tmpDir
	cmd.Env = []string{
		"HOME=" + tmpDir,
		"TMPDIR=" + tmpDir,
		"LC_ALL=C",
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}
	if maxStderr <= 0 {
		maxStderr = DefaultMaxStderrBytes
	}
	eb := &boundedBuffer{max: maxStderr}
	cmd.Stderr = eb

	start := time.Now()
	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}
	return &ProcessSession{
		cmd:       cmd,
		stdin:     stdin,
		stdout:    stdout,
		stderrBuf: eb,
		tempDir:   tmpDir,
		startTime: start,
	}, nil
}

func (s *ProcessSession) Stdin() io.WriteCloser { return s.stdin }
func (s *ProcessSession) Stdout() io.Reader     { return s.stdout }

// KillGroup terminates the entire child process group on Unix.
func (s *ProcessSession) KillGroup() {
	if s.cmd != nil && s.cmd.Process != nil {
		pgid := s.cmd.Process.Pid
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
	}
}

func (s *ProcessSession) WaitAndCleanup(waitTimeout time.Duration) ExitOutcome {
	defer func() {
		if s.tempDir != "" {
			_ = os.RemoveAll(s.tempDir)
		}
	}()
	done := make(chan error, 1)
	go func() {
		done <- s.cmd.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-done:
	case <-time.After(waitTimeout):
		s.KillGroup()
		waitErr = <-done
	}

	out := ExitOutcome{
		WallElapsedMs:   time.Since(s.startTime).Milliseconds(),
		StderrPreview:   s.stderrBuf.buf.String(),
		StderrTruncated: s.stderrBuf.truncated,
	}
	if s.cmd.ProcessState != nil {
		out.ExitCode = s.cmd.ProcessState.ExitCode()
		if ws, ok := s.cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			out.Signal = ws.Signal().String()
		}
		if ru, ok := s.cmd.ProcessState.SysUsage().(*syscall.Rusage); ok && ru != nil {
			if runtime.GOOS == "darwin" {
				out.PeakRSSBytes = int64(ru.Maxrss)
			} else {
				out.PeakRSSBytes = int64(ru.Maxrss) * 1024
				out.RSSNote = "linux ru_maxrss reflects post-fork high-water mark"
			}
		}
	} else if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			out.ExitCode = ee.ExitCode()
		} else {
			out.ExitCode = -1
		}
	}
	return out
}
