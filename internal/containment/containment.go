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
	"strings"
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

func checkAncestorsNoGit(start string) error {
	cur := filepath.Clean(start)
	for {
		_, err := os.Lstat(filepath.Join(cur, ".git"))
		if err == nil {
			return fmt.Errorf("scratch directory %q lies inside git worktree %q", start, cur)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect %q for .git: %w", cur, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil
}

// ResolveNonGitScratchDir resolves dir segment-by-segment using OS symlink traversal semantics
// (never pre-cleaning symlink/.. lexically), rejects any traversal through or into a git worktree,
// and returns the canonical physical path to pass to subprocess working directories.
func ResolveNonGitScratchDir(dir string) (string, error) {
	if strings.TrimSpace(dir) == "" {
		return "", errors.New("scratch directory path is empty")
	}
	var cur string
	var rawParts []string
	if strings.HasPrefix(dir, "/") {
		resolvedRoot, err := filepath.EvalSymlinks("/")
		if err != nil {
			return "", fmt.Errorf("resolve root symlink: %w", err)
		}
		cur = resolvedRoot
		rawParts = strings.Split(dir[1:], "/")
	} else {
		cwd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("getwd: %w", err)
		}
		resolvedCwd, err := filepath.EvalSymlinks(cwd)
		if err != nil {
			return "", fmt.Errorf("eval symlinks on cwd %q: %w", cwd, err)
		}
		cur = resolvedCwd
		rawParts = strings.Split(dir, "/")
	}

	inMissingTail := false
	for _, seg := range rawParts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if inMissingTail {
				return "", fmt.Errorf("scratch directory %q traverses '..' through non-existent path %q", dir, cur)
			}
			if err := checkAncestorsNoGit(cur); err != nil {
				return "", err
			}
			cur = filepath.Dir(cur)
			if err := checkAncestorsNoGit(cur); err != nil {
				return "", err
			}
			continue
		}
		next := filepath.Join(cur, seg)
		if inMissingTail {
			cur = next
			continue
		}
		_, err := os.Lstat(next)
		if errors.Is(err, os.ErrNotExist) {
			if err := checkAncestorsNoGit(cur); err != nil {
				return "", err
			}
			inMissingTail = true
			cur = next
			continue
		}
		if err != nil {
			return "", fmt.Errorf("lstat %q: %w", next, err)
		}
		resolvedNext, rerr := filepath.EvalSymlinks(next)
		if rerr != nil {
			return "", fmt.Errorf("eval symlinks %q: %w", next, rerr)
		}
		if err := checkAncestorsNoGit(resolvedNext); err != nil {
			return "", err
		}
		cur = resolvedNext
	}
	if err := checkAncestorsNoGit(cur); err != nil {
		return "", err
	}
	return cur, nil
}

// VerifyNotInsideGit validates dir via filesystem-accurate symlink traversal and refuses if any physical step lies inside a git worktree.
func VerifyNotInsideGit(dir string) error {
	_, err := ResolveNonGitScratchDir(dir)
	return err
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

// RunBoundedCommand executes a one-shot helper subprocess in its own Unix process group with
// bounded stdin write, bounded stdout/stderr caps, wall-clock timeout, WaitDelay pipe-leak detection,
// and unconditional process-group termination on exit.
func RunBoundedCommand(
	workDir string,
	env []string,
	execPath string,
	args []string,
	stdinBytes []byte,
	maxStdout int,
	maxStderr int,
	timeout time.Duration,
) ([]byte, error) {
	if maxStdout <= 0 {
		maxStdout = DefaultMaxFrameBytes
	}
	if maxStderr <= 0 {
		maxStderr = DefaultMaxStderrBytes
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	cmd := exec.Command(execPath, args...)
	cmd.Dir = workDir
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 500 * time.Millisecond

	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	outBuf := &boundedBuffer{max: maxStdout}
	errBuf := &boundedBuffer{max: maxStderr}
	cmd.Stdout = outBuf
	cmd.Stderr = errBuf

	if err := cmd.Start(); err != nil {
		_ = stdinPipe.Close()
		return nil, err
	}
	pgid := cmd.Process.Pid
	defer func() {
		_ = stdinPipe.Close()
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
	}()

	writeErrCh := make(chan error, 1)
	go func() {
		var werr error
		if len(stdinBytes) > 0 {
			_, werr = stdinPipe.Write(stdinBytes)
		}
		cerr := stdinPipe.Close()
		if werr == nil {
			werr = cerr
		}
		writeErrCh <- werr
	}()

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	var waitErr error
	select {
	case waitErr = <-waitDone:
	case <-timer.C:
		_ = stdinPipe.Close()
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		select {
		case <-waitDone:
		case <-time.After(1500 * time.Millisecond):
		}
		return nil, fmt.Errorf("subprocess %s timed out after %s", filepath.Base(execPath), timeout)
	}

	_ = syscall.Kill(-pgid, syscall.SIGKILL)

	if errors.Is(waitErr, exec.ErrWaitDelay) {
		return nil, fmt.Errorf("subprocess %s left descendant holding stdio pipes open past WaitDelay", filepath.Base(execPath))
	}
	if waitErr != nil {
		return nil, fmt.Errorf("subprocess %s failed: %v (%s)", filepath.Base(execPath), waitErr, errBuf.buf.String())
	}
	select {
	case werr := <-writeErrCh:
		if werr != nil {
			return nil, fmt.Errorf("subprocess %s stdin write failed: %w", filepath.Base(execPath), werr)
		}
	case <-time.After(200 * time.Millisecond):
		return nil, fmt.Errorf("subprocess %s stdin writer stalled", filepath.Base(execPath))
	}
	if outBuf.truncated {
		return nil, fmt.Errorf("subprocess %s stdout exceeded %d bytes", filepath.Base(execPath), maxStdout)
	}
	if errBuf.truncated {
		return nil, fmt.Errorf("subprocess %s stderr exceeded %d bytes", filepath.Base(execPath), maxStderr)
	}
	return outBuf.buf.Bytes(), nil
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
	ExitCode         int
	Signal           string
	CleanupKilled    bool
	WaitDelayExpired bool
	WaitErr          string
	PeakRSSBytes     int64
	RSSNote          string
	WallElapsedMs    int64
	StderrPreview    string
	StderrTruncated  bool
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
	// Bound pipe drain after child exit so escaped descendants retaining stdout/stderr never stall Wait indefinitely.
	cmd.WaitDelay = 500 * time.Millisecond

	stdin, err := cmd.StdinPipe()
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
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
		_ = stdin.Close()
		_ = stdout.Close()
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
func (s *ProcessSession) Stdout() io.ReadCloser { return s.stdout }

// KillGroup terminates the entire child process group on Unix and closes owned pipes.
func (s *ProcessSession) KillGroup() {
	if s.stdin != nil {
		_ = s.stdin.Close()
	}
	if s.cmd != nil && s.cmd.Process != nil {
		pgid := s.cmd.Process.Pid
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
	}
}

func (s *ProcessSession) WaitAndCleanup(waitTimeout time.Duration) ExitOutcome {
	defer func() {
		s.KillGroup()
		if s.stdout != nil {
			_ = s.stdout.Close()
		}
		if s.tempDir != "" {
			_ = os.RemoveAll(s.tempDir)
		}
	}()

	done := make(chan error, 1)
	go func() {
		done <- s.cmd.Wait()
	}()

	var waitErr error
	cleanupKilled := false
	select {
	case waitErr = <-done:
		// Reap any surviving background descendants in the child's process group on normal exit too.
		s.KillGroup()
	case <-time.After(waitTimeout):
		cleanupKilled = true
		s.KillGroup()
		_ = s.stdout.Close()
		select {
		case waitErr = <-done:
		case <-time.After(1500 * time.Millisecond):
			waitErr = errors.New("wait timed out after SIGKILL")
		}
	}

	out := ExitOutcome{
		CleanupKilled:    cleanupKilled,
		WaitDelayExpired: errors.Is(waitErr, exec.ErrWaitDelay),
		WallElapsedMs:    time.Since(s.startTime).Milliseconds(),
		StderrPreview:    s.stderrBuf.buf.String(),
		StderrTruncated:  s.stderrBuf.truncated,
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
			out.WaitErr = waitErr.Error()
		}
	}
	if waitErr != nil && !out.WaitDelayExpired {
		var ee *exec.ExitError
		if !errors.As(waitErr, &ee) && out.WaitErr == "" {
			out.WaitErr = waitErr.Error()
		}
	}
	return out
}
