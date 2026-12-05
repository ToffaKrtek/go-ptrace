//go:build linux && amd64

package injector

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// startSleep launches a child `sleep` and returns its pid plus a cleanup func.
func startSleep(t *testing.T) int {
	t.Helper()
	sleepPath, err := exec.LookPath("sleep")
	if err != nil {
		t.Skipf("sleep not found: %v", err)
	}
	cmd := exec.Command(sleepPath, "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	time.Sleep(80 * time.Millisecond)
	return cmd.Process.Pid
}

// T1/T2: MmapExec must return executable memory, and two calls must not collide.
func TestE2E_MmapExec_Readback(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	pid := startSleep(t)
	tracer := NewTracer(pid)
	if err := tracer.Attach(); err != nil {
		if errors.Is(err, unix.EPERM) {
			t.Skipf("ptrace denied: %v", err)
		}
		t.Fatalf("Attach: %v", err)
	}
	defer func() { _ = tracer.Detach() }()

	addr, err := tracer.MmapExec(64)
	assert.NoError(t, err)
	assert.NotZero(t, addr)
	assert.Equal(t, uintptr(0), addr%pageSize, "mmap address must be page-aligned")

	// T2: a second allocation must be a distinct address.
	addr2, err := tracer.MmapExec(64)
	assert.NoError(t, err)
	assert.NotEqual(t, addr, addr2, "two MmapExec calls must return distinct addresses (T2)")

	testData := []byte("e2e_mmap_readback")
	if err := tracer.WriteMem(addr, testData); err != nil {
		t.Fatalf("WriteMem: %v", err)
	}

	f, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	assert.NoError(t, err)
	defer f.Close()
	readBuf := make([]byte, len(testData))
	n, err := f.ReadAt(readBuf, int64(addr))
	assert.NoError(t, err)
	assert.Equal(t, testData, readBuf[:n], "data must round-trip through the target")
}

// T7/T10: Detach must restore the target's executable bytes (the syscall gate) intact,
// and the process must survive the whole session.
func TestE2E_GateBytesRestored(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	pid := startSleep(t)
	tracer := NewTracer(pid).(*ptracer)
	if err := tracer.Attach(); err != nil {
		if errors.Is(err, unix.EPERM) {
			t.Skipf("ptrace denied: %v", err)
		}
		t.Fatalf("Attach: %v", err)
	}

	// Force gate creation by doing one mmap.
	_, err := tracer.MmapExec(64)
	if err != nil {
		if errors.Is(err, unix.EPERM) {
			t.Skipf("ptrace denied: %v", err)
		}
		t.Fatalf("MmapExec: %v", err)
	}
	gateAddr := tracer.gateAddr
	assert.NotZero(t, gateAddr, "gate must have been planted")

	// Snapshot gate bytes after restore.
	assert.NoError(t, tracer.Detach())

	f, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		t.Skipf("cannot open mem after detach: %v", err)
	}
	defer f.Close()
	buf := make([]byte, gateByteLen)
	n, err := f.ReadAt(buf, int64(gateAddr))
	assert.NoError(t, err)
	assert.NotEqual(t, []byte{0x0f, 0x05, 0xcc}, buf[:3],
		"gate 'syscall; int3' must NOT remain in the target after Detach (T10)")
	assert.Equal(t, gateByteLen, n)
	_ = unix.Kill(pid, 0)
}

// The definitive proof: injecting hooklib.so into a live sleep must trigger its
// constructor. With the pre-audit code this could never succeed (T1-T12).
func TestE2E_FullInjection(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	cwd, _ := os.Getwd()
	hooklibPath, err := filepath.Abs(cwd + "/../../examples/hooklib/hooklib.so")
	if err != nil {
		t.Skipf("hooklib.so not found: %v", err)
	}
	if _, err := os.Stat(hooklibPath); os.IsNotExist(err) {
		t.Skipf("hooklib.so not built at %s (run 'make example')", hooklibPath)
	}

	logPath := "/tmp/go-ptrace-hook.log"
	_ = os.Remove(logPath)

	pid := startSleep(t)

	// Inject attaches, injects, and detaches internally. T32: collect the stage log.
	var stageLog []string
	inj := &Injector{Tracer: NewTracer(pid), Logf: func(format string, args ...any) {
		stageLog = append(stageLog, fmt.Sprintf(format, args...))
	}}
	dlopenAddr, err := FindDlopenAddr(pid)
	if err != nil {
		t.Fatalf("FindDlopenAddr: %v", err)
	}
	sc, err := GenerateDlopenShellcode(dlopenAddr, RTLDNow)
	if err != nil {
		t.Fatalf("GenerateDlopenShellcode: %v", err)
	}
	if err := inj.Inject(pid, sc, hooklibPath); err != nil {
		if errors.Is(err, unix.EPERM) {
			t.Skipf("ptrace denied: %v", err)
		}
		t.Fatalf("Inject: %v", err)
	}

	// Give the constructor time to write.
	deadline := time.Now().Add(2 * time.Second)
	var data []byte
	for time.Now().Before(deadline) {
		data, err = os.ReadFile(logPath)
		if err == nil && len(data) > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	assert.NoError(t, err, "log file must be created after injection")
	assert.Contains(t, string(data), "constructor called", "constructor must be called")
	assert.Contains(t, string(data), fmt.Sprintf("pid %d", pid), "log must contain correct PID")

	// T7: the target must still be alive after detach.
	assert.NoError(t, unix.Kill(pid, 0), "target must survive injection (T7)")

	// T32: the verbose stage log must describe the whole pipeline.
	joined := strings.Join(stageLog, "\n")
	assert.Contains(t, joined, fmt.Sprintf("attached to pid %d", pid))
	assert.Contains(t, joined, "for the library path")
	assert.Contains(t, joined, "for the shellcode")
	assert.Contains(t, joined, "dlopen returned handle")
}

// buildThreadedTarget compiles the multi-threaded e2e target, skipping the test when no C
// toolchain is available.
func buildThreadedTarget(t *testing.T) string {
	t.Helper()
	cc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skipf("gcc not found: %v", err)
	}
	src, err := filepath.Abs("../../examples/targets/multithread.c")
	if err != nil {
		t.Skipf("cannot resolve target source: %v", err)
	}
	if _, err := os.Stat(src); err != nil {
		t.Skipf("target source missing at %s: %v", src, err)
	}
	bin := filepath.Join(t.TempDir(), "multithread")
	out, err := exec.Command(cc, "-pthread", "-o", bin, src).CombinedOutput()
	if err != nil {
		t.Fatalf("compile %s: %v\n%s", src, err, out)
	}
	return bin
}

// procField reads one "Key:\tvalue" field from /proc/<tid>/status.
func procField(t *testing.T, tid int, key string) string {
	t.Helper()
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", tid))
	if err != nil {
		t.Fatalf("read status of tid %d: %v", tid, err)
	}
	value, _ := procStatusField(data, key)
	return value
}

// T28/T13: injection into a multi-threaded process. Every LWP has to be seized, stopped
// and released again: a thread left running would race the hijacked dlopen over glibc's
// dl_load_lock, and a thread left stopped would hang the target after we detach.
func TestE2E_MultiThreadedTarget(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	bin := buildThreadedTarget(t)
	hooklibPath := locateHooklib(t)
	logPath := "/tmp/go-ptrace-hook.log"
	_ = os.Remove(logPath)

	cmd := exec.Command(bin)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start threaded target: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	time.Sleep(200 * time.Millisecond)

	pid := cmd.Process.Pid
	tids, err := listTIDs(pid)
	assert.NoError(t, err)
	if len(tids) < 3 {
		t.Fatalf("expected a multi-threaded target, got tids %v", tids)
	}

	var stageLog []string
	inj := &Injector{Tracer: NewTracer(pid), Logf: func(format string, args ...any) {
		stageLog = append(stageLog, fmt.Sprintf(format, args...))
	}}
	dlopenAddr, err := FindDlopenAddr(pid)
	if err != nil {
		t.Fatalf("FindDlopenAddr: %v", err)
	}
	sc, err := GenerateDlopenShellcode(dlopenAddr, RTLDNow)
	if err != nil {
		t.Fatalf("GenerateDlopenShellcode: %v", err)
	}
	if err := inj.Inject(pid, sc, hooklibPath); err != nil {
		if errors.Is(err, unix.EPERM) {
			t.Skipf("ptrace denied: %v", err)
		}
		t.Fatalf("Inject into %d threads: %v", len(tids), err)
	}

	data, err := waitForLog(logPath, "constructor called")
	if !assert.NoError(t, err, "constructor must run in a multi-threaded target") {
		return
	}
	assert.Contains(t, string(data), fmt.Sprintf("pid %d", pid))

	// Every LWP must be ours no longer, and none may be left in a group-stop (T28).
	for _, tid := range tids {
		assert.Equal(t, "0", procField(t, tid, "TracerPid"), "tid %d still traced after Detach", tid)
		assert.NotContains(t, procField(t, tid, "State"), "T (stopped)", "tid %d left stopped after Detach", tid)
	}
	assert.NoError(t, unix.Kill(pid, 0), "target must survive injection")
	assert.Contains(t, strings.Join(stageLog, "\n"), "dlopen returned handle")
}

// T41: a target that is already job-control stopped (SIGSTOP) can be seized, its stop
// lifted with SIGCONT so the shellcode runs, and the original stopped state restored on
// Detach. The injection succeeds and the constructor is called.
func TestE2E_StoppedTarget(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hooklibPath := locateHooklib(t)
	logPath := "/tmp/go-ptrace-hook.log"
	_ = os.Remove(logPath)

	pid := startSleep(t)
	if err := unix.Kill(pid, unix.SIGSTOP); err != nil {
		t.Fatalf("SIGSTOP target: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	requireStateStopped(t, pid)

	inj := &Injector{Tracer: NewTracer(pid)}
	dlopenAddr, err := FindDlopenAddr(pid)
	if err != nil {
		t.Fatalf("FindDlopenAddr: %v", err)
	}
	sc, err := GenerateDlopenShellcode(dlopenAddr, RTLDNow)
	if err != nil {
		t.Fatalf("GenerateDlopenShellcode: %v", err)
	}
	err = inj.Inject(pid, sc, hooklibPath)
	if errors.Is(err, unix.EPERM) {
		t.Skipf("ptrace denied: %v", err)
	}
	require.NoError(t, err, "injection must succeed even though the target was SIGSTOP'ed (T41)")

	_, err = waitForLog(logPath, "constructor called")
	assert.NoError(t, err, "constructor must run even though the target was SIGSTOP'ed")
	assert.NoError(t, unix.Kill(pid, 0), "stopped target must survive injection")
	assert.Equal(t, "0", procField(t, pid, "TracerPid"), "target must not stay traced")

	// The target must be restored to the stopped state it had before injection.
	requirePollState(t, pid, "T", 500*time.Millisecond, "target must be restored to stopped state after injection")
}

// locateHooklib returns the absolute path of the example library, skipping when it was
// not built.
func locateHooklib(t *testing.T) string {
	t.Helper()
	cwd, _ := os.Getwd()
	hooklibPath, err := filepath.Abs(cwd + "/../../examples/hooklib/hooklib.so")
	if err != nil {
		t.Skipf("hooklib.so not found: %v", err)
	}
	if _, err := os.Stat(hooklibPath); os.IsNotExist(err) {
		t.Skipf("hooklib.so not built at %s (run 'make example')", hooklibPath)
	}
	return hooklibPath
}

// waitForLog polls path until it contains want, returning its contents.
func waitForLog(path, want string) ([]byte, error) {
	deadline := time.Now().Add(2 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(path)
		lastErr = err
		if err == nil && strings.Contains(string(data), want) {
			return data, nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("%q never appeared in %s", want, path)
}

// requireStateStopped asserts the process is currently job-control stopped.
func requireStateStopped(t *testing.T, pid int) {
	t.Helper()
	if state := procField(t, pid, "State"); !strings.HasPrefix(state, "T") {
		t.Fatalf("expected the target to be stopped before injection, state is %q", state)
	}
}

// requirePollState polls /proc/<pid>/status until State starts with want, or fails.
func requirePollState(t *testing.T, pid int, want string, timeout time.Duration, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if state := procField(t, pid, "State"); strings.HasPrefix(state, want) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%s: State=%q, want prefix %q", msg, procField(t, pid, "State"), want)
}

// T42: after injection and Detach, the target must not retain any anonymous rwxp region
// that the injector left behind. The injection allocates two anonymous rwxp regions
// (path string + shellcode); Unmap releases them.
func TestE2E_ScratchRegionsReleased(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hooklibPath := locateHooklib(t)
	logPath := "/tmp/go-ptrace-hook.log"
	_ = os.Remove(logPath)

	pid := startSleep(t)

	inj := &Injector{Tracer: NewTracer(pid)}
	dlopenAddr, err := FindDlopenAddr(pid)
	if err != nil {
		t.Fatalf("FindDlopenAddr: %v", err)
	}
	sc, err := GenerateDlopenShellcode(dlopenAddr, RTLDNow)
	if err != nil {
		t.Fatalf("GenerateDlopenShellcode: %v", err)
	}
	if err := inj.Inject(pid, sc, hooklibPath); err != nil {
		if errors.Is(err, unix.EPERM) {
			t.Skipf("ptrace denied: %v", err)
		}
		t.Fatalf("Inject: %v", err)
	}

	// Let the target settle after Detach.
	time.Sleep(100 * time.Millisecond)

	// Read maps and check no anonymous rwxp region exists.
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	require.NoError(t, err)
	anonRwxp := 0
	for _, m := range mappingsWithPerms(string(data), "rwxp") {
		if m.pathname == "" {
			anonRwxp++
		}
	}
	assert.Equal(t, 0, anonRwxp,
		"target must not retain anonymous rwxp regions after injection (T42); found %d", anonRwxp)

	assert.NoError(t, unix.Kill(pid, 0), "target must survive injection")
}
