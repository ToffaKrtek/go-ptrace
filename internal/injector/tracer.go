//go:build linux && amd64

package injector

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	pageSize = 4096
	wordSize = 8

	// syscallGate is "syscall; int3; nop*5" (8 bytes). int3 traps back to the tracer
	// right after the syscall retires, so RAX can be read and state restored.
	gateByteLen = 8
)

// sysCalls is the low-level seam the ptracer depends on. Everything that touches the
// kernel or /proc goes through it, so the ptracer can be unit-tested against a mock.
type sysCalls interface {
	// PtraceSeize attaches as the tracer of a thread without stopping it (PTRACE_SEIZE).
	PtraceSeize(pid int) error
	// PtraceInterrupt asks a seized thread to enter a ptrace group-stop (PTRACE_INTERRUPT).
	PtraceInterrupt(pid int) error
	PtraceDetach(pid int) error
	PtracePeekData(pid int, addr uintptr, out []byte) (int, error)
	PtracePeekText(pid int, addr uintptr, out []byte) (int, error)
	PtracePokeData(pid int, addr uintptr, data []byte) (int, error)
	PtracePokeText(pid int, addr uintptr, data []byte) (int, error)
	PtraceGetRegs(pid int, regs *unix.PtraceRegs) error
	PtraceSetRegs(pid int, regs *unix.PtraceRegs) error
	PtraceCont(pid int, sig int) error
	PtraceSetOptions(pid int, options int) error
	Wait4(pid int, status *unix.WaitStatus, options int, rusage *unix.Rusage) (int, error)
	// Kill sends sig to the target (used to lift an external job-control stop with
	// SIGCONT and to restore it with SIGSTOP, T41).
	Kill(pid int, sig int) error
	ListTIDs(pid int) ([]int, error)
	ReadMaps(pid int) ([]byte, error)
	// ReadStatus returns the contents of /proc/<pid>/status.
	ReadStatus(pid int) ([]byte, error)
	// ReadPtraceScope returns /proc/sys/kernel/yama/ptrace_scope (-1 when unavailable).
	ReadPtraceScope() (int, error)
}

// Tracer is the primitive interface the Injector orchestrates against. It reflects real
// ptrace semantics (T33): attach stops every LWP, memory is written/read directly, and
// remote execution goes through explicit syscall / shellcode entrypoints that restore
// the target's state.
type Tracer interface {
	Attach() error
	Detach() error
	MmapExec(size int) (uintptr, error)
	// Unmap releases a region previously returned by MmapExec (T42).
	Unmap(addr uintptr, size int) error
	WriteMem(addr uintptr, data []byte) error
	ReadMem(addr uintptr, data []byte) error
	RunShellcode(addr uintptr, arg uintptr) (uint64, error)
}

type ptracer struct {
	pid            int
	sys            sysCalls
	waitTimeout    time.Duration
	tids           []int
	savedRegs      *unix.PtraceRegs
	attached       bool
	osThreadLocked bool
	gateAddr       uintptr
	gateBackup     []byte
	jobStopped     bool // T41: target was externally SIGSTOP'ed when we attached
}

// DefaultWaitTimeout bounds how long the tracer waits for a wait4 event before giving up
// (T17). A hijacked target that never traps (e.g. shellcode that loops) would otherwise
// hang the tracer forever inside a blocking Wait4.
const DefaultWaitTimeout = 30 * time.Second

// TracerOption configures a Tracer created by NewTracer.
type TracerOption func(*ptracer)

// WithWaitTimeout overrides how long a single wait for a ptrace event may take.
// A non-positive value restores the unbounded (blocking) behaviour.
func WithWaitTimeout(d time.Duration) TracerOption {
	return func(p *ptracer) { p.waitTimeout = d }
}

// NewTracer creates a Tracer bound to the given PID.
func NewTracer(pid int, opts ...TracerOption) Tracer {
	p := &ptracer{pid: pid, sys: &unixSysCalls{}, waitTimeout: DefaultWaitTimeout}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

// Attach takes control of every LWP of the target (T13) using the PTRACE_SEIZE model
// (T28): seize each thread without disturbing it, ask each to stop with PTRACE_INTERRUPT,
// then wait for every group-stop (T8/T9). Once all LWPs are in ptrace-stop it arms
// PTRACE_O_EXITKILL so the target dies if we die (T15), and snapshots the leader's
// registers for later restoration.
//
// Why SEIZE instead of ATTACH: PTRACE_ATTACH stops a thread by queueing a real SIGSTOP,
// which the target may block, ignore or outlive — the tracer then waits for a stop that
// never arrives, and the process is left with a stray signal pending. SEIZE injects no
// signal at all, and PTRACE_INTERRUPT produces a ptrace group-stop that is reported with
// PTRACE_EVENT_STOP, which is what distinguishes it from a target's own signal stop.
//
// T27: ptrace is thread-bound — a tracee is owned by the OS thread that seized it, and
// PTRACE_SETOPTIONS / SETREGS / CONT on it are only valid from that same thread.
// LockOSThread pins the calling goroutine to one OS thread for the whole session; Detach
// releases it. Attach and Detach must therefore run on the same goroutine — Injector
// always defers Detach immediately after Attach.
func (p *ptracer) Attach() error {
	if p.attached {
		return errors.New("already attached")
	}
	runtime.LockOSThread()
	p.osThreadLocked = true

	if err := p.attachAll(); err != nil {
		p.unlockOSThread()
		return err
	}
	return nil
}

func (p *ptracer) attachAll() error {
	if err := p.precheck(); err != nil {
		return err
	}
	tids, err := p.sys.ListTIDs(p.pid)
	if err != nil {
		return fmt.Errorf("list tids: %w", err)
	}
	if len(tids) == 0 {
		return fmt.Errorf("no threads found for pid %d", p.pid)
	}
	// Recorded before the first request so detachAll can release whatever we grabbed.
	p.tids = tids

	if err := p.seizeAndStop(tids); err != nil {
		p.detachAll()
		return err
	}

	// EXITKILL is only accepted while the tracee is in ptrace-stop, hence after the
	// stops above; it stays best-effort per tracee and is not fatal to correctness.
	for _, tid := range tids {
		_ = p.sys.PtraceSetOptions(tid, unix.PTRACE_O_EXITKILL)
	}

	var regs unix.PtraceRegs
	if err := p.sys.PtraceGetRegs(p.pid, &regs); err != nil {
		p.detachAll()
		return fmt.Errorf("get regs: %w", err)
	}
	p.savedRegs = &regs
	p.attached = true
	return nil
}

// seizeAndStop seizes every LWP first and only then asks them to stop (T28). Seizing all
// threads before the first interrupt matters: with ATTACH a thread could keep running
// between "SIGSTOP queued" and "SIGSTOP noticed", and a thread created in that window is
// missed. Both requests are per-tid, so a failure leaves the already-seized threads
// traceable by us and detachable by detachAll.
func (p *ptracer) seizeAndStop(tids []int) error {
	for _, tid := range tids {
		if err := p.sys.PtraceSeize(tid); err != nil {
			return fmt.Errorf("seize tid %d: %w", tid, p.annotatePtraceError(tid, err))
		}
	}
	for _, tid := range tids {
		if err := p.sys.PtraceInterrupt(tid); err != nil {
			return fmt.Errorf("interrupt tid %d: %w", tid, p.annotatePtraceError(tid, err))
		}
	}
	for _, tid := range tids {
		if err := p.waitGroupStop(tid); err != nil {
			return fmt.Errorf("wait stop tid %d: %w", tid, err)
		}
	}
	return nil
}

// unlockOSThread releases the OS-thread pin taken by Attach, at most once.
func (p *ptracer) unlockOSThread() {
	if p.osThreadLocked {
		runtime.UnlockOSThread()
		p.osThreadLocked = false
	}
}

// Detach restores the syscall gate bytes and the leader's registers, then releases all
// LWPs. It is safe to call after a partial failure (T14) and must run on the same
// goroutine as Attach so the thread pin (T27) is released on the right thread.
//
// T41: if the target was externally SIGSTOP'ed, we wake it with SIGCONT to perform the
// injection; restore the stopped state so the target is left the way we found it.
func (p *ptracer) Detach() error {
	if !p.attached {
		return errors.New("not attached")
	}
	p.rollback()
	err := p.detachAll()
	p.unlockOSThread()
	if p.jobStopped {
		_ = p.sys.Kill(p.pid, int(unix.SIGSTOP))
	}
	return err
}

// detachTimeout bounds the extra effort detachAll spends on a thread that is seized but
// still running (T28).
const detachTimeout = 500 * time.Millisecond

// detachAll releases every thread we seized. The kernel only accepts PTRACE_DETACH from a
// ptrace-stop, so a thread we seized but never managed to stop answers ESRCH; such a
// thread is nudged with PTRACE_INTERRUPT and given a short grace period to report a stop
// before we retry (T28). A thread that is simply gone also answers ESRCH, which is not an
// error worth reporting.
func (p *ptracer) detachAll() error {
	var firstErr error
	for _, tid := range p.tids {
		err := p.sys.PtraceDetach(tid)
		if errors.Is(err, unix.ESRCH) {
			err = p.detachRunningThread(tid)
		}
		if err != nil && !errors.Is(err, unix.ESRCH) && firstErr == nil {
			firstErr = err
		}
	}
	p.tids = nil
	p.attached = false
	return firstErr
}

// detachRunningThread stops a seized-but-running thread and detaches it.
func (p *ptracer) detachRunningThread(tid int) error {
	if err := p.sys.PtraceInterrupt(tid); err != nil {
		return err
	}
	saved := p.waitTimeout
	if saved <= 0 || saved > detachTimeout {
		p.waitTimeout = detachTimeout
	}
	err := p.waitOn(tid, func(status unix.WaitStatus) error {
		if status.Stopped() {
			return nil
		}
		return statusError(status)
	})
	p.waitTimeout = saved
	if err != nil {
		return err
	}
	return p.sys.PtraceDetach(tid)
}

// precheck runs cheap diagnostics before PTRACE_SEIZE (T31) so that the usual failure
// modes stop with an actionable reason instead of a bare EPERM/ESRCH: the process is
// gone, it is a zombie, or another tracer already owns it.
func (p *ptracer) precheck() error {
	data, err := p.sys.ReadStatus(p.pid)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) {
			return fmt.Errorf("process %d does not exist", p.pid)
		}
		// An unreadable status proves nothing about traceability, so let the seize
		// itself decide rather than rejecting a possibly valid target.
		return nil
	}
	if state, ok := procStatusField(data, "State"); ok && strings.HasPrefix(state, "Z") {
		return fmt.Errorf("process %d is a zombie (%s); a defunct process cannot be injected", p.pid, state)
	}
	if field, ok := procStatusField(data, "TracerPid"); ok {
		if tracer, convErr := strconv.Atoi(field); convErr == nil && tracer > 0 {
			return fmt.Errorf("process %d is already traced by pid %d; stop the other debugger first", p.pid, tracer)
		}
	}
	// T41: a process that is job-control stopped (State "T") and not traced by anyone else
	// is stopped by an external SIGSTOP. We can seize and stop it, but the kernel will
	// bounce every PTRACE_CONT back into the group-stop until the job-control stop is
	// lifted with SIGCONT. Remember it so the hijack can lift it and Detach can restore it.
	if state, ok := procStatusField(data, "State"); ok && strings.HasPrefix(state, "T") {
		p.jobStopped = true
	}
	return nil
}

// annotatePtraceError explains a raw PTRACE_SEIZE / PTRACE_INTERRUPT failure (T31). The
// original errno is always wrapped, so callers can still match it with errors.Is.
func (p *ptracer) annotatePtraceError(tid int, err error) error {
	switch {
	case errors.Is(err, unix.EPERM):
		scope, scopeErr := p.sys.ReadPtraceScope()
		if scopeErr == nil && scope > 0 {
			return fmt.Errorf("%w: kernel.yama.ptrace_scope is %d, which only lets a parent trace its direct children; run as root or set it to 0", err, scope)
		}
		return fmt.Errorf("%w: permission denied; need CAP_SYS_PTRACE or to be the owner of tid %d", err, tid)
	case errors.Is(err, unix.ESRCH):
		return fmt.Errorf("%w: tid %d vanished before it could be stopped", err, tid)
	default:
		return err
	}
}

// procStatusField returns the trimmed value of a "Key:\tvalue" line in /proc/<pid>/status.
func procStatusField(status []byte, key string) (string, bool) {
	prefix := key + ":"
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(line[len(prefix):]), true
		}
	}
	return "", false
}

// rollback undoes any in-progress hijack: restores the gate bytes and the saved registers.
func (p *ptracer) rollback() {
	if p.gateAddr != 0 && p.gateBackup != nil {
		_, _ = p.sys.PtracePokeText(p.pid, p.gateAddr, p.gateBackup)
		p.gateAddr = 0
		p.gateBackup = nil
	}
	if p.savedRegs != nil {
		_ = p.sys.PtraceSetRegs(p.pid, p.savedRegs)
	}
}

// MmapExec allocates readable+writeable+executable anonymous memory inside the target
// via a remote mmap syscall (T1/T2/T20). Each call returns a fresh region, so the path
// string and the shellcode never share an address (T2). T21: failure is reported through
// error, not a MAP_FAILED sentinel.
func (p *ptracer) MmapExec(size int) (uintptr, error) {
	if !p.attached {
		return 0, errors.New("not attached")
	}
	if size <= 0 {
		return 0, errors.New("invalid mmap size: must be positive")
	}
	aligned := uint64((size + pageSize - 1) &^ (pageSize - 1))

	ret, err := p.remoteSyscall(unix.SYS_MMAP, [6]uint64{
		0, // addr: let the kernel choose
		aligned,
		unix.PROT_READ | unix.PROT_WRITE | unix.PROT_EXEC,
		unix.MAP_PRIVATE | unix.MAP_ANONYMOUS,
		^uint64(0), // fd = -1
		0,          // offset
	})
	if err != nil {
		return 0, err
	}
	if isSyscallError(ret) {
		return 0, fmt.Errorf("remote mmap failed: %w", syscallErrno(ret))
	}
	if ret == 0 {
		return 0, errors.New("remote mmap returned NULL")
	}
	return uintptr(ret), nil
}

// Unmap releases a region previously allocated by MmapExec (T42). Injection allocates one
// region for the library path and one for the shellcode; without releasing them every
// injection would leave two anonymous rwxp mappings behind in the target — a leak that
// grows with each run, and executable memory we never needed to keep. The size is rounded
// up the same way MmapExec rounds it, so the whole region is released.
func (p *ptracer) Unmap(addr uintptr, size int) error {
	if !p.attached {
		return errors.New("not attached")
	}
	if size <= 0 {
		return errors.New("invalid munmap size: must be positive")
	}
	aligned := uint64((size + pageSize - 1) &^ (pageSize - 1))

	ret, err := p.remoteSyscall(unix.SYS_MUNMAP, [6]uint64{
		uint64(addr),
		aligned,
		0, 0, 0, 0,
	})
	if err != nil {
		return err
	}
	// munmap returns 0 on success and -errno otherwise.
	if isSyscallError(ret) {
		return fmt.Errorf("remote munmap of 0x%x failed: %w", addr, syscallErrno(ret))
	}
	return nil
}

// WriteMem writes data into the target's memory (T19: a short write is an error).
func (p *ptracer) WriteMem(addr uintptr, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	n, err := p.sys.PtracePokeData(p.pid, addr, data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return fmt.Errorf("partial poke: wrote %d of %d bytes at 0x%x", n, len(data), addr)
	}
	return nil
}

// ReadMem reads data from the target's memory.
func (p *ptracer) ReadMem(addr uintptr, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	n, err := p.sys.PtracePeekData(p.pid, addr, data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return fmt.Errorf("partial peek: read %d of %d bytes at 0x%x", n, len(data), addr)
	}
	return nil
}

// RunShellcode hijacks the leader's RIP to the given executable address, passes arg in
// RDI, runs until the shellcode's int3 traps, captures RAX, and restores the registers.
// The caller must have already written the shellcode (with a trailing int3) at addr.
func (p *ptracer) RunShellcode(addr uintptr, arg uintptr) (uint64, error) {
	if !p.attached {
		return 0, errors.New("not attached")
	}
	var regs unix.PtraceRegs
	if err := p.sys.PtraceGetRegs(p.pid, &regs); err != nil {
		return 0, fmt.Errorf("get regs: %w", err)
	}
	orig := regs

	regs.Rip = uint64(addr)
	regs.Rdi = uint64(arg)
	// Clear the in-flight syscall state before hijacking. The target is typically
	// stopped inside a restartable syscall (e.g. clock_nanosleep) with
	// RAX = -ERESTART_RESTARTBLOCK and ORIG_RAX = <syscall nr>. On the next return
	// to user space the kernel's syscall-restart path would run
	// `regs->ax = NR_restart_syscall; regs->ip -= 2` (arch/x86/kernel/signal.c),
	// overwriting our hijack: execution would start at addr-2 (unmapped) and the
	// target would die with SIGSEGV. ORIG_RAX = -1 makes syscall_get_nr() report
	// "not in a syscall", disabling the restart entirely.
	regs.Orig_rax = ^uint64(0)
	if err := p.sys.PtraceSetRegs(p.pid, &regs); err != nil {
		return 0, fmt.Errorf("set regs: %w", err)
	}

	if err := p.sys.PtraceCont(p.pid, 0); err != nil {
		_ = p.sys.PtraceSetRegs(p.pid, &orig)
		return 0, fmt.Errorf("cont: %w", err)
	}
	if err := p.waitTrap(); err != nil {
		if isWaitTimeout(err) {
			_ = p.regainControl()
		}
		_ = p.sys.PtraceSetRegs(p.pid, &orig)
		return 0, err
	}

	var res unix.PtraceRegs
	if err := p.sys.PtraceGetRegs(p.pid, &res); err != nil {
		_ = p.sys.PtraceSetRegs(p.pid, &orig)
		return 0, fmt.Errorf("get regs after: %w", err)
	}
	if err := p.sys.PtraceSetRegs(p.pid, &orig); err != nil {
		return 0, fmt.Errorf("restore regs: %w", err)
	}
	return res.Rax, nil
}

// regainControlTimeout bounds the recovery attempt after a hijack that never trapped.
const regainControlTimeout = 2 * time.Second

// regainControl is the safety net for a hijack that never came back (T28). When the
// injected code wedges — a loop, a dlopen that blocks on a lock held by another thread —
// the target is left executing our RIP with its own registers restored afterwards, which
// is a corrupt process. PTRACE_INTERRUPT pulls it back into a group-stop so the caller can
// write the saved registers back and detach. Best-effort: whatever it returns, the caller
// still tries to restore the registers.
func (p *ptracer) regainControl() error {
	if err := p.sys.PtraceInterrupt(p.pid); err != nil {
		return fmt.Errorf("interrupt after timeout: %w", err)
	}
	saved := p.waitTimeout
	if saved <= 0 || saved > regainControlTimeout {
		p.waitTimeout = regainControlTimeout
	}
	err := p.waitOn(p.pid, func(status unix.WaitStatus) error {
		if status.Stopped() {
			return nil
		}
		return statusError(status)
	})
	p.waitTimeout = saved
	return err
}

// remoteSyscall sets up a syscall in the target via a temporary "syscall; int3" gate
// placed in an existing executable mapping, runs it, reads RAX, and restores everything.
func (p *ptracer) remoteSyscall(num uintptr, args [6]uint64) (uint64, error) {
	if err := p.ensureGate(); err != nil {
		return 0, err
	}

	var regs unix.PtraceRegs
	if err := p.sys.PtraceGetRegs(p.pid, &regs); err != nil {
		return 0, fmt.Errorf("get regs: %w", err)
	}
	orig := regs

	regs.Rip = uint64(p.gateAddr)
	regs.Rax = uint64(num)
	// Same syscall-restart guard as in RunShellcode: a stale ORIG_RAX from an
	// interrupted syscall would let the kernel rewind RIP by 2 on resume.
	regs.Orig_rax = ^uint64(0)
	regs.Rdi = args[0]
	regs.Rsi = args[1]
	regs.Rdx = args[2]
	regs.R10 = args[3]
	regs.R8 = args[4]
	regs.R9 = args[5]
	if err := p.sys.PtraceSetRegs(p.pid, &regs); err != nil {
		return 0, fmt.Errorf("set regs: %w", err)
	}

	if err := p.sys.PtraceCont(p.pid, 0); err != nil {
		_ = p.sys.PtraceSetRegs(p.pid, &orig)
		return 0, fmt.Errorf("cont: %w", err)
	}
	if err := p.waitTrap(); err != nil {
		if isWaitTimeout(err) {
			_ = p.regainControl()
		}
		_ = p.sys.PtraceSetRegs(p.pid, &orig)
		return 0, err
	}

	var res unix.PtraceRegs
	if err := p.sys.PtraceGetRegs(p.pid, &res); err != nil {
		_ = p.sys.PtraceSetRegs(p.pid, &orig)
		return 0, fmt.Errorf("get regs after: %w", err)
	}
	if err := p.sys.PtraceSetRegs(p.pid, &orig); err != nil {
		return 0, fmt.Errorf("restore regs: %w", err)
	}
	return res.Rax, nil
}

// ensureGate locates an executable mapping in the target and plants a "syscall; int3"
// gate there, backing up the original bytes (T10) so they can be restored on Detach.
func (p *ptracer) ensureGate() error {
	if p.gateAddr != 0 {
		return nil
	}
	addr, err := p.findExecAddr()
	if err != nil {
		return err
	}
	backup := make([]byte, gateByteLen)
	n, err := p.sys.PtracePeekText(p.pid, addr, backup)
	if err != nil {
		return fmt.Errorf("peek gate bytes: %w", err)
	}
	if n != gateByteLen {
		return fmt.Errorf("partial peek of gate bytes: %d", n)
	}
	gate := []byte{0x0f, 0x05, 0xcc, 0x90, 0x90, 0x90, 0x90, 0x90}
	if _, err := p.sys.PtracePokeText(p.pid, addr, gate); err != nil {
		return fmt.Errorf("poke gate: %w", err)
	}
	p.gateAddr = addr
	p.gateBackup = backup
	return nil
}

// findExecAddr returns a page-aligned start of an r-xp mapping in the target, used as the
// syscall gate location. All LWPs are stopped, so temporarily overwriting executable code
// is safe.
func (p *ptracer) findExecAddr() (uintptr, error) {
	data, err := p.sys.ReadMaps(p.pid)
	if err != nil {
		return 0, fmt.Errorf("read maps: %w", err)
	}
	return parseExecAddr(string(data))
}

// parseExecAddr scans maps content for the first r-xp region big enough for the gate.
func parseExecAddr(mapsData string) (uintptr, error) {
	for _, line := range strings.Split(mapsData, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[1] != "r-xp" {
			continue
		}
		var start, end uintptr
		if _, err := fmt.Sscanf(fields[0], "%x-%x", &start, &end); err != nil {
			continue
		}
		if end-start < gateByteLen {
			continue
		}
		return start, nil
	}
	return 0, errors.New("no executable (r-xp) mapping found in target")
}

// mapping is one line of /proc/<pid>/maps.
type mapping struct {
	start    uintptr
	end      uintptr
	perms    string
	pathname string
}

// parseMappings splits maps content into entries. Lines that cannot be parsed (the
// pseudo-regions whose format carries no pathname) are skipped.
func parseMappings(mapsData string) []mapping {
	var out []mapping
	for _, line := range strings.Split(mapsData, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		var m mapping
		if _, err := fmt.Sscanf(fields[0], "%x-%x", &m.start, &m.end); err != nil {
			continue
		}
		m.perms = fields[1]
		if len(fields) >= 6 {
			m.pathname = fields[5]
		}
		out = append(out, m)
	}
	return out
}

// mappingsWithPerms returns the entries whose permission string is exactly perms.
func mappingsWithPerms(mapsData, perms string) []mapping {
	var out []mapping
	for _, m := range parseMappings(mapsData) {
		if m.perms == perms {
			out = append(out, m)
		}
	}
	return out
}

// waitGroupStop waits for tid to enter a ptrace group-stop (T9/T28): either the stop our
// PTRACE_INTERRUPT produced (reported as SIGTRAP carrying PTRACE_EVENT_STOP) or the
// SIGSTOP group-stop of a thread that was already job-control stopped when we seized it.
//
// Before the interrupt lands a thread keeps reporting its own signals. Those are
// signal-delivery-stops, not the stop being waited for, so the signal is handed back with
// PTRACE_CONT and the wait continues: nothing pending is silently dropped, and a thread
// that is merely delivering a signal is never mistaken for a stopped one.
func (p *ptracer) waitGroupStop(tid int) error {
	return p.waitOn(tid, func(status unix.WaitStatus) error {
		switch {
		case isGroupStop(status):
			return nil
		case status.Stopped():
			return reinjectSignal{sig: int(status.StopSignal())}
		default:
			return statusError(status)
		}
	})
}

// waitTrap waits for the hijacked leader to hit the shellcode's trailing int3, which is a
// SIGTRAP signal-delivery-stop. A group-stop is rejected on purpose (T28): under the seize
// model WSTOPSIG reads SIGTRAP for "this thread is stopped" as well, and accepting it
// would make us read the registers of a thread that never ran the shellcode. An
// unexpected exit or fatal signal is reported distinctly (T18).
//
// T41: when the target was externally SIGSTOP'ed, every PTRACE_CONT bounces it back into a
// group-stop until the job-control stop is lifted. For that case the group-stop is not an
// error but a signal to send SIGCONT and resume, and the SIGCONT we inject then surfaces as
// its own signal-delivery-stop that must be handed back so the thread runs the shellcode.
func (p *ptracer) waitTrap() error {
	// T41: a job-control stop is lifted once. The first group-stop the hijacked thread
	// reports is the kernel bouncing it back into the stop, so we send SIGCONT. The
	// wake then surfaces as further group-stops and a SIGCONT signal-delivery-stop; those
	// must only be resumed with PTRACE_CONT(0), never re-lifted, or the SIGCONT storm
	// keeps the thread cycling in group-stop forever.
	lifted := false
	return p.waitOn(p.pid, func(status unix.WaitStatus) error {
		switch {
		case status.Stopped() && status.StopSignal() == unix.SIGTRAP && !isGroupStop(status):
			return nil
		case p.jobStopped && isGroupStop(status):
			if lifted {
				return continueGroupStop{}
			}
			lifted = true
			return resumeGroupStop{}
		case p.jobStopped && status.Stopped() && status.StopSignal() == unix.SIGCONT:
			// Suppress the SIGCONT we injected: CONT(0) drops it and resumes the thread.
			return reinjectSignal{sig: 0}
		default:
			return statusError(status)
		}
	})
}

// ptraceEvent returns the PTRACE_EVENT_* code carried in the high bytes of a wait status.
func ptraceEvent(status unix.WaitStatus) int { return int(uint32(status) >> 16) }

// isGroupStop reports a ptrace group-stop. Both stops of the seize model carry
// PTRACE_EVENT_STOP: the one generated by PTRACE_INTERRUPT (SIGTRAP) and the SIGSTOP
// group-stop of an already-stopped target. A plain signal-delivery-stop carries no event
// bits — that is also how PTRACE_ATTACH reported its injected SIGSTOP, which is why the
// event and not the signal number is what identifies a stop we caused ourselves.
func isGroupStop(status unix.WaitStatus) bool {
	return status.Stopped() && ptraceEvent(status) == unix.PTRACE_EVENT_STOP
}

// reinjectSignal is returned by a wait condition to tell waitOn to hand the signal back to
// the thread and keep waiting for the event it is actually looking for.
type reinjectSignal struct{ sig int }

func (r reinjectSignal) Error() string {
	return fmt.Sprintf("signal %v delivered; resuming", unix.Signal(r.sig))
}

// resumeGroupStop is returned by a wait condition when the thread is bouncing into a
// group-stop due to an external job-control stop (T41). waitOn responds by sending
// SIGCONT to the target (lifting the job stop) and then PTRACE_CONT(0), then keeps
// waiting for the real event.
type resumeGroupStop struct{}

func (resumeGroupStop) Error() string {
	return "external job-control stop; lifting with SIGCONT"
}

// continueGroupStop is returned by a wait condition when the thread reports a
// "group-stop ended" notification (PTRACE_EVENT_STOP carrying SIGTRAP after a SIGCONT
// wake, T41). Unlike resumeGroupStop, no SIGCONT is sent — the job-control stop is
// already lifted; we simply PTRACE_CONT(0) and keep waiting for the real trap.
type continueGroupStop struct{}

func (continueGroupStop) Error() string {
	return "group-stop ended; continuing"
}

// Polling bounds for the non-blocking wait loop (T17).
const (
	waitPollMinInterval = 20 * time.Microsecond
	waitPollMaxInterval = 2 * time.Millisecond
)

// waitOn polls Wait4 for one specific tid until cond is satisfied, cond asks for a signal
// to be reinjected, or the configured wait timeout expires (T17).
//
// Waiting on the tid rather than on the process leader is what makes a multi-threaded
// target work (T40): a thread's stop status can only be reaped by a wait on that tid, so
// waiting for the leader while a *different* LWP is expected to stop just spins until the
// timeout fires.
//
// WNOHANG is used on purpose: a target that never reports the expected event (shellcode
// that loops instead of hitting the trailing int3, a wedged remote syscall) then yields a
// timeout error rather than hanging the tracer forever in an uninterruptible blocking
// wait. A waitTimeout <= 0 restores the classic blocking behaviour.
func (p *ptracer) waitOn(tid int, cond func(unix.WaitStatus) error) error {
	var status unix.WaitStatus
	var deadline time.Time
	timed := p.waitTimeout > 0
	if timed {
		deadline = time.Now().Add(p.waitTimeout)
	}
	interval := waitPollMinInterval

	timedOut := func() bool {
		return timed && !time.Now().Before(deadline)
	}

	for {
		options := 0
		if timed {
			options = unix.WNOHANG
		}
		pid, err := p.sys.Wait4(tid, &status, options, nil)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				if timedOut() {
					return newWaitTimeoutError(tid, p.waitTimeout)
				}
				continue
			}
			return err
		}
		if pid == 0 {
			// WNOHANG: nothing changed state yet.
			if timedOut() {
				return newWaitTimeoutError(tid, p.waitTimeout)
			}
			time.Sleep(interval)
			if interval < waitPollMaxInterval {
				interval *= 2
				if interval > waitPollMaxInterval {
					interval = waitPollMaxInterval
				}
			}
			continue
		}
		err = cond(status)
		var rj reinjectSignal
		if errors.As(err, &rj) {
			if err := p.sys.PtraceCont(tid, rj.sig); err != nil {
				return fmt.Errorf("resume tid %d with signal %v: %w", tid, unix.Signal(rj.sig), err)
			}
			continue
		}
		var rg resumeGroupStop
		if errors.As(err, &rg) {
			// T41: lift the job-control stop and resume.
			if err := p.sys.Kill(p.pid, int(unix.SIGCONT)); err != nil {
				return fmt.Errorf("lift job-control stop: %w", err)
			}
			if err := p.sys.PtraceCont(tid, 0); err != nil {
				return fmt.Errorf("resume after lift: %w", err)
			}
			continue
		}
		var cg continueGroupStop
		if errors.As(err, &cg) {
			// T41: the job-control stop is already lifted; just resume the thread.
			if err := p.sys.PtraceCont(tid, 0); err != nil {
				return fmt.Errorf("resume after group-stop: %w", err)
			}
			continue
		}
		return err
	}
}

// waitTimeoutError marks a wait that gave up (T17). The type lets a hijack tell "the
// target never came back" apart from "the target died", which is exactly what decides
// whether regainControl should try to pull the tracee out of the injected code.
type waitTimeoutError struct {
	tid     int
	timeout time.Duration
}

func (e *waitTimeoutError) Error() string {
	return fmt.Sprintf("timeout after %s waiting for tid %d to report a ptrace event; the target may be wedged inside the injected code", e.timeout, e.tid)
}

func newWaitTimeoutError(tid int, timeout time.Duration) error {
	return &waitTimeoutError{tid: tid, timeout: timeout}
}

func isWaitTimeout(err error) bool {
	var t *waitTimeoutError
	return errors.As(err, &t)
}

func statusError(status unix.WaitStatus) error {
	switch {
	case status.Exited():
		return fmt.Errorf("target exited with status %d", status.ExitStatus())
	case status.Signaled():
		return fmt.Errorf("target terminated by signal %v", status.Signal())
	case isGroupStop(status):
		return fmt.Errorf("unexpected group-stop (signal %v): the thread is stopped instead of running the injected code", status.StopSignal())
	case status.Stopped():
		return fmt.Errorf("unexpected stop signal %v", status.StopSignal())
	default:
		return errors.New("target in unexpected wait state")
	}
}

// isSyscallError reports whether a raw syscall return encodes -errno (values in the
// last 4095 of the address space).
func isSyscallError(ret uint64) bool {
	return ret >= ^uint64(4095) // 0xFFFFFFFFFFFFF000 == (uint64)(-4096)
}

func syscallErrno(ret uint64) error {
	return unix.Errno(-int64(ret))
}

// listTIDs reads /proc/<pid>/task and returns the numeric thread ids in ascending order.
func listTIDs(pid int) ([]int, error) {
	dir := filepath.Join("/proc", strconv.Itoa(pid), "task")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	tids := make([]int, 0, len(entries))
	for _, e := range entries {
		tid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		tids = append(tids, tid)
	}
	sort.Ints(tids)
	return tids, nil
}
