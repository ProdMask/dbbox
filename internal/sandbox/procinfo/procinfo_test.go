package procinfo

import (
	"encoding/binary"
	"net"
	"os"
	"runtime"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

func TestInspectSelfAndIsAlive(t *testing.T) {
	pid := os.Getpid()
	info, err := Inspect(pid)
	if err != nil {
		t.Fatalf("Inspect(%d) failed: %v", pid, err)
	}
	if !info.Alive {
		t.Fatalf("expected current process %d to be alive", pid)
	}
	if info.StartID == "" {
		t.Fatal("expected a start id")
	}
	if info.ExePath == "" || info.ExeBase == "" {
		t.Fatalf("expected non-empty ExePath and ExeBase, got path=%q base=%q", info.ExePath, info.ExeBase)
	}

	if !IsAlive(pid, info.StartID) {
		t.Fatalf("IsAlive with the exact start id returned false")
	}
	if IsAlive(pid, info.StartID+"0") || IsAlive(pid, "") {
		t.Fatalf("IsAlive with another start id or none must return false")
	}
	if IsAlive(0, "") || IsAlive(-1, "") {
		t.Fatalf("IsAlive with non-positive PID must return false")
	}
}

func TestListenerPIDAndVerifySocketOwner(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	defer func() { _ = ln.Close() }()

	port := ln.Addr().(*net.TCPAddr).Port
	gotPID, err := ListenerPID(port)
	if err != nil {
		t.Fatalf("ListenerPID(%d) failed: %v", port, err)
	}
	if gotPID != os.Getpid() {
		t.Fatalf("ListenerPID(%d) = %d, want %d", port, gotPID, os.Getpid())
	}

	if err := VerifySocketOwner(os.Getpid(), port); err != nil {
		t.Fatalf("VerifySocketOwner(self, %d) failed: %v", port, err)
	}
	if err := VerifySocketOwner(os.Getpid()+999999, port); sandbox.ExitCode(err) != sandbox.ExitRefusal {
		t.Fatalf("expected ExitRefusal for wrong PID, got err=%v code=%d", err, sandbox.ExitCode(err))
	}

	_ = ln.Close()

	// After closing the listener, ListenerPID must return (0, nil).
	afterPID, err := ListenerPID(port)
	if err != nil {
		t.Fatalf("ListenerPID(%d) after close failed: %v", port, err)
	}
	if afterPID != 0 {
		t.Fatalf("ListenerPID(%d) after close = %d, want 0", port, afterPID)
	}
}

func TestVerifyTier1AndTier2RefuseBenignProcess(t *testing.T) {
	info, err := Inspect(os.Getpid())
	if err != nil {
		t.Fatalf("Inspect(self) failed: %v", err)
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	defer func() { _ = ln.Close() }()
	port := ln.Addr().(*net.TCPAddr).Port

	rt := sandbox.RuntimeState{
		DBPID:     info.PID,
		DBStartID: info.StartID,
		Port:      port,
		DataDir:   t.TempDir(),
	}

	// Wrong expected executable must be refused with ExitRefusal (3) by both tiers.
	if err := VerifyTier1PreSQL(rt, []string{"mysqld", "mariadbd"}); sandbox.ExitCode(err) != sandbox.ExitRefusal {
		t.Fatalf("VerifyTier1PreSQL wrong exe: want ExitRefusal (3), got code=%d err=%v", sandbox.ExitCode(err), err)
	}
	if err := VerifyTier2ForceKill(rt, []string{"mysqld", "mariadbd"}, rt.DataDir); sandbox.ExitCode(err) != sandbox.ExitRefusal {
		t.Fatalf("VerifyTier2ForceKill wrong exe: want ExitRefusal (3), got code=%d err=%v", sandbox.ExitCode(err), err)
	}

	// Matching exe + listener + create time passes Tier 1.
	if err := VerifyTier1PreSQL(rt, []string{info.ExeBase}); err != nil {
		t.Fatalf("VerifyTier1PreSQL matching self failed: %v", err)
	}

	// Another or an unknown start id must be refused with ExitRefusal (3) by both tiers.
	for _, startID := range []string{info.StartID + "0", ""} {
		other := rt
		other.DBStartID = startID
		if err := VerifyTier1PreSQL(other, []string{info.ExeBase}); sandbox.ExitCode(err) != sandbox.ExitRefusal {
			t.Fatalf("VerifyTier1PreSQL start id %q: want ExitRefusal (3), got code=%d err=%v", startID, sandbox.ExitCode(err), err)
		}
		if err := VerifyTier2ForceKill(other, []string{info.ExeBase}, rt.DataDir); sandbox.ExitCode(err) != sandbox.ExitRefusal {
			t.Fatalf("VerifyTier2ForceKill start id %q: want ExitRefusal (3), got code=%d err=%v", startID, sandbox.ExitCode(err), err)
		}
	}

	// Matching exe without matching --datadir in cmdline must be refused by Tier 2.
	if err := VerifyTier2ForceKill(rt, []string{info.ExeBase}, rt.DataDir); sandbox.ExitCode(err) != sandbox.ExitRefusal {
		t.Fatalf("VerifyTier2ForceKill missing --datadir: want ExitRefusal (3), got code=%d err=%v", sandbox.ExitCode(err), err)
	}
}

func TestAvailableRAMAndCPUAffinity(t *testing.T) {
	ramMB, err := AvailableRAMMB()
	if err != nil {
		t.Fatalf("AvailableRAMMB failed: %v", err)
	}
	if ramMB <= 0 {
		t.Fatalf("expected AvailableRAMMB > 0, got %d", ramMB)
	}

	cpus, err := IntersectCPUAffinity(0)
	if err != nil || cpus != nil {
		t.Fatalf("IntersectCPUAffinity(0) = (%v, %v), want (nil, nil)", cpus, err)
	}

	cpus, err = IntersectCPUAffinity(2)
	if err != nil {
		t.Fatalf("IntersectCPUAffinity(2) failed: %v", err)
	}
	if runtime.GOOS == "darwin" {
		if cpus != nil {
			t.Fatalf("expected nil CPU affinity on darwin, got %v", cpus)
		}
	} else {
		if len(cpus) == 0 || len(cpus) > 2 {
			t.Fatalf("expected 1..2 CPUs from IntersectCPUAffinity(2), got %v", cpus)
		}
	}
}

func TestCrossPlatformParsers(t *testing.T) {
	// Linux /proc/<pid>/stat with spaces and nested parens in comm.
	statLine := []byte("4242 (my (weird) db) S 1 4242 4242 0 -1 4194304 100 0 0 0 10 5 0 0 20 0 12 0 987654 12345 678\n")
	state, ticks, err := parseLinuxProcStat(statLine)
	if err != nil {
		t.Fatalf("parseLinuxProcStat failed: %v", err)
	}
	if state != 'S' || ticks != 987654 {
		t.Fatalf("parseLinuxProcStat = (%c, %d), want ('S', 987654)", state, ticks)
	}

	// Linux /proc/net/tcp parsing for 127.0.0.1:23102 (0x5A3E) and 0.0.0.0:23102.
	tcpSample := []byte(
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
			"   0: 0100007F:5A3E 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 55501 1 00000000\n" +
			"   1: 00000000:5A3E 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 55502 1 00000000\n" +
			"   2: 0100007F:5A3E 0100007F:9999 01 00000000:00000000 00:00000000 00000000  1000        0 55503 1 00000000\n",
	)
	exact, any := parseLinuxProcNetTCP(tcpSample, 23102, "0100007F")
	if len(exact) != 1 || exact[0] != "55501" || len(any) != 1 || any[0] != "55502" {
		t.Fatalf("parseLinuxProcNetTCP = (exact=%v, any=%v), want ([55501], [55502])", exact, any)
	}

	// Darwin kern.procargs2 binary payload.
	var raw []byte
	argcBuf := make([]byte, 4)
	binary.LittleEndian.PutUint32(argcBuf, 3)
	raw = append(raw, argcBuf...)
	raw = append(raw, []byte("/opt/mysql/bin/mysqld\x00\x00\x00\x00")...)
	raw = append(raw, []byte("/opt/mysql/bin/mysqld\x00--no-defaults\x00--datadir=/tmp/dbbox/data\x00HOME=/tmp\x00")...)
	execPath, argv, err := parseDarwinProcArgs2(raw)
	if err != nil {
		t.Fatalf("parseDarwinProcArgs2 failed: %v", err)
	}
	if execPath != "/opt/mysql/bin/mysqld" || len(argv) != 3 || argv[2] != "--datadir=/tmp/dbbox/data" {
		t.Fatalf("parseDarwinProcArgs2 = (%q, %v)", execPath, argv)
	}

	// Darwin lsof listener parser prefers 127.0.0.1 over *.
	lsofOut := []byte("p100\nn*:23102\np200\nn127.0.0.1:23102\n")
	if got := parseDarwinLsofListeners(lsofOut, 23102); got != 200 {
		t.Fatalf("parseDarwinLsofListeners = %d, want 200", got)
	}

	// Meminfo & vm_stat parsers.
	memMB, err := parseLinuxMeminfoAvailableMB([]byte("MemTotal:       16384000 kB\nMemAvailable:    8388608 kB\n"))
	if err != nil || memMB != 8192 {
		t.Fatalf("parseLinuxMeminfoAvailableMB = (%d, %v), want (8192, nil)", memMB, err)
	}
	vmMB, err := parseDarwinVMStatAvailableMB([]byte("Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free: 65536.\nPages inactive: 65536.\n"))
	if err != nil || vmMB != 2048 {
		t.Fatalf("parseDarwinVMStatAvailableMB = (%d, %v), want (2048, nil)", vmMB, err)
	}

	// Cmdline --datadir matching (both --datadir=val and --datadir val forms,
	// using last-flag-wins semantics matching MySQL/MariaDB).
	dd := t.TempDir()
	otherDD := t.TempDir()
	if !cmdlineHasDataDir([]string{"mysqld", "--no-defaults", "--datadir=" + dd}, dd) {
		t.Fatalf("expected --datadir= form to match")
	}
	if !cmdlineHasDataDir([]string{"mariadbd", "--datadir", dd}, dd) {
		t.Fatalf("expected --datadir <path> form to match")
	}
	if cmdlineHasDataDir([]string{"mysqld", "--datadir=" + otherDD}, dd) {
		t.Fatalf("expected mismatched --datadir to fail")
	}
	if cmdlineHasDataDir([]string{"mysqld", "--datadir=" + dd, "--datadir=" + otherDD}, dd) {
		t.Fatalf("expected last-flag-wins to reject overridden --datadir=")
	}
	if cmdlineHasDataDir([]string{"mysqld", "--datadir=" + dd, "--datadir", otherDD}, dd) {
		t.Fatalf("expected last-flag-wins to reject overridden --datadir <path>")
	}
	if !cmdlineHasDataDir([]string{"mysqld", "--datadir=" + otherDD, "--datadir=" + dd}, dd) {
		t.Fatalf("expected last-flag-wins to accept final matching --datadir=")
	}
	if !cmdlineHasDataDir([]string{"mysqld", "--datadir", otherDD, "--datadir", dd}, dd) {
		t.Fatalf("expected last-flag-wins to accept final matching --datadir <path>")
	}

	// Nonexistent PID must report Alive=false with nil error.
	deadInfo, err := Inspect(99999991)
	if err != nil {
		t.Fatalf("Inspect(deadPID) returned unexpected error: %v", err)
	}
	if deadInfo.Alive {
		t.Fatalf("expected nonexistent PID to have Alive=false")
	}
}
