// Package standin lets a test program play a MariaDB server, so that tests can start
// sandboxes without a download.
package standin

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// SlowStartEnv, when it is set, makes the server take its time before it is ready.
const SlowStartEnv = "DBBOX_TEST_SLOW_START"

// LateShutdownEnv makes the server answer SHUTDOWN after this time, and then end.
const LateShutdownEnv = "DBBOX_TEST_LATE_SHUTDOWN"

// Engine makes a folder that looks like a MariaDB server, version 11.8.10. Its
// programs are this test program under other names, see Main.
func Engine(t testing.TB) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"mariadbd", "mariadb-install-db", "mariadb"} {
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		to := filepath.Join(dir, "bin", name)
		if os.Link(self, to) == nil {
			continue
		}
		program, err := os.ReadFile(self)
		if err == nil {
			err = os.WriteFile(to, program, 0o755)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// FreePort returns a port that nobody listens on. It is not from the range that the
// system takes for connections, nor from that of dbbox: it has to stay free for a while.
func FreePort(t testing.TB) int {
	t.Helper()
	for range 100 {
		port := 10000 + rand.IntN(13000)
		ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			_ = ln.Close()
			return port
		}
	}
	t.Fatal("no free port")
	return 0
}

// Warnings returns warnings without the one about a long path, which depends on the
// temp folder of the computer.
func Warnings(warnings []string) []string {
	return slices.DeleteFunc(slices.Clone(warnings), func(w string) bool {
		return strings.HasPrefix(w, "Windows datadir path ")
	})
}

// Main plays the program that this process was started as. TestMain must call it in
// packages that use Engine, after RunIfSupervisor.
func Main() {
	switch strings.TrimSuffix(strings.ToLower(filepath.Base(os.Args[0])), ".exe") {
	case "mariadb-install-db":
		if err := os.WriteFile(filepath.Join(arg("datadir"), "ibdata1"), make([]byte, 4096), 0o600); err != nil {
			os.Exit(1)
		}
	case "mariadb":
		dump, _ := io.ReadAll(os.Stdin)
		if strings.Contains(string(dump), "no such command") {
			fmt.Fprintln(os.Stderr, "ERROR 1064 (42000) at line 1: You have an error in your SQL syntax")
			os.Exit(1)
		}
	case "mariadbd":
		if err := server(); err != nil {
			fmt.Fprintln(os.Stderr, "[ERROR]", err)
			os.Exit(1)
		}
	default:
		return
	}
	os.Exit(0)
}

func arg(name string) string {
	for _, a := range os.Args[1:] {
		if value, ok := strings.CutPrefix(a, "--"+name+"="); ok {
			return value
		}
	}
	return ""
}

// server speaks as much of the MySQL protocol as dbbox needs. Like a real one it
// refuses wrong passwords: another test run may try the same port.
func server() error {
	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Println("mariadbd  Ver 11.8.10-MariaDB for a test on x86_64 (stand-in)")
		return nil
	}
	if os.Getenv(SlowStartEnv) != "" {
		time.Sleep(30 * time.Second)
	}
	initSQL, err := os.ReadFile(arg("init-file"))
	if err != nil {
		return err
	}
	owner := regexp.MustCompile(`VALUES \(1, '([^']+)'\)`).FindStringSubmatch(string(initSQL))
	if owner == nil {
		return fmt.Errorf("no owner in %s", initSQL)
	}
	passwords := map[string]string{}
	for _, m := range regexp.MustCompile(`CREATE USER IF NOT EXISTS '([^']+)'@'[^']+' IDENTIFIED BY '([^']+)'`).FindAllStringSubmatch(string(initSQL), -1) {
		passwords[m[1]] = m[2]
	}

	stop := make(chan struct{})
	shutdown := sync.OnceFunc(func() { close(stop) })
	term := make(chan os.Signal, 1)
	signal.Notify(term, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-term
		shutdown()
	}()
	addresses := map[string]string{"tcp": "127.0.0.1:" + arg("port")}
	if socket := arg("socket"); socket != "" {
		addresses["unix"] = socket
	}
	for network, address := range addresses {
		ln, err := net.Listen(network, address)
		if err != nil {
			return fmt.Errorf("Can't start server: Bind on TCP/IP port: Address already in use: %w", err)
		}
		defer func() { _ = ln.Close() }()
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go session{conn: conn, r: bufio.NewReader(conn), owner: owner[1], passwords: passwords, shutdown: shutdown}.serve()
			}
		}()
	}
	<-stop
	fmt.Fprintln(os.Stderr, "[Note] mariadbd: Shutdown complete")
	return nil
}

type session struct {
	conn      net.Conn
	r         *bufio.Reader
	owner     string
	passwords map[string]string
	shutdown  func()
}

func (c session) serve() {
	defer func() { _ = c.conn.Close() }()
	hello := append([]byte{10}, "11.8.10-MariaDB\x00\x01\x00\x00\x00abcdefgh\x00"...)
	const caps = 1 | 2 | 4 | 8 | 0x200 | 0x2000 | 0x8000 | 0x80000
	hello = append(hello, caps&0xff, caps>>8&0xff, 45, 2, 0, caps>>16, 0, 21)
	hello = append(hello, "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x0012345678ABCD\x00mysql_native_password\x00"...)
	c.write(0, hello)
	if !c.allowed(c.read()) {
		c.write(2, []byte("\xff\x15\x04#28000Access denied"))
		return
	}
	ok := []byte{0, 0, 0, 2, 0, 0, 0}
	c.write(2, ok)
	for {
		command := c.read()
		if len(command) == 0 || command[0] == 1 { // quit
			return
		}
		query := string(command[1:])
		switch {
		case strings.Contains(query, "@@datadir"):
			c.rows(1, []string{arg("datadir")})
		case strings.Contains(query, "owner_id"):
			c.rows(1, []string{c.owner})
		case strings.HasPrefix(query, "SHOW GLOBAL STATUS"):
			c.rows(2, []string{"Threads_connected", "1"}, []string{"Questions", "1"})
		case query == "SHUTDOWN":
			late, _ := time.ParseDuration(os.Getenv(LateShutdownEnv))
			time.Sleep(late)
			c.write(1, ok)
			c.shutdown()
			return
		default:
			c.write(1, ok)
		}
	}
}

// allowed checks the answer to the greeting: 32 bytes of settings, the user, and
// the password mixed with the 20 random bytes of the greeting.
func (c session) allowed(answer []byte) bool {
	if len(answer) < 32 {
		return false
	}
	user, rest, _ := bytes.Cut(answer[32:], []byte{0})
	password, known := c.passwords[string(user)]
	if !known || len(rest) < 21 {
		return false
	}
	once := sha1.Sum([]byte(password))
	twice := sha1.Sum(once[:])
	mixed := sha1.Sum(append([]byte("abcdefgh12345678ABCD"), twice[:]...))
	for i := range mixed {
		mixed[i] ^= once[i]
	}
	return bytes.Equal(mixed[:], rest[1:21])
}

func (c session) read() []byte {
	var head [4]byte
	if _, err := io.ReadFull(c.r, head[:]); err != nil {
		return nil
	}
	head[3] = 0 // a counter
	packet := make([]byte, binary.LittleEndian.Uint32(head[:]))
	if _, err := io.ReadFull(c.r, packet); err != nil {
		return nil
	}
	return packet
}

func (c session) write(number byte, packet []byte) {
	head := binary.LittleEndian.AppendUint32(nil, uint32(len(packet)))
	head[3] = number
	_, _ = c.conn.Write(append(head, packet...))
}

func (c session) rows(columns int, rows ...[]string) {
	number := byte(1)
	send := func(packet []byte) {
		c.write(number, packet)
		number++
	}
	end := []byte{0xfe, 0, 0, 2, 0}
	send([]byte{byte(columns)})
	for range columns {
		send([]byte("\x03def\x00\x00\x00\x01c\x01c\x0c\x2d\x00\x00\x04\x00\x00\xfd\x00\x00\x00\x00\x00"))
	}
	send(end)
	for _, row := range rows {
		var packet []byte
		for _, value := range row {
			packet = append(append(packet, byte(len(value))), value...)
		}
		send(packet)
	}
	send(end)
}
