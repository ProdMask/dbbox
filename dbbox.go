package dbbox

import (
	"context"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/manager"
)

// RunIfSupervisor must be the first call in main, or in TestMain for tests. In a
// copy of the program that was started to watch a sandbox it does that work and
// ends the process. Otherwise it returns at once.
func RunIfSupervisor() { manager.RunIfSupervisor() }

// Version returns the version of this module, "0.0.0-dev" when it is not known.
func Version() string {
	info, _ := debug.ReadBuildInfo()
	return moduleVersion(info)
}

func moduleVersion(info *debug.BuildInfo) string {
	if info != nil {
		for _, m := range append([]*debug.Module{&info.Main}, info.Deps...) {
			if m.Path == "github.com/ProdMask/dbbox" && m.Version != "" && m.Version != "(devel)" {
				return m.Version
			}
		}
	}
	return sandbox.Version
}

// Options configures New. The zero value uses the folders of the dbbox command,
// so both see the same sandboxes.
type Options struct {
	// StateDir is the folder for the sandboxes and their data. Give your program
	// its own if its sandboxes should not mix with others.
	StateDir string
	// CacheDir is the folder for downloaded servers. Several programs can share it.
	CacheDir string
	// RuntimeDir is the folder for Unix sockets. It needs a short path.
	RuntimeDir string
	// MirrorURL is a server of your own that has the archives. They are checked
	// all the same.
	MirrorURL string
	// Offline forbids downloads.
	Offline bool
	// LoadGate decides whether the dump in UpOptions.From may be loaded. nil allows
	// every dump.
	LoadGate LoadGate
	// Progress gets messages for people: slow steps such as a download, warnings,
	// and the end of the server log when a start fails. Often os.Stderr. It can be
	// used by several goroutines at once. nil means no messages.
	Progress io.Writer
}

// LoadGate checks a dump before it is loaded, for example for personal data. An
// error refuses the dump, and nothing is created. A dump file that changes between the
// check and the load is refused, too. For standard input and for pipes dumpPath is "-":
// the gate can't read that dump, only decide whether it is allowed.
//
// Up and Run ask the gate for every dump in UpOptions.From, whatever opts says, and
// so do the commands up and run for --from. Nothing else asks it: the commands sql
// and exec, and everybody who has a connection string with a password, can write
// anything into a sandbox. Sandbox.Provenance is "modified" after that.
//
// An Up that the gate itself calls for the same sandbox fails with ReasonBusy, and
// waits for ever without the ctx of the gate.
type LoadGate func(ctx context.Context, dumpPath string, opts GateOptions) (GateResult, error)

// GateOptions is what the user asks for. Only the LoadGate gives it a meaning.
type GateOptions struct {
	EvidencePath  string // a file that proves where the dump comes from
	AllowUnmasked bool   // load the dump although the check warns
	NoScan        bool   // load the dump without a scan
}

// GateResult is the answer of a LoadGate that allows a dump.
type GateResult struct {
	// Provenance is a short text about the dump, at most 64 bytes in one line.
	// Sandbox.Provenance shows it until DSN or Env, or one of the commands, gives
	// out an account that can write; then it is "modified".
	Provenance string
}

// Manager starts, stops and saves sandboxes. Make one with New. Several
// goroutines, and several programs, can work with the same folders at once.
type Manager struct{ m *manager.Manager }

// New returns a Manager. It creates the state and the cache folder if needed.
func New(opts Options) (*Manager, error) {
	in := sandbox.Options{
		StateDir:   opts.StateDir,
		CacheDir:   opts.CacheDir,
		RuntimeDir: opts.RuntimeDir,
		MirrorURL:  opts.MirrorURL,
		Offline:    opts.Offline,
		Progress:   opts.Progress,
	}
	if gate := opts.LoadGate; gate != nil {
		in.LoadGate = func(ctx context.Context, dumpPath string, o sandbox.GateOptions) (sandbox.GateResult, error) {
			res, err := gate(ctx, dumpPath, GateOptions(o))
			return sandbox.GateResult{Provenance: sandbox.Provenance(res.Provenance)}, err
		}
	}
	m, err := manager.New(in)
	if err != nil {
		return nil, publicError(context.Background(), err)
	}
	if opts.Progress != nil {
		m.Warn = func(msg string) { fmt.Fprintf(opts.Progress, "warning: %s\n", msg) }
	}
	return &Manager{m: m}, nil
}

// check is the first step of every call.
func (m *Manager) check(ctx context.Context) error {
	if m == nil || m.m == nil {
		return invalidArgument("this Manager was not made with dbbox.New")
	}
	if ctx != nil {
		return publicError(ctx, ctx.Err())
	}
	return nil
}

// checkName does more than check for calls where the internal packages give an
// empty name a meaning.
func (m *Manager) checkName(ctx context.Context, name string) error {
	if err := m.check(ctx); err != nil {
		return err
	}
	return publicError(ctx, sandbox.ValidateName(name))
}

// State is the state of a sandbox.
type State string

const (
	StateRunning State = "running"
	StateStopped State = "stopped"
	StateCrashed State = "crashed" // the server ended without being asked to
)

// LoadState tells whether the dump of a sandbox is completely loaded.
type LoadState string

// LoadStateLoading means that the dump is being loaded, or that the load was
// interrupted. After an interrupted load Up fails with ReasonNotLoaded.
const LoadStateLoading LoadState = "loading"

// Sandbox describes a sandbox. It has no passwords, see DSN and Env. As JSON its
// fields have the same names as in the output of the dbbox command.
type Sandbox struct {
	Name          string    `json:"name"`
	State         State     `json:"state"`
	LoadState     LoadState `json:"load_state,omitempty"` // empty when there is nothing left to load
	Problem       string    `json:"problem,omitempty"`    // what is damaged, if anything
	Engine        string    `json:"engine"`               // mysql or mariadb
	Version       string    `json:"version"`
	EngineDir     string    `json:"engine_dir,omitempty"` // the folder with the programs of the server
	Host          string    `json:"host"`
	Port          int       `json:"port"`   // 0 unless it runs
	Socket        string    `json:"socket"` // empty on Windows and unless it runs
	Database      string    `json:"database"`
	DataDir       string    `json:"data_dir"`
	Provenance    string    `json:"provenance"` // empty, unverified-local, modified, or the text of a LoadGate
	SnapshotCount int       `json:"snapshot_count"`
	CreatedAt     time.Time `json:"created_at"`
}

func publicSandbox(s manager.Sandbox) Sandbox {
	return Sandbox{
		Name:          s.Name,
		State:         State(s.State),
		LoadState:     LoadState(s.LoadState),
		Problem:       s.Problem,
		Engine:        s.Engine,
		Version:       s.Version,
		EngineDir:     s.EngineDir,
		Host:          s.Host,
		Port:          s.Port,
		Socket:        s.Socket,
		Database:      s.Database,
		DataDir:       s.DataDir,
		Provenance:    string(s.Provenance),
		SnapshotCount: s.SnapshotCount,
		CreatedAt:     s.CreatedAt,
	}
}

// UpOptions configures Up and Run. Up needs only Name.
//
// For a sandbox that exists, Up refuses another Engine or Database, and every From,
// unless Recreate is set. It stores all other settings. A server that runs uses them
// after its next start, and Warnings says so. A setting that is left out stays as it
// is.
type UpOptions struct {
	Name string
	// Engine is mysql@8.4, mysql@8.0, mariadb@11.8 or mariadb@10.11, by default
	// mysql@8.4.
	Engine string
	// EngineDir is the folder of a server that is already on this computer. A sandbox
	// that runs keeps its server and does not store another one.
	EngineDir string
	// From is a dump to load into a new sandbox: a .sql or .sql.gz file, or "-" for
	// Stdin. The DEFINER of its views, triggers and routines is left out. If the
	// sandbox exists and Recreate is not set, Up fails with ReasonExists.
	From string
	// Stdin is read when From is "-", by default os.Stdin.
	Stdin io.Reader
	// Gate is passed on to Options.LoadGate and means nothing without one.
	Gate GateOptions
	// Database is the name of the database, by default "app".
	Database string
	// Port is a port from 1024 to 65535. With 0 a new sandbox takes a free one from
	// 23100 to 23999, and one that exists keeps its port. A negative number lets a
	// sandbox with a fixed port take a free one again.
	Port int
	// BufferPool is the size of the InnoDB buffer pool, by default "64M". The
	// server needs some more memory than that.
	BufferPool string
	// SQLMode is the sql_mode of the server, "default" the one that it has by itself.
	// When it is empty, a sandbox that exists keeps its mode.
	SQLMode string
	// Timezone is SYSTEM or an offset such as "+02:00", by default "+00:00".
	Timezone string
	// BootTimeout is how long to wait until the server is ready. With 0 it is 2m for a
	// new sandbox, and one that exists keeps its own.
	BootTimeout time.Duration
	// TTL stops the server after this time, IdleTTL when nobody used it for this
	// time. With 0 a new sandbox runs until somebody stops it, and one that exists
	// keeps its setting. A negative time switches it off.
	TTL     time.Duration
	IdleTTL time.Duration
	// Recreate deletes an existing sandbox with its data and creates it again.
	Recreate bool
	// Force lets Recreate delete a sandbox that has snapshots, and the snapshots.
	Force bool
}

func (o UpOptions) internal() manager.UpOptions {
	duration := func(d time.Duration) string {
		if d == 0 {
			return ""
		}
		return d.String()
	}
	ttl := func(d time.Duration) string {
		if d < 0 {
			return "0s" // never, also for a sandbox that has one
		}
		return duration(d)
	}
	sqlMode, sqlModeGiven := manager.SQLModeOption(o.SQLMode)
	out := manager.UpOptions{
		Name:          o.Name,
		Engine:        o.Engine,
		EngineDir:     o.EngineDir,
		FromDump:      o.From,
		Stdin:         o.Stdin,
		EvidencePath:  o.Gate.EvidencePath,
		AllowUnmasked: o.Gate.AllowUnmasked,
		NoScan:        o.Gate.NoScan,
		Database:      o.Database,
		Port:          max(o.Port, 0),
		PortGiven:     o.Port < 0,
		RAM:           o.BufferPool,
		SQLMode:       sqlMode,
		SQLModeGiven:  sqlModeGiven,
		Timezone:      o.Timezone,
		BootTimeout:   duration(o.BootTimeout),
		TTL:           ttl(o.TTL),
		IdleTTL:       ttl(o.IdleTTL),
		Recreate:      o.Recreate,
		Force:         o.Force,
	}
	out.DefaultsFromEnv(os.Getenv)
	return out
}

// Action is what Up had to do.
type Action string

const (
	ActionCreated   Action = "created"
	ActionStarted   Action = "started"
	ActionAttached  Action = "attached" // it was running already
	ActionRecreated Action = "recreated"
)

// UpResult is the running sandbox and what Up did.
type UpResult struct {
	Sandbox
	Action Action `json:"action"`
	// Warnings are for people: settings that wait for the next start, statements of
	// the dump that were left out, a port that was taken. Options.Progress gets them,
	// too.
	Warnings []string `json:"warnings"`
}

// result also writes the warnings to Options.Progress.
func (m *Manager) result(res manager.UpResult) UpResult {
	if m.m.Warn != nil {
		for _, w := range res.Warnings {
			m.m.Warn(w)
		}
	}
	return publicUpResult(res)
}

func publicUpResult(res manager.UpResult) UpResult {
	return UpResult{Sandbox: publicSandbox(res.Sandbox), Action: Action(res.Action), Warnings: append([]string{}, res.Warnings...)}
}

// Up makes sure that the sandbox opts.Name runs: it creates it, starts it, or
// finds it running. When ctx is cancelled, or a new sandbox can't start or load
// its dump, Up removes what it has created.
//
// When several calls, also of several programs, want the same new sandbox at the same
// moment, one creates it and loads the dump. The others wait for that, until ctx ends
// or as long as it takes, and then find the sandbox running. With a dump of their own
// they fail with ReasonExists.
func (m *Manager) Up(ctx context.Context, opts UpOptions) (UpResult, error) {
	if err := m.checkName(ctx, opts.Name); err != nil {
		return UpResult{}, err
	}
	res, err := m.m.Up(ctx, opts.internal())
	if err != nil {
		return UpResult{}, publicError(ctx, err)
	}
	return m.result(res), nil
}

// Run starts a new sandbox, calls fn and deletes the sandbox when fn returns. If
// your program is killed, the server ends, too. env has the same variables as Env.
//
// The sandbox is not in List and gets its name from Run, so opts must not have Name,
// TTL, IdleTTL, Recreate or Force. DSN, Env and Inspect of this Manager find it by
// db.Name until fn returns. When ctx is cancelled, fn has to return.
func (m *Manager) Run(ctx context.Context, opts UpOptions, fn func(db UpResult, env []string) error) error {
	if err := m.check(ctx); err != nil {
		return err
	}
	if fn == nil {
		return invalidArgument("Run needs a function")
	}
	if opts.Name != "" || opts.TTL != 0 || opts.IdleTTL != 0 || opts.Recreate || opts.Force {
		return invalidArgument("Run always makes a new sandbox and deletes it: Name, TTL, IdleTTL, Recreate and Force can't be used")
	}
	err := m.m.RunEphemeral(ctx, manager.RunOptions{UpOptions: opts.internal()}, func(res manager.UpResult, env []string) error {
		return fn(m.result(res), env)
	})
	return publicError(ctx, err)
}

// DownOptions configures Down.
type DownOptions struct {
	// Timeout is how long to wait until the server has ended, by default 60s.
	Timeout time.Duration
	// Force kills the server when the time is over.
	Force bool
}

// Down stops a sandbox. Its data stays, and Up starts it again.
func (m *Manager) Down(ctx context.Context, name string, opts DownOptions) error {
	if err := m.checkName(ctx, name); err != nil {
		return err
	}
	_, err := m.m.Down(ctx, manager.DownOptions{Name: name, Timeout: opts.Timeout, Force: opts.Force})
	return publicError(ctx, err)
}

// List returns all sandboxes in the state folder, sorted by name.
func (m *Manager) List(ctx context.Context) ([]Sandbox, error) {
	if err := m.check(ctx); err != nil {
		return nil, err
	}
	items, err := m.m.List(ctx)
	if err != nil {
		return nil, publicError(ctx, err)
	}
	out := make([]Sandbox, 0, len(items))
	for _, item := range items {
		out = append(out, publicSandbox(item.Sandbox))
	}
	return out, nil
}

// Inspect returns one sandbox.
func (m *Manager) Inspect(ctx context.Context, name string) (Sandbox, error) {
	if err := m.check(ctx); err != nil {
		return Sandbox{}, err
	}
	detail, err := m.m.Inspect(ctx, name)
	if err != nil {
		return Sandbox{}, publicError(ctx, err)
	}
	return publicSandbox(detail.Sandbox), nil
}

// Role is an account of the server.
type Role string

const (
	RoleRW    Role = "rw"    // everything in the database of the sandbox
	RoleRO    Role = "ro"    // read only
	RoleAdmin Role = "admin" // everything on this server
)

// Format is the form of a connection string.
type Format string

const (
	FormatURI  Format = "uri"  // mysql://user:password@host:port/database
	FormatGo   Format = "go"   // for github.com/go-sql-driver/mysql
	FormatJDBC Format = "jdbc" // for Java
)

// DSNOptions configures DSN.
type DSNOptions struct {
	Role         Role   // by default RoleRW
	Format       Format // by default FormatURI
	HidePassword bool   // the string is only for showing, nobody can connect with it
}

// DSN returns a connection string for a sandbox that runs, with the password.
func (m *Manager) DSN(ctx context.Context, name string, opts DSNOptions) (string, error) {
	if err := m.check(ctx); err != nil {
		return "", err
	}
	switch opts.Format {
	case "", FormatURI, FormatGo, FormatJDBC:
	default:
		return "", invalidArgument(fmt.Sprintf("unsupported format %q: use uri, go or jdbc, or Env for variables", opts.Format))
	}
	res, err := m.m.DSN(ctx, manager.DSNOptions{
		Name:         name,
		Role:         sandbox.Role(opts.Role),
		Format:       string(opts.Format),
		WithPassword: !opts.HidePassword,
	})
	return res.Formatted, publicError(ctx, err)
}

// EnvOptions configures Env.
type EnvOptions struct {
	Role Role // by default RoleRW
}

// Env returns the variables that a program needs to find a sandbox that runs, as
// "NAME=value": DATABASE_URL, MYSQL_HOST, MYSQL_TCP_PORT, MYSQL_USER, MYSQL_PWD
// and more, with the password. Append them to os.Environ() for exec.Cmd.Env.
func (m *Manager) Env(ctx context.Context, name string, opts EnvOptions) ([]string, error) {
	if err := m.check(ctx); err != nil {
		return nil, err
	}
	env, err := m.m.BuildExecEnv(ctx, name, sandbox.Role(opts.Role))
	return env, publicError(ctx, err)
}

// RemoveOptions configures Remove.
type RemoveOptions struct {
	// Force stops a sandbox that runs. Without it Remove fails with ReasonRunning.
	Force bool
}

// Remove deletes a sandbox with its data and its snapshots.
func (m *Manager) Remove(ctx context.Context, name string, opts RemoveOptions) error {
	if err := m.check(ctx); err != nil {
		return err
	}
	return publicError(ctx, m.m.Remove(ctx, name, opts.Force))
}
