package sandbox

import "time"

// InstanceState represents the lifecycle state of a named sandbox.
type InstanceState string

const (
	StateAbsent  InstanceState = "absent"
	StateRunning InstanceState = "running"
	StateStopped InstanceState = "stopped"
	StateCrashed InstanceState = "crashed"
)

// Provenance tells where the data of a sandbox comes from: one of the values
// below, or the text of the LoadGate that checked the dump.
type Provenance string

const (
	ProvenanceEmpty           Provenance = "empty"            // created without a dump
	ProvenanceUnverifiedLocal Provenance = "unverified-local" // a dump that nobody checked
	ProvenanceModified        Provenance = "modified"         // somebody could write since then
)

// MaxProvenanceLen is the longest text in bytes that a LoadGate may return.
const MaxProvenanceLen = 64

// LoadState tells whether the dump of a sandbox is completely loaded.
type LoadState string

// LoadStateLoading means that a load is running or was interrupted.
const LoadStateLoading LoadState = "loading"

// Role identifies one of the three built-in sandbox database roles.
type Role string

const (
	RoleAdmin Role = "admin"
	RoleRW    Role = "rw"
	RoleRO    Role = "ro"
)

// EngineSpec identifies a requested engine family and version/series.
type EngineSpec struct {
	Family  string `json:"family"`  // "mysql" | "mariadb"
	Version string `json:"version"` // e.g. "8.4", "8.4.13.1", "11.8", "11.8.10"
}

// String returns the canonical family@version spec.
func (e EngineSpec) String() string {
	if e.Version == "" {
		return e.Family
	}
	return e.Family + "@" + e.Version
}

// Instance holds persistent configuration metadata stored in instance.json.
type Instance struct {
	SchemaVersion  int        `json:"schema_version"`
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	ProjectDir     string     `json:"project_dir,omitempty"`
	Engine         string     `json:"engine"`
	Version        string     `json:"version"`
	EngineDir      string     `json:"engine_dir,omitempty"`
	Database       string     `json:"database"`
	LCTN           int        `json:"lower_case_table_names"`
	RAM            string     `json:"ram"`
	CPUs           int        `json:"cpus,omitempty"`
	MinFreeRAMMB   int        `json:"min_free_ram_mb,omitempty"`
	SQLMode        string     `json:"sql_mode,omitempty"`
	Timezone       string     `json:"timezone"`
	PinnedPort     int        `json:"pinned_port,omitempty"`
	LastPort       int        `json:"last_port,omitempty"`
	BootTimeout    string     `json:"boot_timeout,omitempty"`
	TTL            string     `json:"ttl,omitempty"`
	IdleTTL        string     `json:"idle_ttl,omitempty"`
	Ephemeral      bool       `json:"ephemeral,omitempty"`
	Provenance     Provenance `json:"provenance"`
	ActiveSnapshot string     `json:"active_snapshot,omitempty"`
	OwnerID        string     `json:"owner_id"`
	Bootstrapped   bool       `json:"bootstrapped"`
	LoadState      LoadState  `json:"load_state,omitempty"` // set until the dump of "up --from" is loaded
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// RuntimeState holds live daemon/supervisor state stored in runtime.json.
// It must never contain passwords or control bearer tokens.
type RuntimeState struct {
	SchemaVersion       int            `json:"schema_version"`
	State               InstanceState  `json:"state"`
	Host                string         `json:"host"`
	Port                int            `json:"port"`
	Socket              string         `json:"socket,omitempty"`
	DBPID               int            `json:"db_pid"`
	DBStartID           string         `json:"db_start_id,omitempty"` // procinfo.Info.StartID
	SupervisorPID       int            `json:"supervisor_pid,omitempty"`
	SupervisorStartID   string         `json:"supervisor_start_id,omitempty"`
	ControlEndpoint     string         `json:"control_endpoint,omitempty"`
	ControlNetwork      string         `json:"control_network,omitempty"` // "unix" | "tcp"
	DataDir             string         `json:"datadir"`
	StartedAt           time.Time      `json:"started_at,omitempty"`
	StoppedAt           time.Time      `json:"stopped_at,omitempty"`
	StopRequestedAt     *time.Time     `json:"stop_requested_at,omitempty"` // set before the server is asked to stop
	ExpiresAt           *time.Time     `json:"expires_at,omitempty"`
	LastCrashSummary    string         `json:"last_crash_summary,omitempty"` // the last line with [ERROR] in the log of the server
	PortFallbackWarning string         `json:"port_fallback_warning,omitempty"`
	Settings            *StartSettings `json:"settings,omitempty"`
	// StopsWithCaller: the supervisor could not leave the Windows job of the
	// process that started it. It is only set right after the start.
	StopsWithCaller bool `json:"-"`
}

// StartSettings are the settings that the server was started with. instance.json
// may have other ones for the next start.
type StartSettings struct {
	RAM      string `json:"ram,omitempty"`
	CPUs     int    `json:"cpus,omitempty"`
	SQLMode  string `json:"sql_mode,omitempty"`
	Timezone string `json:"timezone,omitempty"`
	TTL      string `json:"ttl,omitempty"`
	IdleTTL  string `json:"idle_ttl,omitempty"`
}

// SettingsOf returns the settings that a start of inst uses.
func SettingsOf(inst Instance) *StartSettings {
	return &StartSettings{RAM: inst.RAM, CPUs: inst.CPUs, SQLMode: inst.SQLMode, Timezone: inst.Timezone, TTL: inst.TTL, IdleTTL: inst.IdleTTL}
}

// Credentials stores generated per-instance database passwords (owner-only file).
type Credentials struct {
	SchemaVersion int    `json:"schema_version"`
	AdminUser     string `json:"admin_user"`
	AdminPassword string `json:"admin_password"`
	RWUser        string `json:"rw_user"`
	RWPassword    string `json:"rw_password"`
	ROUser        string `json:"ro_user"`
	ROPassword    string `json:"ro_password"`
}

// SnapshotFileEntry records a single file's size and optional digest inside a snapshot.
type SnapshotFileEntry struct {
	RelPath      string `json:"rel_path"`
	Size         int64  `json:"size"`
	HeaderSHA256 string `json:"header_sha256,omitempty"`
	FullSHA256   string `json:"full_sha256,omitempty"`
}

// SnapshotMeta is stored in snapshots/<name>/snapshot.json.
type SnapshotMeta struct {
	SchemaVersion int                 `json:"schema_version"`
	Name          string              `json:"name"`
	Note          string              `json:"note,omitempty"`
	Engine        string              `json:"engine"`
	Version       string              `json:"version"`
	LCTN          int                 `json:"lower_case_table_names"`
	Database      string              `json:"database"`
	Provenance    Provenance          `json:"provenance"`
	CoWBackend    string              `json:"cow_backend"`
	FastQuiesce   bool                `json:"fast_quiesce,omitempty"`
	FullHashed    bool                `json:"full_hashed,omitempty"`
	FileCount     int                 `json:"file_count"`
	TotalBytes    int64               `json:"total_bytes"`
	Files         []SnapshotFileEntry `json:"files"`
	CreatedAt     time.Time           `json:"created_at"`
}

// RestoreIntent is persisted and fsynced prior to swapping data/ on snap restore.
type RestoreIntent struct {
	SchemaVersion int        `json:"schema_version"`
	SnapshotName  string     `json:"snapshot_name"`
	PrevDir       string     `json:"prev_dir"`
	NextDir       string     `json:"next_dir"`
	Provenance    Provenance `json:"provenance"`
	CreatedAt     time.Time  `json:"created_at"`
}

// PortReservation records an active port lease in ports.json under global.lock.
type PortReservation struct {
	Port              int       `json:"port"`
	InstanceID        string    `json:"instance_id"`
	InstanceName      string    `json:"instance_name,omitempty"`
	SupervisorPID     int       `json:"supervisor_pid,omitempty"`
	SupervisorStartID string    `json:"supervisor_start_id,omitempty"`
	DBPID             int       `json:"db_pid,omitempty"`
	DBStartID         string    `json:"db_start_id,omitempty"`
	ReservedAt        time.Time `json:"reserved_at"`
}

// NamesRegistry maps human sandbox names to 8-char instance IDs in names.json.
type NamesRegistry struct {
	SchemaVersion int               `json:"schema_version"`
	Names         map[string]string `json:"names"`
}

// PortsRegistry maps port numbers to reservations in ports.json.
type PortsRegistry struct {
	SchemaVersion int                     `json:"schema_version"`
	Ports         map[int]PortReservation `json:"ports"`
}
