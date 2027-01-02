package manager

import (
	"fmt"
	"strings"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
	"github.com/ProdMask/dbbox/internal/sandbox/engine"
)

// Sandbox describes one sandbox. "up", "ls" and "inspect" print it as JSON.
// Passwords are never part of it.
type Sandbox struct {
	Name            string                `json:"name"`
	ID              string                `json:"id"`
	State           sandbox.InstanceState `json:"state"`                // running, stopped or crashed
	LoadState       sandbox.LoadState     `json:"load_state,omitempty"` // "loading" until the dump is loaded
	Problem         string                `json:"problem,omitempty"`    // the file of the sandbox that can't be read, and why
	Engine          string                `json:"engine"`
	Version         string                `json:"version"`
	EngineDir       string                `json:"engine_dir,omitempty"`
	EngineSource    string                `json:"engine_source,omitempty"` // downloaded, system or given
	Host            string                `json:"host"`
	Port            int                   `json:"port"`   // 0 unless it runs, like the next five
	Socket          string                `json:"socket"` // empty on Windows
	DSNRedacted     string                `json:"dsn_redacted"`
	DSNRORedacted   string                `json:"dsn_ro_redacted"`
	PID             int                   `json:"pid"`
	SupervisorPID   int                   `json:"supervisor_pid"`
	CredentialsFile string                `json:"credentials_file"`
	Database        string                `json:"database"`
	BufferPool      string                `json:"buffer_pool"`
	Timezone        string                `json:"timezone"`
	LCTN            int                   `json:"lower_case_table_names"`
	DataDir         string                `json:"data_dir"`
	ProjectDir      string                `json:"project_dir,omitempty"`
	Provenance      sandbox.Provenance    `json:"provenance"`
	SnapshotCount   int                   `json:"snapshot_count"`
	ActiveSnapshot  string                `json:"active_snapshot,omitempty"`
	CopyMethod      string                `json:"copy_method"` // how snapshots are made: a snapshot.Backend... constant
	CreatedAt       time.Time             `json:"created_at"`
	UpdatedAt       time.Time             `json:"updated_at"`
}

// view returns what users and programs see of a sandbox. After an error only the
// connection strings are missing.
func (m *Manager) view(inst sandbox.Instance, rt sandbox.RuntimeState) (Sandbox, error) {
	v := Sandbox{
		Name:            inst.Name,
		ID:              inst.ID,
		State:           rt.State,
		LoadState:       inst.LoadState,
		Engine:          inst.Engine,
		Version:         inst.Version,
		Host:            firstNonEmpty(rt.Host, "127.0.0.1"),
		CredentialsFile: m.Layout.CredentialsPath(inst.ID),
		Database:        inst.Database,
		BufferPool:      inst.RAM,
		Timezone:        inst.Timezone,
		LCTN:            inst.LCTN,
		DataDir:         m.Layout.DataDir(inst.ID),
		ProjectDir:      inst.ProjectDir,
		Provenance:      inst.Provenance,
		ActiveSnapshot:  inst.ActiveSnapshot,
		CopyMethod:      m.cowBackendName(m.Layout.DataDir(inst.ID)),
		CreatedAt:       inst.CreatedAt.UTC(),
		UpdatedAt:       inst.UpdatedAt.UTC(),
	}
	v.EngineDir, v.EngineSource = m.engineLocation(inst)
	if rt.State != sandbox.StateRunning {
		return v, nil
	}
	v.Port, v.Socket, v.PID, v.SupervisorPID = rt.Port, rt.Socket, rt.DBPID, rt.SupervisorPID

	creds, err := sandbox.ReadCredentials(v.CredentialsFile)
	if err != nil {
		return v, err
	}
	driver, err := m.driverFor(inst.Engine)
	if err != nil {
		return v, err
	}
	if v.DSNRedacted, err = driver.FormatDSN(inst, v.Host, v.Port, creds, sandbox.RoleRW, "uri", false); err != nil {
		return v, err
	}
	v.DSNRORedacted, err = driver.FormatDSN(inst, v.Host, v.Port, creds, sandbox.RoleRO, "uri", false)
	return v, err
}

// Snapshot describes a saved copy of the data of a sandbox.
type Snapshot struct {
	Name          string             `json:"name"`
	Note          string             `json:"note"`
	Engine        string             `json:"engine"`
	Version       string             `json:"version"`
	Database      string             `json:"database"`
	Provenance    sandbox.Provenance `json:"provenance"`
	CopyMethod    string             `json:"copy_method"`
	FileCount     int                `json:"file_count"`
	TotalBytes    int64              `json:"total_bytes"`
	FullChecksums bool               `json:"full_checksums"` // saved with VerifyFull
	CreatedAt     time.Time          `json:"created_at"`
}

// SnapshotOf leaves out what only a restore needs, above all the list of files.
func SnapshotOf(meta sandbox.SnapshotMeta) Snapshot {
	return Snapshot{
		Name:          meta.Name,
		Note:          meta.Note,
		Engine:        meta.Engine,
		Version:       meta.Version,
		Database:      meta.Database,
		Provenance:    meta.Provenance,
		CopyMethod:    meta.CoWBackend,
		FileCount:     meta.FileCount,
		TotalBytes:    meta.TotalBytes,
		FullChecksums: meta.FullHashed,
		CreatedAt:     meta.CreatedAt.UTC(),
	}
}

// Engine describes a database server in the cache. The "engine" commands print it
// as JSON.
type Engine struct {
	Engine      string    `json:"engine"` // mysql or mariadb
	Version     string    `json:"version"`
	Platform    string    `json:"platform"` // such as windows/amd64
	EngineDir   string    `json:"engine_dir"`
	Complete    bool      `json:"complete"`         // false while, or if, it is only half unpacked
	SHA256      string    `json:"sha256,omitempty"` // of the archive it was unpacked from
	InstalledAt time.Time `json:"installed_at,omitzero"`
}

func EngineOf(e engine.InstalledEngine) Engine {
	return Engine{
		Engine:      e.Family,
		Version:     e.Version,
		Platform:    strings.Trim(e.OS+"/"+e.Arch, "/"),
		EngineDir:   e.BaseDir,
		Complete:    e.Verified,
		SHA256:      e.SHA256,
		InstalledAt: e.VerifiedAt,
	}
}

// FormatSize returns a number of bytes as people read it, such as "2.1 GB".
func FormatSize(bytes int64) string {
	switch {
	case bytes >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(bytes)/(1<<30))
	case bytes >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(bytes)/(1<<20))
	case bytes >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(bytes)/(1<<10))
	default:
		return fmt.Sprintf("%d bytes", bytes)
	}
}
