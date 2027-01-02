package procinfo

// Liveness is what is known about a process recorded with its PID and start id.
type Liveness int

const (
	// Dead means that no such process exists, or that another one has its PID.
	Dead Liveness = iota
	// Alive means that the recorded process runs.
	Alive
	// Unsure means that a process has the PID, but no start id was recorded or
	// the process can't be inspected.
	Unsure
)

// Check compares the process pid with the start id recorded for it.
func Check(pid int, startID string) Liveness {
	info, err := Inspect(pid)
	switch {
	case err != nil:
		return Unsure
	case !info.Alive:
		return Dead
	case startID == "" || info.StartID == "":
		return Unsure
	case info.StartID == startID:
		return Alive
	default:
		return Dead
	}
}

// Running reports whether the recorded process runs. dataDir settles the case
// Unsure: the process counts as running while a server uses that folder.
func Running(pid int, startID, dataDir string) bool {
	switch Check(pid, startID) {
	case Alive:
		return true
	case Unsure:
		return ProbeDataDir(dataDir) != nil
	default:
		return false
	}
}

// IsAlive reports whether pid is certainly the process recorded with startID.
func IsAlive(pid int, startID string) bool {
	return Check(pid, startID) == Alive
}
