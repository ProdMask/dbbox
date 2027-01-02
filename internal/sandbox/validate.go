package sandbox

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var (
	namePattern     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)
	dbNamePattern   = regexp.MustCompile(`^[a-zA-Z0-9_]{1,64}$`)
	timezonePattern = regexp.MustCompile(`^([+-])(0[0-9]|1[0-4]):([0-5][0-9])$`)
	patchPattern    = regexp.MustCompile(`^(0|[1-9][0-9]{0,3})$`)
	ramSizePattern  = regexp.MustCompile(`^([1-9][0-9]*)([KMGkmg])$`)
)

const (
	minRAMBytes int64 = 16 << 20 // 16 MiB
	maxRAMBytes int64 = 64 << 30 // 64 GiB
)

var windowsReservedNames = map[string]struct{}{
	"CON": {}, "PRN": {}, "AUX": {}, "NUL": {},
	"COM1": {}, "COM2": {}, "COM3": {}, "COM4": {}, "COM5": {},
	"COM6": {}, "COM7": {}, "COM8": {}, "COM9": {},
	"LPT1": {}, "LPT2": {}, "LPT3": {}, "LPT4": {}, "LPT5": {},
	"LPT6": {}, "LPT7": {}, "LPT8": {}, "LPT9": {},
}

var systemDBNames = map[string]struct{}{
	"mysql":              {},
	"sys":                {},
	"information_schema": {},
	"performance_schema": {},
	"_dbbox":             {},
}

var grantIdentifierEscaper = strings.NewReplacer(
	"_", `\_`,
	"%", `\%`,
)

// ValidateName validates a sandbox instance name against strict cross-platform rules.
func ValidateName(name string) error {
	return validateIdentifier("sandbox name", name)
}

// ValidateSnapshotName validates a snapshot name against strict cross-platform rules.
func ValidateSnapshotName(name string) error {
	if err := validateIdentifier("snapshot name", name); err != nil {
		return err
	}
	// Folders of unfinished snapshots are called like this.
	for _, part := range []string{".tmp-", ".old-", ".del-"} {
		if strings.Contains(strings.ToLower(name), part) {
			return NewExitErrorWithHint(
				ExitUsage,
				fmt.Sprintf("invalid snapshot name %q: must not contain %q", name, part),
				"use another name, for example with '-' instead of the dot",
				nil,
			)
		}
	}
	return nil
}

func validateIdentifier(kind, name string) error {
	if name == "" {
		return NewExitErrorWithHint(
			ExitUsage,
			fmt.Sprintf("invalid %s: must not be empty", kind),
			"use 1-63 ASCII characters matching ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$",
			nil,
		)
	}
	if name == "." || name == ".." {
		return NewExitErrorWithHint(
			ExitUsage,
			fmt.Sprintf("invalid %s %q: relative path segments are not allowed", kind, name),
			"choose an alphanumeric name such as 'app' or 'shop-dev'",
			nil,
		)
	}
	if strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return NewExitErrorWithHint(
			ExitUsage,
			fmt.Sprintf("invalid %s %q: must not end with a dot or space", kind, name),
			"remove trailing dots or spaces",
			nil,
		)
	}
	if strings.ContainsAny(name, ":/\\") {
		return NewExitErrorWithHint(
			ExitUsage,
			fmt.Sprintf("invalid %s %q: path separators and colons are not allowed", kind, name),
			"use only ASCII letters, digits, '.', '_', and '-'",
			nil,
		)
	}
	if !namePattern.MatchString(name) {
		return NewExitErrorWithHint(
			ExitUsage,
			fmt.Sprintf("invalid %s %q: must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$", kind, name),
			"start with an ASCII letter or digit and use at most 63 characters from [a-zA-Z0-9._-]",
			nil,
		)
	}
	base := name
	if idx := strings.IndexByte(name, '.'); idx >= 0 {
		base = name[:idx]
	}
	if _, reserved := windowsReservedNames[strings.ToUpper(base)]; reserved {
		return NewExitErrorWithHint(
			ExitUsage,
			fmt.Sprintf("invalid %s %q: %q is a reserved Windows device name", kind, name, strings.ToUpper(base)),
			"choose a different name that does not match CON, PRN, AUX, NUL, COM1-COM9, or LPT1-LPT9",
			nil,
		)
	}
	return nil
}

// ValidateDBName validates an application database name and rejects reserved system schemas.
func ValidateDBName(db string) error {
	if !dbNamePattern.MatchString(db) {
		return NewExitErrorWithHint(
			ExitUsage,
			fmt.Sprintf("invalid database name %q: must match ^[a-zA-Z0-9_]{1,64}$", db),
			"use 1-64 ASCII letters, digits, or underscores (e.g., app or shop_dev)",
			nil,
		)
	}
	if _, forbidden := systemDBNames[strings.ToLower(db)]; forbidden {
		return NewExitErrorWithHint(
			ExitUsage,
			fmt.Sprintf("invalid database name %q: reserved system schema is not allowed", db),
			"choose a non-system application schema name such as 'app'",
			nil,
		)
	}
	return nil
}

// EscapeGrantIdentifier escapes MySQL/MariaDB LIKE wildcards ('_' and '%') in
// schema names used in GRANT statements.
func EscapeGrantIdentifier(id string) string {
	return grantIdentifierEscaper.Replace(id)
}

// ValidateTimezone validates a server default timezone setting.
// Fresh golden templates do not populate timezone tables, so only "SYSTEM" or
// numeric UTC offsets strictly within -13:59..+14:00 are accepted.
func ValidateTimezone(tz string) error {
	if tz == "SYSTEM" {
		return nil
	}
	const hint = "fresh golden templates have empty timezone tables; use SYSTEM or a numeric UTC offset between -13:59 and +14:00 (e.g., +00:00, -05:00)"
	m := timezonePattern.FindStringSubmatch(tz)
	if m == nil {
		return NewExitErrorWithHint(
			ExitUsage,
			fmt.Sprintf("invalid timezone %q: named or malformed timezones are not supported", tz),
			hint,
			nil,
		)
	}
	hours, err := strconv.Atoi(m[2])
	if err != nil {
		return NewExitErrorWithHint(ExitUsage, fmt.Sprintf("invalid timezone %q", tz), hint, err)
	}
	mins, err := strconv.Atoi(m[3])
	if err != nil {
		return NewExitErrorWithHint(ExitUsage, fmt.Sprintf("invalid timezone %q", tz), hint, err)
	}
	if m[1] == "-" && hours == 0 && mins == 0 {
		return NewExitErrorWithHint(
			ExitUsage,
			fmt.Sprintf("invalid timezone %q: negative zero offset is rejected by MySQL and MariaDB", tz),
			"use +00:00 instead of -00:00",
			nil,
		)
	}
	total := hours*60 + mins
	if m[1] == "-" {
		total = -total
	}
	const (
		minOffsetMinutes = -(13*60 + 59) // -13:59
		maxOffsetMinutes = 14 * 60       // +14:00
	)
	if total < minOffsetMinutes || total > maxOffsetMinutes {
		return NewExitErrorWithHint(
			ExitUsage,
			fmt.Sprintf("invalid timezone %q: offset must be between -13:59 and +14:00", tz),
			hint,
			nil,
		)
	}
	return nil
}

// ValidateEngineSpec parses and validates an engine specification such as
// mysql@8.4, mysql@8.0, mariadb@11.8, mariadb@10.11, or an exact patch version
// within those supported LTS series (e.g., mysql@8.4.13.1).
func ValidateEngineSpec(raw string) (EngineSpec, error) {
	const hint = "use a supported engine spec: mysql@8.4, mysql@8.0, mariadb@11.8, mariadb@10.11, or an exact version such as mysql@8.4.13.1"
	if raw == "" || strings.TrimSpace(raw) != raw {
		return EngineSpec{}, NewExitErrorWithHint(
			ExitUsage,
			fmt.Sprintf("invalid engine spec %q", raw),
			hint,
			nil,
		)
	}
	parts := strings.Split(raw, "@")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return EngineSpec{}, NewExitErrorWithHint(
			ExitUsage,
			fmt.Sprintf("invalid engine spec %q: expected <family>@<version>", raw),
			hint,
			nil,
		)
	}
	family := strings.ToLower(parts[0])
	version := parts[1]

	var supportedSeries []string
	switch family {
	case "mysql":
		supportedSeries = []string{"8.0", "8.4"}
	case "mariadb":
		supportedSeries = []string{"10.11", "11.8"}
	default:
		return EngineSpec{}, NewExitErrorWithHint(
			ExitUsage,
			fmt.Sprintf("unsupported engine family %q in %q", parts[0], raw),
			hint,
			nil,
		)
	}

	vParts := strings.Split(version, ".")
	if len(vParts) < 2 || len(vParts) > 4 || (len(vParts) == 4 && family != "mysql") {
		return EngineSpec{}, NewExitErrorWithHint(
			ExitUsage,
			fmt.Sprintf("invalid engine version %q in %q", version, raw),
			hint,
			nil,
		)
	}
	series := vParts[0] + "." + vParts[1]
	seriesOK := false
	for _, s := range supportedSeries {
		if series == s {
			seriesOK = true
			break
		}
	}
	if !seriesOK {
		return EngineSpec{}, NewExitErrorWithHint(
			ExitUsage,
			fmt.Sprintf("unsupported %s series %q in %q", family, series, raw),
			hint,
			nil,
		)
	}
	for _, number := range vParts[2:] {
		if !patchPattern.MatchString(number) {
			return EngineSpec{}, NewExitErrorWithHint(
				ExitUsage,
				fmt.Sprintf("invalid patch version %q in %q", number, raw),
				hint,
				nil,
			)
		}
	}

	return EngineSpec{
		Family:  family,
		Version: version,
	}, nil
}

// ValidateRAMSize parses a buffer pool size string (e.g., 64M, 128M, 1G) and
// returns its size in bytes, enforcing bounds of [16M, 64G].
func ValidateRAMSize(ram string) (int64, error) {
	const hint = "specify a size with K, M, or G suffix between 16M and 64G (e.g., 64M, 256M, 1G)"
	m := ramSizePattern.FindStringSubmatch(ram)
	if m == nil {
		return 0, NewExitErrorWithHint(
			ExitUsage,
			fmt.Sprintf("invalid buffer pool size %q", ram),
			hint,
			nil,
		)
	}
	qty, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || qty <= 0 {
		return 0, NewExitErrorWithHint(
			ExitUsage,
			fmt.Sprintf("invalid buffer pool size %q: numeric value out of range", ram),
			hint,
			err,
		)
	}
	var unit int64
	switch strings.ToUpper(m[2]) {
	case "K":
		unit = 1 << 10
	case "M":
		unit = 1 << 20
	case "G":
		unit = 1 << 30
	default:
		return 0, NewExitErrorWithHint(ExitUsage, fmt.Sprintf("invalid buffer pool size %q", ram), hint, nil)
	}
	if qty > maxRAMBytes/unit {
		return 0, NewExitErrorWithHint(
			ExitUsage,
			fmt.Sprintf("invalid buffer pool size %q: exceeds maximum of 64G", ram),
			hint,
			nil,
		)
	}
	bytes := qty * unit
	if bytes < minRAMBytes {
		return 0, NewExitErrorWithHint(
			ExitUsage,
			fmt.Sprintf("invalid buffer pool size %q: must be at least 16M", ram),
			hint,
			nil,
		)
	}
	return bytes, nil
}

// ParseMinFreeRAM returns the value of --min-free-ram in MB, rounded up. 0 or no
// value means that nobody looks at the free memory.
func ParseMinFreeRAM(size string) (int, error) {
	if size == "" || size == "0" {
		return 0, nil
	}
	if m := ramSizePattern.FindStringSubmatch(size); m != nil {
		const maxKB = 1 << 40
		unitKB := map[string]int64{"K": 1, "M": 1 << 10, "G": 1 << 20}[strings.ToUpper(m[2])]
		if qty, err := strconv.ParseInt(m[1], 10, 64); err == nil && qty <= maxKB/unitKB {
			return int((qty*unitKB + 1023) / 1024), nil
		}
	}
	return 0, NewExitErrorWithHint(ExitUsage, fmt.Sprintf("invalid --min-free-ram %q", size), "2G or 2048M, for example; 0 switches it off", nil)
}

// ValidatePort validates a TCP port flag, allowing 0 (auto-assign) or 1024..65535.
func ValidatePort(port int) error {
	if port == 0 || (port >= 1024 && port <= 65535) {
		return nil
	}
	return NewExitErrorWithHint(
		ExitUsage,
		fmt.Sprintf("invalid port %d: must be 0 (auto-assign) or between 1024 and 65535", port),
		"omit --port or pass 0 to auto-allocate from 23100-23999, or choose an unprivileged port 1024-65535",
		nil,
	)
}
