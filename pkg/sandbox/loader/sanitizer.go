package loader

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/ProdMask/dbbox/pkg/sandbox"
)

const (
	lexerBufSize      = 64 * 1024
	maxDelimiterLen   = 16
	maxSetStmtCapture = 256 * 1024
)

// SanitizeOptions configures how SanitizeStream validates and rewrites a SQL dump.
type SanitizeOptions struct {
	// TargetDB is the destination sandbox database name used when rewriting
	// single-DB USE statements. It is backtick-escaped in emitted SQL.
	TargetDB string
	// StripDefiner strips DEFINER=... clauses and rewrites SQL SECURITY DEFINER
	// to SQL SECURITY INVOKER in CREATE/ALTER headers.
	StripDefiner bool
	// StripGTIDPurged strips SET @@GLOBAL.GTID_PURGED and SET @@SESSION.SQL_LOG_BIN
	// statements that require privileged server grants.
	StripGTIDPurged bool
	// WrapSessionPreamble prepends fast-load session settings and appends a
	// restore trailer around the sanitized dump stream.
	WrapSessionPreamble bool
}

// DefaultSanitizeOptions returns recommended sanitization options for targetDB.
func DefaultSanitizeOptions(targetDB string) SanitizeOptions {
	return SanitizeOptions{
		TargetDB:            targetDB,
		StripDefiner:        true,
		StripGTIDPurged:     true,
		WrapSessionPreamble: true,
	}
}

// SanitizeStats summarizes what SanitizeStream observed and transformed.
type SanitizeStats struct {
	Lines                        int64
	BytesIn                      int64
	BytesOut                     int64
	StrippedDefiners             int
	StrippedGTID                 int
	RewrittenDBs                 []string
	StrippedMariaDBSandboxHeader bool
}

// scopeBBlocked contains word-form mysql/mariadb client directives that are
// rejected at statement start only (never mid-statement).
var scopeBBlocked = map[string]struct{}{
	"system":                 {},
	"pager":                  {},
	"nopager":                {},
	"source":                 {},
	"tee":                    {},
	"notee":                  {},
	"edit":                   {},
	"connect":                {},
	"prompt":                 {},
	"charset":                {},
	"rehash":                 {},
	"warnings":               {},
	"nowarning":              {},
	"status":                 {},
	"help":                   {},
	"clear":                  {},
	"quit":                   {},
	"exit":                   {},
	"go":                     {},
	"ego":                    {},
	"print":                  {},
	"resetconnection":        {},
	"query_attributes":       {},
	"ssl_session_data_print": {},
}

var systemSchemas = map[string]struct{}{
	"mysql":              {},
	"sys":                {},
	"information_schema": {},
	"performance_schema": {},
	"_prodmask_sandbox":  {},
}

var ansiQuotesImplyingModes = map[string]struct{}{
	"ANSI_QUOTES": {},
	"ANSI":        {},
	"POSTGRESQL":  {},
	"ORACLE":      {},
	"MSSQL":       {},
	"DB2":         {},
	"MAXDB":       {},
}

// safeClientCharsets is the ASCII-superset charset allowlist permitted in
// SET NAMES, SET CHARACTER SET, SET character_set_client, and charset introducers.
// Multi-byte stateful/trail-byte encodings (gbk, big5, sjis, cp932, gb18030, etc.)
// are refused fail-closed to prevent backslash-eating quote breakouts.
var safeClientCharsets = map[string]struct{}{
	"utf8":    {},
	"utf8mb3": {},
	"utf8mb4": {},
	"ascii":   {},
	"latin1":  {},
	"binary":  {},
}

type sqlModeState struct {
	noBackslashEscapes bool
	ansiQuotes         bool
}

func (m sqlModeState) canonicalString() string {
	var parts []string
	if m.noBackslashEscapes {
		parts = append(parts, "NO_BACKSLASH_ESCAPES")
	}
	if m.ansiQuotes {
		parts = append(parts, "ANSI_QUOTES")
	}
	return strings.Join(parts, ",")
}

type countingWriter struct {
	w *bufio.Writer
	n int64
}

func (cw *countingWriter) Write(p []byte) (int, error) {
	n, err := cw.w.Write(p)
	cw.n += int64(n)
	return n, err
}

func (cw *countingWriter) WriteByte(b byte) error {
	if err := cw.w.WriteByte(b); err != nil {
		return err
	}
	cw.n++
	return nil
}

func (cw *countingWriter) WriteString(s string) (int, error) {
	n, err := cw.w.WriteString(s)
	cw.n += int64(n)
	return n, err
}

func (cw *countingWriter) Flush() error {
	return cw.w.Flush()
}

type stmtMode int

const (
	modeDeciding stmtMode = iota
	modePassthrough
	modeRewriteDefiner
	modeDrop
)

type loadStage int

const (
	loadNone loadStage = iota
	loadSawLoad
	loadSawDataOrXML
)

type streamSanitizer struct {
	ctx  context.Context
	br   *bufio.Reader
	out  *countingWriter
	opts SanitizeOptions

	stats SanitizeStats

	// Input accounting.
	bytesIn      int64
	newlines     int64
	lastByte     byte
	hasBytes     bool
	lineHasNonWS bool // true once any non-horizontal-WS byte is seen on current line

	// Dynamic SQL lexer state.
	activeDelim   string
	mode          sqlModeState
	savedModes    map[string]sqlModeState
	savedCharsets map[string]bool

	// Executable comment state (/*!...*/ or /*M!...*/).
	inExecComment           bool
	execOpenedInCurrentStmt bool

	// Single-DB tracking.
	primarySchemaLower string
	seenSchemas        map[string]struct{}

	// Per-statement / per-substatement state.
	stmtMode          stmtMode
	atStmtStart       bool
	inNonDelimSubStmt bool // true inside ';'-separated sub-statements under /*! ... */ or DELIMITER != ';'
	stmtPrefixBuf     bytes.Buffer
	firstKeyword      string // lowercased first keyword of current statement
	loadStage         loadStage
	awaitingSecondKW  bool
	// SET statement capture.
	inSetStmt      bool
	setBuf         bytes.Buffer
	setCaptureFull bool
}

// SanitizeStream streams a SQL dump from r to w while enforcing two-scope
// client-command refusal, fail-closed dynamic sql_mode/charset tracking,
// single-DB rewriting, MariaDB line-1 sandbox header stripping, and optional
// DEFINER / GTID_PURGED stripping.
func SanitizeStream(ctx context.Context, r io.Reader, w io.Writer, opts SanitizeOptions) (SanitizeStats, error) {
	if r == nil || w == nil {
		return SanitizeStats{}, sandbox.NewExitError(sandbox.ExitUsage, "sanitizer requires non-nil reader and writer", nil)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return SanitizeStats{}, err
	}

	s := &streamSanitizer{
		ctx:           ctx,
		br:            bufio.NewReaderSize(r, lexerBufSize),
		out:           &countingWriter{w: bufio.NewWriterSize(w, lexerBufSize)},
		opts:          opts,
		activeDelim:   ";",
		savedModes:    make(map[string]sqlModeState),
		savedCharsets: make(map[string]bool),
		seenSchemas:   make(map[string]struct{}),
		atStmtStart:   true,
		stmtMode:      modeDeciding,
	}

	if opts.WrapSessionPreamble {
		const preamble = "SET SESSION foreign_key_checks=0;\nSET SESSION unique_checks=0;\nSET SESSION sql_mode='NO_AUTO_VALUE_ON_ZERO';\n"
		if _, err := s.out.WriteString(preamble); err != nil {
			return s.finishStats(), err
		}
	}

	if err := s.handleLeadingBOMAndLine1(); err != nil {
		return s.finishStats(), err
	}

	if err := s.run(); err != nil {
		return s.finishStats(), err
	}

	if opts.WrapSessionPreamble {
		if s.activeDelim != ";" {
			if _, err := s.out.WriteString("\nDELIMITER ;\n"); err != nil {
				return s.finishStats(), err
			}
		} else {
			if _, err := s.out.WriteString("\n"); err != nil {
				return s.finishStats(), err
			}
		}
		const trailer = "SET SESSION unique_checks=1;\nSET SESSION foreign_key_checks=1;\n"
		if _, err := s.out.WriteString(trailer); err != nil {
			return s.finishStats(), err
		}
	}

	if err := s.out.Flush(); err != nil {
		return s.finishStats(), err
	}
	return s.finishStats(), nil
}

func (s *streamSanitizer) finishStats() SanitizeStats {
	s.stats.BytesIn = s.bytesIn
	s.stats.BytesOut = s.out.n
	if !s.hasBytes {
		s.stats.Lines = 0
	} else if s.lastByte == '\n' {
		s.stats.Lines = s.newlines
	} else {
		s.stats.Lines = s.newlines + 1
	}
	return s.stats
}

func (s *streamSanitizer) readByte() (byte, error) {
	b, err := s.br.ReadByte()
	if err != nil {
		return 0, err
	}
	s.bytesIn++
	s.hasBytes = true
	s.lastByte = b
	if b == '\n' {
		s.newlines++
		s.lineHasNonWS = false
		if s.newlines&1023 == 0 {
			if cerr := s.ctx.Err(); cerr != nil {
				return 0, cerr
			}
		}
	} else if s.bytesIn&65535 == 0 {
		if cerr := s.ctx.Err(); cerr != nil {
			return 0, cerr
		}
	}
	return b, nil
}

func (s *streamSanitizer) peek(n int) ([]byte, error) {
	b, err := s.br.Peek(n)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
		return b, err
	}
	return b, nil
}

func (s *streamSanitizer) discard(n int) error {
	for i := 0; i < n; i++ {
		if _, err := s.readByte(); err != nil {
			return err
		}
	}
	return nil
}

func (s *streamSanitizer) peekWindow() int {
	n := len(s.activeDelim)
	if n < 4 {
		n = 4
	}
	return n
}

func (s *streamSanitizer) matchesActiveDelim(pk []byte) bool {
	return !s.inExecComment && len(pk) >= len(s.activeDelim) && string(pk[:len(s.activeDelim)]) == s.activeDelim
}

// handleLeadingBOMAndLine1 strips an optional UTF-8 BOM at byte 0 and
// unconditionally strips MariaDB's exact line-1 sandbox directive
// (/*!999999\- ... */ or /*M!999999\- ... */) for both MySQL and MariaDB.
func (s *streamSanitizer) handleLeadingBOMAndLine1() error {
	bom, err := s.peek(3)
	if err != nil {
		return err
	}
	if len(bom) == 3 && bom[0] == 0xEF && bom[1] == 0xBB && bom[2] == 0xBF {
		if err := s.discard(3); err != nil {
			return err
		}
	}

	head, err := s.peek(256)
	if err != nil || len(head) == 0 {
		return err
	}

	lineEnd := bytes.IndexByte(head, '\n')
	var line []byte
	var consumeLen int
	if lineEnd >= 0 {
		line = head[:lineEnd]
		consumeLen = lineEnd + 1
	} else if len(head) < 256 {
		line = head
		consumeLen = len(head)
	} else {
		return nil
	}

	if isMariaDBLine1SandboxDirective(line) {
		if err := s.discard(consumeLen); err != nil {
			return err
		}
		s.lineHasNonWS = false
		s.stats.StrippedMariaDBSandboxHeader = true
	}
	return nil
}

// isMariaDBLine1SandboxDirective matches exact line-1
// /*!999999\- ... */ or /*M!999999\- ... */ (case-insensitive, optional
// horizontal whitespace, no extra backslashes or trailing tokens).
func isMariaDBLine1SandboxDirective(line []byte) bool {
	trimmed := bytes.TrimRight(line, "\r")
	trimmed = bytes.Trim(trimmed, " \t")
	if len(trimmed) < 7 {
		return false
	}
	if trimmed[0] != '/' || trimmed[1] != '*' {
		return false
	}
	i := 2
	if i < len(trimmed) && (trimmed[i] == 'M' || trimmed[i] == 'm') {
		i++
	}
	if i >= len(trimmed) || trimmed[i] != '!' {
		return false
	}
	i++
	digitStart := i
	for i < len(trimmed) && trimmed[i] >= '0' && trimmed[i] <= '9' {
		i++
	}
	if i == digitStart {
		return false
	}
	if i+1 >= len(trimmed) || trimmed[i] != '\\' || trimmed[i+1] != '-' {
		return false
	}
	i += 2

	closeIdx := -1
	for j := i; j+1 < len(trimmed); j++ {
		if trimmed[j] == '\\' {
			return false
		}
		if trimmed[j] == '*' && trimmed[j+1] == '/' {
			closeIdx = j
			break
		}
	}
	if closeIdx < 0 {
		return false
	}
	rest := bytes.Trim(trimmed[closeIdx+2:], " \t")
	if len(rest) == 0 {
		return true
	}
	return len(rest) == 1 && rest[0] == ';'
}

func (s *streamSanitizer) emit(p []byte) error {
	if len(p) == 0 {
		return nil
	}
	if s.inSetStmt && !s.setCaptureFull {
		if s.setBuf.Len()+len(p) <= maxSetStmtCapture {
			s.setBuf.Write(p)
		} else {
			s.setCaptureFull = true
		}
	}
	switch s.stmtMode {
	case modeDeciding:
		s.stmtPrefixBuf.Write(p)
		return nil
	case modeDrop:
		return nil
	case modePassthrough, modeRewriteDefiner:
		_, err := s.out.Write(p)
		return err
	default:
		return nil
	}
}

func (s *streamSanitizer) emitByte(b byte) error {
	if s.inSetStmt && !s.setCaptureFull {
		if s.setBuf.Len()+1 <= maxSetStmtCapture {
			s.setBuf.WriteByte(b)
		} else {
			s.setCaptureFull = true
		}
	}
	switch s.stmtMode {
	case modeDeciding:
		s.stmtPrefixBuf.WriteByte(b)
		return nil
	case modeDrop:
		return nil
	case modePassthrough, modeRewriteDefiner:
		return s.out.WriteByte(b)
	default:
		return nil
	}
}

func (s *streamSanitizer) flushPrefixTo(newMode stmtMode) error {
	s.stmtMode = newMode
	if newMode == modeDrop {
		s.stmtPrefixBuf.Reset()
		return nil
	}
	if s.stmtPrefixBuf.Len() > 0 {
		if _, err := s.out.Write(s.stmtPrefixBuf.Bytes()); err != nil {
			return err
		}
		s.stmtPrefixBuf.Reset()
		// Any /*! wrapper previously held in stmtPrefixBuf has now been emitted.
		s.execOpenedInCurrentStmt = false
	}
	return nil
}

func (s *streamSanitizer) finalizeAndResetStatement() error {
	if s.inSetStmt {
		if err := s.applySetSQLMode(s.setBuf.Bytes()); err != nil {
			return err
		}
		s.setBuf.Reset()
		s.inSetStmt = false
		s.setCaptureFull = false
	}
	s.stmtPrefixBuf.Reset()
	s.stmtMode = modeDeciding
	s.atStmtStart = true
	s.execOpenedInCurrentStmt = false
	s.firstKeyword = ""
	s.loadStage = loadNone
	s.awaitingSecondKW = false
	return nil
}

func (s *streamSanitizer) run() error {
	for {
		if err := s.ctx.Err(); err != nil {
			return err
		}

		pk, err := s.peek(s.peekWindow())
		if err != nil {
			return err
		}
		if len(pk) == 0 {
			if s.stmtMode == modeDeciding && s.stmtPrefixBuf.Len() > 0 {
				if err := s.flushPrefixTo(modePassthrough); err != nil {
					return err
				}
			}
			if s.inSetStmt {
				if err := s.applySetSQLMode(s.setBuf.Bytes()); err != nil {
					return err
				}
				s.setBuf.Reset()
				s.inSetStmt = false
				s.setCaptureFull = false
			}
			return nil
		}

		b := pk[0]

		// Scope A: ANY backslash in stateNormal (outside quotes, backticks,
		// and non-executable comments — INCLUDING inside /*! ... */ and /*M! ... */)
		// is rejected immediately with ExitRefusal (3).
		if b == '\\' {
			return s.rejectBackslash(pk)
		}

		// Executable comment close '*/' when currently inside /*! ... */ or /*M! ... */.
		if s.inExecComment && len(pk) >= 2 && pk[0] == '*' && pk[1] == '/' {
			if err := s.discard(2); err != nil {
				return err
			}
			s.lineHasNonWS = true
			s.inExecComment = false
			// If this executable comment opened BEFORE the current dropped
			// sub-statement (e.g. `/*!40101 SELECT 1; SET @@GLOBAL.GTID_PURGED='a' */`),
			// still emit `*/` so the earlier `/*!` stays balanced.
			if s.stmtMode == modeDrop && !s.execOpenedInCurrentStmt {
				if _, err := s.out.WriteString("*/"); err != nil {
					return err
				}
				if err := s.finalizeAndResetStatement(); err != nil {
					return err
				}
				if s.activeDelim == ";" {
					s.inNonDelimSubStmt = false
				}
				continue
			}
			if err := s.emit([]byte("*/")); err != nil {
				return err
			}
			s.execOpenedInCurrentStmt = false
			if s.activeDelim == ";" && !s.inSetStmt {
				s.inNonDelimSubStmt = false
			}
			if s.atStmtStart && s.stmtMode == modeDeciding && s.stmtPrefixBuf.Len() > 0 {
				if _, err := s.out.Write(s.stmtPrefixBuf.Bytes()); err != nil {
					return err
				}
				s.stmtPrefixBuf.Reset()
			}
			continue
		}

		// Comments MUST be checked BEFORE activeDelim so single/multi-char
		// delimiters can never shadow comment openers.
		if b == '#' {
			s.lineHasNonWS = true
			if err := s.consumeLineComment(); err != nil {
				return err
			}
			continue
		}
		if b == '-' && len(pk) >= 2 && pk[1] == '-' && (len(pk) == 2 || isMySQLDashCommentFollower(pk[2])) {
			s.lineHasNonWS = true
			if err := s.consumeLineComment(); err != nil {
				return err
			}
			continue
		}
		if b == '/' && len(pk) >= 2 && pk[1] == '*' {
			s.lineHasNonWS = true
			if err := s.consumeSlashStar(); err != nil {
				return err
			}
			continue
		}

		// Active statement delimiter match (outside executable comments).
		if s.matchesActiveDelim(pk) {
			if err := s.discard(len(s.activeDelim)); err != nil {
				return err
			}
			s.lineHasNonWS = true
			if s.stmtMode == modeDeciding {
				if err := s.flushPrefixTo(modePassthrough); err != nil {
					return err
				}
			}
			if s.stmtMode != modeDrop {
				if _, err := s.out.WriteString(s.activeDelim); err != nil {
					return err
				}
			}
			if err := s.finalizeAndResetStatement(); err != nil {
				return err
			}
			s.inNonDelimSubStmt = false
			continue
		}

		// Semicolon sub-statement boundary (both inside /*! ... */ AND under
		// non-';' DELIMITER such as `DELIMITER //\nSELECT 1; SET sql_mode=...//`).
		// Keep inNonDelimSubStmt=true across finalizeAndResetStatement so SET
		// statements inside routine bodies or multi-statement exec comments fail
		// closed rather than mutating lexer sql_mode / savedModes out of sync.
		if b == ';' {
			if _, err := s.readByte(); err != nil {
				return err
			}
			s.lineHasNonWS = true
			if s.stmtMode == modeDeciding {
				if err := s.flushPrefixTo(modePassthrough); err != nil {
					return err
				}
			}
			if s.stmtMode != modeDrop {
				if _, err := s.out.WriteString(";"); err != nil {
					return err
				}
			}
			s.inNonDelimSubStmt = true
			if err := s.finalizeAndResetStatement(); err != nil {
				return err
			}
			continue
		}

		// Whitespace.
		if isASCIIWhitespace(b) {
			if _, err := s.readByte(); err != nil {
				return err
			}
			if s.atStmtStart && !s.inExecComment && s.stmtMode == modeDeciding && s.stmtPrefixBuf.Len() == 0 {
				if err := s.out.WriteByte(b); err != nil {
					return err
				}
			} else {
				if err := s.emitByte(b); err != nil {
					return err
				}
			}
			continue
		}

		// Single-quoted string literal '...'.
		if b == '\'' {
			s.lineHasNonWS = true
			if s.awaitingSecondKW {
				s.awaitingSecondKW = false
				if err := s.flushPrefixTo(modePassthrough); err != nil {
					return err
				}
			}
			if err := s.consumeQuoted('\'', !s.mode.noBackslashEscapes); err != nil {
				return err
			}
			s.atStmtStart = false
			s.loadStage = loadNone
			continue
		}

		// Double-quoted string literal (default) or identifier (ANSI_QUOTES).
		if b == '"' {
			s.lineHasNonWS = true
			if s.awaitingSecondKW {
				s.awaitingSecondKW = false
				if err := s.flushPrefixTo(modePassthrough); err != nil {
					return err
				}
			}
			backslashEsc := !s.mode.noBackslashEscapes && !s.mode.ansiQuotes
			if err := s.consumeQuoted('"', backslashEsc); err != nil {
				return err
			}
			s.atStmtStart = false
			s.loadStage = loadNone
			continue
		}

		// Backtick-quoted identifier `...` (backslashes never escape).
		if b == '`' {
			s.lineHasNonWS = true
			if s.awaitingSecondKW {
				s.awaitingSecondKW = false
				if err := s.flushPrefixTo(modePassthrough); err != nil {
					return err
				}
			}
			if err := s.consumeQuoted('`', false); err != nil {
				return err
			}
			s.atStmtStart = false
			s.loadStage = loadNone
			continue
		}

		// Unquoted word / keyword / identifier.
		if isIdentStart(b) {
			atLineStart := !s.lineHasNonWS
			s.lineHasNonWS = true
			if err := s.handleWord(atLineStart); err != nil {
				return err
			}
			continue
		}

		// Any other punctuation / digit / operator byte.
		if _, err := s.readByte(); err != nil {
			return err
		}
		s.lineHasNonWS = true
		if (s.atStmtStart || s.awaitingSecondKW) && s.stmtMode == modeDeciding {
			s.awaitingSecondKW = false
			if err := s.flushPrefixTo(modePassthrough); err != nil {
				return err
			}
		}
		s.atStmtStart = false
		s.loadStage = loadNone
		if err := s.emitByte(b); err != nil {
			return err
		}
	}
}

func (s *streamSanitizer) rejectBackslash(pk []byte) error {
	seq := `\`
	if len(pk) >= 2 && pk[1] >= 0x20 && pk[1] <= 0x7E {
		seq = string(pk[:2])
	}
	return sandbox.NewExitError(
		sandbox.ExitRefusal,
		fmt.Sprintf("dump refused at line %d: client backslash shortcut %q is not allowed outside quoted literals or comments", s.currentLine(), seq),
		nil,
	)
}

func (s *streamSanitizer) currentLine() int64 {
	return s.newlines + 1
}

func (s *streamSanitizer) consumeLineComment() error {
	directOut := s.atStmtStart && !s.inExecComment && s.stmtMode == modeDeciding && s.stmtPrefixBuf.Len() == 0
	for {
		b, err := s.readByte()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if directOut {
			if err := s.out.WriteByte(b); err != nil {
				return err
			}
		} else {
			if err := s.emitByte(b); err != nil {
				return err
			}
		}
		if b == '\n' {
			return nil
		}
	}
}

func (s *streamSanitizer) consumeSlashStar() error {
	// Nested '/*' inside an active executable comment is rejected fail-closed so
	// `/*!50000 SELECT 1 /* */ ;` can never desync s.inExecComment.
	if s.inExecComment {
		return sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("dump refused at line %d: nested block comment '/*' inside executable comment is not allowed", s.currentLine()),
			nil,
		)
	}

	pk, err := s.peek(4)
	if err != nil {
		return err
	}
	isExec := false
	prefixLen := 0
	if len(pk) >= 3 && pk[2] == '!' {
		isExec = true
		prefixLen = 3
	} else if len(pk) >= 4 && (pk[2] == 'M' || pk[2] == 'm') && pk[3] == '!' {
		isExec = true
		prefixLen = 4
	}

	if isExec {
		var hdr [4]byte
		copy(hdr[:prefixLen], pk[:prefixLen])
		if err := s.discard(prefixLen); err != nil {
			return err
		}
		if err := s.emit(hdr[:prefixLen]); err != nil {
			return err
		}
		for {
			d, err := s.peek(1)
			if err != nil {
				return err
			}
			if len(d) == 0 || d[0] < '0' || d[0] > '9' {
				break
			}
			b, err := s.readByte()
			if err != nil {
				return err
			}
			if err := s.emitByte(b); err != nil {
				return err
			}
		}
		s.inExecComment = true
		if s.stmtMode == modeDeciding {
			s.execOpenedInCurrentStmt = true
		}
		return nil
	}

	// Standard non-executable block comment /* ... */.
	directOut := s.atStmtStart && !s.inExecComment && s.stmtMode == modeDeciding && s.stmtPrefixBuf.Len() == 0
	if err := s.discard(2); err != nil {
		return err
	}
	if directOut {
		if _, err := s.out.WriteString("/*"); err != nil {
			return err
		}
	} else {
		if err := s.emit([]byte("/*")); err != nil {
			return err
		}
	}
	prevStar := false
	for {
		b, err := s.readByte()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if b != '\n' {
			s.lineHasNonWS = true
		}
		if directOut {
			if err := s.out.WriteByte(b); err != nil {
				return err
			}
		} else {
			if err := s.emitByte(b); err != nil {
				return err
			}
		}
		if prevStar && b == '/' {
			return nil
		}
		prevStar = (b == '*')
	}
}

func (s *streamSanitizer) consumeQuoted(quote byte, backslashEscapes bool) error {
	q, err := s.readByte()
	if err != nil {
		return err
	}
	if err := s.emitByte(q); err != nil {
		return err
	}
	for {
		b, err := s.readByte()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if b != '\n' {
			s.lineHasNonWS = true
		}
		if err := s.emitByte(b); err != nil {
			return err
		}
		if backslashEscapes && b == '\\' {
			next, err := s.readByte()
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				return err
			}
			if next != '\n' {
				s.lineHasNonWS = true
			}
			if err := s.emitByte(next); err != nil {
				return err
			}
			continue
		}
		if b == quote {
			pk, err := s.peek(1)
			if err != nil {
				return err
			}
			if len(pk) == 1 && pk[0] == quote {
				b2, err := s.readByte()
				if err != nil {
					return err
				}
				if err := s.emitByte(b2); err != nil {
					return err
				}
				continue
			}
			return nil
		}
	}
}

// readWordBytes reads an unquoted SQL identifier/keyword, stopping immediately
// before an active non-default delimiter (e.g. `SELECT a$$` / `END$$` when
// `DELIMITER $$` is active).
func (s *streamSanitizer) readWordBytes() ([]byte, error) {
	var word []byte
	delimLen := len(s.activeDelim)
	for {
		if !s.inExecComment && delimLen > 0 {
			dp, err := s.peek(delimLen)
			if err != nil {
				return nil, err
			}
			if len(dp) >= delimLen && string(dp[:delimLen]) == s.activeDelim {
				break
			}
		}
		pk, err := s.peek(1)
		if err != nil {
			return nil, err
		}
		if len(pk) == 0 || !isIdentPart(pk[0]) {
			break
		}
		b, err := s.readByte()
		if err != nil {
			return nil, err
		}
		word = append(word, b)
	}
	return word, nil
}

func (s *streamSanitizer) handleWord(atLineStart bool) error {
	word, err := s.readWordBytes()
	if err != nil {
		return err
	}
	lower := strings.ToLower(string(word))

	// Scope B: reject word-form client directives at statement start (including
	// ';'-separated sub-statements inside /*! ... */ or under non-';' DELIMITER).
	if s.atStmtStart {
		if _, blocked := scopeBBlocked[lower]; blocked {
			return sandbox.NewExitError(
				sandbox.ExitRefusal,
				fmt.Sprintf("dump refused at line %d: client directive %q is not allowed", s.currentLine(), lower),
				nil,
			)
		}
	}

	// LOAD [DATA|XML] [LOW_PRIORITY|CONCURRENT] LOCAL INFILE detection.
	if s.atStmtStart && lower == "load" {
		s.loadStage = loadSawLoad
		s.atStmtStart = false
		s.firstKeyword = "load"
		return s.emit(word)
	}
	if !s.atStmtStart && s.loadStage != loadNone {
		switch s.loadStage {
		case loadSawLoad:
			if lower == "data" || lower == "xml" {
				s.loadStage = loadSawDataOrXML
				return s.emit(word)
			}
			s.loadStage = loadNone
			if s.stmtMode == modeDeciding {
				if err := s.flushPrefixTo(modePassthrough); err != nil {
					return err
				}
			}
		case loadSawDataOrXML:
			if lower == "low_priority" || lower == "concurrent" {
				return s.emit(word)
			}
			if lower == "local" {
				return sandbox.NewExitError(
					sandbox.ExitRefusal,
					fmt.Sprintf("dump refused at line %d: LOAD DATA/XML LOCAL INFILE is not allowed", s.currentLine()),
					nil,
				)
			}
			s.loadStage = loadNone
			if s.stmtMode == modeDeciding {
				if err := s.flushPrefixTo(modePassthrough); err != nil {
					return err
				}
			}
		}
	}

	// Statement-start dispatch.
	if s.atStmtStart {
		s.atStmtStart = false
		s.firstKeyword = lower

		switch lower {
		case "delimiter":
			if s.inExecComment {
				return sandbox.NewExitError(
					sandbox.ExitRefusal,
					fmt.Sprintf("dump refused at line %d: DELIMITER is not allowed inside executable comments", s.currentLine()),
					nil,
				)
			}
			if !atLineStart {
				return sandbox.NewExitError(
					sandbox.ExitRefusal,
					fmt.Sprintf("dump refused at line %d: DELIMITER directive must appear at the start of a line", s.currentLine()),
					nil,
				)
			}
			return s.handleDelimiterLine()

		case "use":
			return s.handleUseStatement()

		case "create", "drop", "alter":
			s.awaitingSecondKW = true
			return s.emit(word)

		case "set":
			return s.handleSetStatementStart(word)

		default:
			if err := s.flushPrefixTo(modePassthrough); err != nil {
				return err
			}
			return s.emit(word)
		}
	}

	// Second-keyword disambiguation for CREATE / DROP / ALTER.
	if s.awaitingSecondKW {
		s.awaitingSecondKW = false
		switch s.firstKeyword {
		case "create":
			if lower == "database" || lower == "schema" {
				return s.handleDatabaseDDLStatement()
			}
			if lower == "table" || lower == "temporary" || lower == "index" ||
				lower == "unique" || lower == "fulltext" || lower == "spatial" ||
				lower == "tablespace" || lower == "logfile" || lower == "server" ||
				lower == "user" || lower == "role" {
				if err := s.flushPrefixTo(modePassthrough); err != nil {
					return err
				}
				return s.emit(word)
			}
			if s.opts.StripDefiner {
				if err := s.flushPrefixTo(modeRewriteDefiner); err != nil {
					return err
				}
				return s.handleDefinerWord(word, lower)
			}
			if err := s.flushPrefixTo(modePassthrough); err != nil {
				return err
			}
			return s.emit(word)

		case "drop":
			if lower == "database" || lower == "schema" {
				return s.handleDatabaseDDLStatement()
			}
			if err := s.flushPrefixTo(modePassthrough); err != nil {
				return err
			}
			return s.emit(word)

		case "alter":
			if lower == "database" || lower == "schema" {
				return s.handleDatabaseDDLStatement()
			}
			if lower == "table" || lower == "tablespace" || lower == "instance" || lower == "user" {
				if err := s.flushPrefixTo(modePassthrough); err != nil {
					return err
				}
				return s.emit(word)
			}
			if s.opts.StripDefiner {
				if err := s.flushPrefixTo(modeRewriteDefiner); err != nil {
					return err
				}
				return s.handleDefinerWord(word, lower)
			}
			if err := s.flushPrefixTo(modePassthrough); err != nil {
				return err
			}
			return s.emit(word)
		}
	}

	// DEFINER and SQL SECURITY DEFINER rewriting in CREATE/ALTER headers.
	if s.stmtMode == modeRewriteDefiner && s.opts.StripDefiner {
		// Exit header rewrite mode once routine/view/trigger body begins so
		// `WHERE definer = ...` inside bodies is never mutated.
		if lower == "as" || lower == "begin" || lower == "for" {
			s.stmtMode = modePassthrough
			return s.emit(word)
		}
		return s.handleDefinerWord(word, lower)
	}

	return s.emit(word)
}

// handleDelimiterLine parses a line-start DELIMITER <safe-token> directive,
// rejects unsafe or malformed tokens with ExitRefusal (3), normalizes CRLF to LF,
// and updates activeDelim.
func (s *streamSanitizer) handleDelimiterLine() error {
	lineNum := s.currentLine()
	s.stmtPrefixBuf.Reset()

	var lineBuf []byte
	for {
		b, err := s.readByte()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if b == '\n' {
			break
		}
		if len(lineBuf) > 1024 {
			return sandbox.NewExitError(
				sandbox.ExitRefusal,
				fmt.Sprintf("dump refused at line %d: DELIMITER line is excessively long", lineNum),
				nil,
			)
		}
		lineBuf = append(lineBuf, b)
	}

	line := bytes.TrimRight(lineBuf, "\r")
	if len(line) == 0 || (line[0] != ' ' && line[0] != '\t') {
		return sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("dump refused at line %d: malformed DELIMITER directive", lineNum),
			nil,
		)
	}
	rest := bytes.TrimLeft(line, " \t")
	if len(rest) == 0 {
		return sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("dump refused at line %d: DELIMITER directive missing token", lineNum),
			nil,
		)
	}
	tokEnd := 0
	for tokEnd < len(rest) && rest[tokEnd] != ' ' && rest[tokEnd] != '\t' {
		tokEnd++
	}
	tok := rest[:tokEnd]
	trailing := bytes.Trim(rest[tokEnd:], " \t")
	if len(trailing) > 0 {
		return sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("dump refused at line %d: unexpected trailing content on DELIMITER line", lineNum),
			nil,
		)
	}
	if !isSafeDelimiterToken(tok) {
		return sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("dump refused at line %d: unsafe DELIMITER token %q", lineNum, string(tok)),
			nil,
		)
	}

	s.activeDelim = string(tok)
	if _, err := s.out.WriteString("DELIMITER " + s.activeDelim + "\n"); err != nil {
		return err
	}
	if err := s.finalizeAndResetStatement(); err != nil {
		return err
	}
	s.inNonDelimSubStmt = false
	return nil
}

// isSafeDelimiterToken permits standard punctuation delimiters (;, ;;, //, $$, |, ||, etc.)
// while rejecting letters/digits/underscore, whitespace, control characters, quotes,
// backslashes, comment markers (#, --, /*, */), any token starting with '-', and single '/'.
func isSafeDelimiterToken(tok []byte) bool {
	if len(tok) == 0 || len(tok) > maxDelimiterLen {
		return false
	}
	if tok[0] == '-' {
		return false
	}
	if len(tok) == 1 && tok[0] == '/' {
		return false
	}
	for _, b := range tok {
		if b < 0x21 || b > 0x7E {
			return false
		}
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' {
			return false
		}
		switch b {
		case '\\', '\'', '"', '`', '#':
			return false
		}
	}
	str := string(tok)
	if strings.Contains(str, "/*") || strings.Contains(str, "*/") || strings.Contains(str, "--") {
		return false
	}
	return true
}

// handleUseStatement handles statement-start `USE <schema>;`, registering the
// schema in single-DB mode and rewriting it to `USE `<TargetDB>`;`.
func (s *streamSanitizer) handleUseStatement() error {
	schema, tailDelim, err := s.consumeSchemaStatement(false)
	if err != nil {
		return err
	}
	if schema == "" {
		if err := s.flushPrefixTo(modePassthrough); err != nil {
			return err
		}
		if tailDelim != "" {
			if _, err := s.out.WriteString(tailDelim); err != nil {
				return err
			}
		}
		if err := s.finalizeAndResetStatement(); err != nil {
			return err
		}
		s.updateNonDelimStateAfterSchema(tailDelim)
		return nil
	}

	if isSystemSchema(schema) {
		if _, err := s.out.WriteString("USE " + backtickEscape(schema)); err != nil {
			return err
		}
		if tailDelim != "" {
			if _, err := s.out.WriteString(tailDelim); err != nil {
				return err
			}
		}
		if err := s.finalizeAndResetStatement(); err != nil {
			return err
		}
		s.updateNonDelimStateAfterSchema(tailDelim)
		return nil
	}

	if err := s.trackUserSchema(schema); err != nil {
		return err
	}

	target := s.opts.TargetDB
	if target == "" {
		target = schema
	}
	if _, err := s.out.WriteString("USE " + backtickEscape(target)); err != nil {
		return err
	}
	if tailDelim != "" {
		if _, err := s.out.WriteString(tailDelim); err != nil {
			return err
		}
	}
	if err := s.finalizeAndResetStatement(); err != nil {
		return err
	}
	s.updateNonDelimStateAfterSchema(tailDelim)
	return nil
}

// handleDatabaseDDLStatement handles `CREATE|DROP|ALTER DATABASE|SCHEMA`,
// tracking the referenced user schema and dropping the statement in single-DB mode.
func (s *streamSanitizer) handleDatabaseDDLStatement() error {
	schema, tailDelim, err := s.consumeSchemaStatement(true)
	if err != nil {
		return err
	}
	if schema != "" && !isSystemSchema(schema) {
		if err := s.trackUserSchema(schema); err != nil {
			return err
		}
	}
	if err := s.finalizeAndResetStatement(); err != nil {
		return err
	}
	s.updateNonDelimStateAfterSchema(tailDelim)
	return nil
}

func (s *streamSanitizer) updateNonDelimStateAfterSchema(tailDelim string) {
	if tailDelim == ";" && (s.inExecComment || s.activeDelim != ";") {
		s.inNonDelimSubStmt = true
	} else if !s.inExecComment && tailDelim == s.activeDelim {
		s.inNonDelimSubStmt = false
	}
}

func (s *streamSanitizer) trackUserSchema(schema string) error {
	lower := strings.ToLower(schema)
	if s.primarySchemaLower == "" {
		s.primarySchemaLower = lower
		s.seenSchemas[lower] = struct{}{}
		s.stats.RewrittenDBs = append(s.stats.RewrittenDBs, schema)
		return nil
	}
	if lower != s.primarySchemaLower {
		return sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("dump references multiple user databases (%q and %q), which is not supported in single-DB v0.1 mode", s.stats.RewrittenDBs[0], schema),
			"dump a single database or split the dump per database",
			nil,
		)
	}
	return nil
}

// consumeSchemaStatement scans the remainder of a USE / CREATE|DROP|ALTER DATABASE|SCHEMA
// statement until activeDelim, ';', balanced exec-comment close, or EOF, enforcing
// Scope A and comment precedence on every byte.
func (s *streamSanitizer) consumeSchemaStatement(allowIfClause bool) (schema string, tailDelim string, err error) {
	s.stmtMode = modeDrop
	s.stmtPrefixBuf.Reset()

	var gotSchema bool

	for {
		if err := s.ctx.Err(); err != nil {
			return "", "", err
		}
		pk, err := s.peek(s.peekWindow())
		if err != nil {
			return "", "", err
		}
		if len(pk) == 0 {
			return schema, "", nil
		}
		b := pk[0]
		if b == '\\' {
			return "", "", s.rejectBackslash(pk)
		}
		if s.inExecComment && len(pk) >= 2 && pk[0] == '*' && pk[1] == '/' {
			if !s.execOpenedInCurrentStmt {
				// Leave closing '*/' for run() so the earlier emitted '/*!' stays balanced.
				return schema, "", nil
			}
			if err := s.discard(2); err != nil {
				return "", "", err
			}
			s.lineHasNonWS = true
			s.inExecComment = false
			s.execOpenedInCurrentStmt = false
			continue
		}
		// Comments before delimiter check.
		if b == '#' || (b == '-' && len(pk) >= 2 && pk[1] == '-' && (len(pk) == 2 || isMySQLDashCommentFollower(pk[2]))) {
			s.lineHasNonWS = true
			if err := s.consumeLineComment(); err != nil {
				return "", "", err
			}
			continue
		}
		if b == '/' && len(pk) >= 2 && pk[1] == '*' {
			s.lineHasNonWS = true
			if err := s.consumeSlashStar(); err != nil {
				return "", "", err
			}
			continue
		}
		if s.matchesActiveDelim(pk) {
			if err := s.discard(len(s.activeDelim)); err != nil {
				return "", "", err
			}
			s.lineHasNonWS = true
			return schema, s.activeDelim, nil
		}
		if b == ';' {
			if _, err := s.readByte(); err != nil {
				return "", "", err
			}
			s.lineHasNonWS = true
			return schema, ";", nil
		}
		if isASCIIWhitespace(b) {
			if _, err := s.readByte(); err != nil {
				return "", "", err
			}
			continue
		}
		if b == '`' || (b == '"' && s.mode.ansiQuotes) {
			s.lineHasNonWS = true
			val, err := s.readQuotedValue(b, false)
			if err != nil {
				return "", "", err
			}
			if !gotSchema {
				schema = val
				gotSchema = true
			}
			continue
		}
		if b == '\'' || b == '"' {
			s.lineHasNonWS = true
			backslashEsc := !s.mode.noBackslashEscapes && (b == '\'' || !s.mode.ansiQuotes)
			if err := s.consumeQuoted(b, backslashEsc); err != nil {
				return "", "", err
			}
			continue
		}
		if isIdentStart(b) {
			s.lineHasNonWS = true
			w, err := s.readWordBytes()
			if err != nil {
				return "", "", err
			}
			if !gotSchema {
				lw := strings.ToLower(string(w))
				if allowIfClause && (lw == "if" || lw == "not" || lw == "exists") {
					continue
				}
				schema = string(w)
				gotSchema = true
			}
			continue
		}
		s.lineHasNonWS = true
		if _, err := s.readByte(); err != nil {
			return "", "", err
		}
	}
}

// handleSetStatementStart inspects the target variable of a SET statement to
// strip GTID_PURGED / SQL_LOG_BIN (when opts.StripGTIDPurged) or stream
// through while capturing the full SET statement for fail-closed sql_mode and
// charset validation.
func (s *streamSanitizer) handleSetStatementStart(setWord []byte) error {
	if err := s.emit(setWord); err != nil {
		return err
	}

	var captured bytes.Buffer
	captured.Write(setWord)

	var targetTokens []string
	for len(targetTokens) < 8 {
		pk, err := s.peek(s.peekWindow())
		if err != nil {
			return err
		}
		if len(pk) == 0 {
			break
		}
		b := pk[0]
		if b == '\\' {
			return s.rejectBackslash(pk)
		}
		if s.inExecComment && len(pk) >= 2 && pk[0] == '*' && pk[1] == '/' {
			if !s.execOpenedInCurrentStmt {
				break
			}
			if err := s.discard(2); err != nil {
				return err
			}
			s.lineHasNonWS = true
			s.inExecComment = false
			s.execOpenedInCurrentStmt = false
			captured.WriteString("*/")
			if err := s.emit([]byte("*/")); err != nil {
				return err
			}
			continue
		}
		// Check comments before delimiter match.
		if b == '#' || (b == '-' && len(pk) >= 2 && pk[1] == '-' && (len(pk) == 2 || isMySQLDashCommentFollower(pk[2]))) {
			s.lineHasNonWS = true
			if err := s.consumeLineComment(); err != nil {
				return err
			}
			captured.WriteByte(' ')
			continue
		}
		if b == '/' && len(pk) >= 2 && pk[1] == '*' {
			s.lineHasNonWS = true
			if err := s.consumeSlashStar(); err != nil {
				return err
			}
			captured.WriteByte(' ')
			continue
		}
		if s.matchesActiveDelim(pk) || b == ';' {
			break
		}
		if isASCIIWhitespace(b) {
			rb, err := s.readByte()
			if err != nil {
				return err
			}
			captured.WriteByte(rb)
			if err := s.emitByte(rb); err != nil {
				return err
			}
			continue
		}
		if b == '=' || b == ':' {
			break
		}
		if b == '@' || b == '.' {
			rb, err := s.readByte()
			if err != nil {
				return err
			}
			s.lineHasNonWS = true
			captured.WriteByte(rb)
			if err := s.emitByte(rb); err != nil {
				return err
			}
			if b == '@' {
				targetTokens = append(targetTokens, "@")
			} else {
				targetTokens = append(targetTokens, ".")
			}
			continue
		}
		if b == '`' {
			s.lineHasNonWS = true
			val, raw, err := s.readQuotedRaw('`', false)
			if err != nil {
				return err
			}
			captured.Write(raw)
			if err := s.emit(raw); err != nil {
				return err
			}
			targetTokens = append(targetTokens, strings.ToLower(val))
			continue
		}
		if isIdentStart(b) {
			s.lineHasNonWS = true
			w, err := s.readWordBytes()
			if err != nil {
				return err
			}
			captured.Write(w)
			if err := s.emit(w); err != nil {
				return err
			}
			targetTokens = append(targetTokens, strings.ToLower(string(w)))
			continue
		}
		break
	}

	if s.opts.StripGTIDPurged {
		if isGTIDPurgedTarget(targetTokens) {
			s.stats.StrippedGTID++
			return s.flushPrefixTo(modeDrop)
		}
		if isSQLLogBinTarget(targetTokens) {
			return s.flushPrefixTo(modeDrop)
		}
	}

	s.inSetStmt = true
	s.setCaptureFull = false
	s.setBuf.Reset()
	s.setBuf.Write(captured.Bytes())
	return s.flushPrefixTo(modePassthrough)
}

func isGTIDPurgedTarget(toks []string) bool {
	joined := strings.Join(toks, "")
	switch joined {
	case "@@global.gtid_purged", "@@gtid_purged", "globalgtid_purged":
		return true
	}
	for i, t := range toks {
		if t == "gtid_purged" && (i == 0 || toks[i-1] == "." || toks[i-1] == "global" || toks[i-1] == "@") {
			return true
		}
	}
	return false
}

func isSQLLogBinTarget(toks []string) bool {
	joined := strings.Join(toks, "")
	switch joined {
	case "@@session.sql_log_bin", "@@local.sql_log_bin", "@@sql_log_bin", "sessionsql_log_bin", "localsql_log_bin", "sql_log_bin":
		return true
	}
	return false
}

// applySetSQLMode inspects a completed SET statement fail-closed:
//   - refuses SET statements exceeding maxSetStmtCapture (prevents padding bypasses)
//   - validates SET NAMES / SET CHARACTER SET / SET character_set_client against
//     the safe ASCII-superset charset allowlist
//   - statically evaluates SET sql_mode assignments and refuses dynamic, numeric,
//     hex, parenthesized, adjacent-literal, or unknown-variable RHS forms.
func (s *streamSanitizer) applySetSQLMode(stmt []byte) error {
	if s.setCaptureFull {
		return sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("dump refused at line %d: SET statement exceeds %d-byte inspection limit", s.currentLine(), maxSetStmtCapture),
			nil,
		)
	}
	if len(stmt) == 0 {
		return nil
	}

	tokens := tokenizeSetExpr(stmt, s.mode)
	idx := 0
	if idx < len(tokens) && strings.EqualFold(tokens[idx].text, "SET") && !tokens[idx].quoted {
		idx++
	}
	if idx >= len(tokens) {
		return nil
	}

	// Handle `SET NAMES <cs> [COLLATE <coll>]` and `SET CHARACTER SET <cs>` / `SET CHARSET <cs>`.
	if !tokens[idx].quoted {
		kw := strings.ToUpper(tokens[idx].text)
		if kw == "NAMES" || kw == "CHARSET" ||
			(kw == "CHARACTER" && idx+1 < len(tokens) && !tokens[idx+1].quoted && strings.EqualFold(tokens[idx+1].text, "SET")) {
			if s.inNonDelimSubStmt {
				return sandbox.NewExitError(
					sandbox.ExitRefusal,
					fmt.Sprintf("dump refused at line %d: SET %s is not allowed inside a routine or non-delimiter sub-statement", s.currentLine(), kw),
					nil,
				)
			}
			if kw == "NAMES" {
				return s.validateSetNames(tokens[idx+1:])
			}
			if kw == "CHARSET" {
				return s.validateSetCharacterSet(tokens[idx+1:])
			}
			return s.validateSetCharacterSet(tokens[idx+2:])
		}
	}

	// Split comma-separated assignments at top-level parenthesis depth 0.
	depth := 0
	assignStart := idx
	for i := idx; i <= len(tokens); i++ {
		if i < len(tokens) {
			if !tokens[i].quoted && tokens[i].text == "(" {
				depth++
				continue
			}
			if !tokens[i].quoted && tokens[i].text == ")" && depth > 0 {
				depth--
				continue
			}
			if depth > 0 || tokens[i].quoted || tokens[i].text != "," {
				continue
			}
		}
		if assignStart < i {
			if err := s.applySingleSetAssignment(tokens[assignStart:i]); err != nil {
				return err
			}
		}
		assignStart = i + 1
	}
	return nil
}

func (s *streamSanitizer) validateSetNames(rest []setTok) error {
	if len(rest) == 0 {
		return sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("dump refused at line %d: malformed SET NAMES directive", s.currentLine()),
			nil,
		)
	}
	csTok := rest[0]
	if !isSafeCharsetToken(csTok, s.mode) {
		return sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("dump refused at line %d: unsafe or dynamic charset %q in SET NAMES", s.currentLine(), csTok.text),
			nil,
		)
	}
	tail := rest[1:]
	if len(tail) == 0 {
		return nil
	}
	// Optional `COLLATE <static-collation|DEFAULT>`.
	if len(tail) == 2 && !tail[0].quoted && strings.EqualFold(tail[0].text, "COLLATE") &&
		(tail[1].quoted || isIdentToken(tail[1].text)) {
		return nil
	}
	return sandbox.NewExitError(
		sandbox.ExitRefusal,
		fmt.Sprintf("dump refused at line %d: unsupported expression in SET NAMES", s.currentLine()),
		nil,
	)
}

func (s *streamSanitizer) validateSetCharacterSet(rest []setTok) error {
	if len(rest) != 1 || !isSafeCharsetToken(rest[0], s.mode) {
		return sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("dump refused at line %d: unsafe or dynamic charset in SET CHARACTER SET", s.currentLine()),
			nil,
		)
	}
	return nil
}

func isSafeCharsetToken(tok setTok, mode sqlModeState) bool {
	if tok.quoted {
		if tok.quote == '`' || (tok.quote == '"' && mode.ansiQuotes) {
			return isSafeCharsetName(tok.text)
		}
		return isSafeCharsetName(tok.text)
	}
	if strings.EqualFold(tok.text, "DEFAULT") {
		return true
	}
	return isSafeCharsetName(tok.text)
}

func isSafeCharsetName(name string) bool {
	_, ok := safeClientCharsets[strings.ToLower(strings.TrimSpace(name))]
	return ok
}

func isSafeCharsetIntroducer(raw string) bool {
	if strings.EqualFold(raw, "N") {
		return true
	}
	if !strings.HasPrefix(raw, "_") {
		return false
	}
	return isSafeCharsetName(raw[1:])
}

type setTok struct {
	text   string
	quoted bool
	quote  byte
}

func tokenizeSetExpr(src []byte, mode sqlModeState) []setTok {
	var toks []setTok
	i := 0
	for i < len(src) {
		b := src[i]
		if isASCIIWhitespace(b) {
			i++
			continue
		}
		if b == '/' && i+1 < len(src) && src[i+1] == '*' {
			if i+2 < len(src) && src[i+2] == '!' {
				i += 3
				for i < len(src) && src[i] >= '0' && src[i] <= '9' {
					i++
				}
				continue
			}
			if i+3 < len(src) && (src[i+2] == 'M' || src[i+2] == 'm') && src[i+3] == '!' {
				i += 4
				for i < len(src) && src[i] >= '0' && src[i] <= '9' {
					i++
				}
				continue
			}
			i += 2
			for i+1 < len(src) && !(src[i] == '*' && src[i+1] == '/') {
				i++
			}
			if i+1 < len(src) {
				i += 2
			}
			continue
		}
		if b == '*' && i+1 < len(src) && src[i+1] == '/' {
			i += 2
			continue
		}
		if b == '#' {
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		}
		if b == '-' && i+1 < len(src) && src[i+1] == '-' && (i+2 == len(src) || isMySQLDashCommentFollower(src[i+2])) {
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		}
		if b == '\'' || b == '"' || b == '`' {
			q := b
			backslashEsc := (q == '\'' && !mode.noBackslashEscapes) || (q == '"' && !mode.noBackslashEscapes && !mode.ansiQuotes)
			i++
			var buf bytes.Buffer
			for i < len(src) {
				c := src[i]
				i++
				if backslashEsc && c == '\\' && i < len(src) {
					buf.WriteByte(src[i])
					i++
					continue
				}
				if c == q {
					if i < len(src) && src[i] == q {
						buf.WriteByte(q)
						i++
						continue
					}
					break
				}
				buf.WriteByte(c)
			}
			toks = append(toks, setTok{text: buf.String(), quoted: true, quote: q})
			continue
		}
		if b == ':' && i+1 < len(src) && src[i+1] == '=' {
			toks = append(toks, setTok{text: ":="})
			i += 2
			continue
		}
		if b == '@' && i+1 < len(src) && src[i+1] == '@' {
			toks = append(toks, setTok{text: "@@"})
			i += 2
			continue
		}
		if isIdentStart(b) {
			start := i
			for i < len(src) && isIdentPart(src[i]) {
				i++
			}
			toks = append(toks, setTok{text: string(src[start:i])})
			continue
		}
		// Numeric / hex literals (0x..., digits) MUST be preserved as tokens so
		// numeric sql_mode assignments are never silently skipped.
		if b >= '0' && b <= '9' {
			start := i
			for i < len(src) && (isIdentPart(src[i]) || src[i] == '.') {
				i++
			}
			toks = append(toks, setTok{text: string(src[start:i])})
			continue
		}
		// Preserve every other punctuation/operator token verbatim.
		toks = append(toks, setTok{text: string(b)})
		i++
	}
	return toks
}

func (s *streamSanitizer) applySingleSetAssignment(toks []setTok) error {
	eqIdx := -1
	for i, t := range toks {
		if !t.quoted && (t.text == "=" || t.text == ":=") {
			eqIdx = i
			break
		}
	}
	if eqIdx <= 0 {
		return nil
	}
	lhs := toks[:eqIdx]
	rhs := toks[eqIdx+1:]

	// User variable tracking: `@var = @@SQL_MODE` or `@var = @@CHARACTER_SET_CLIENT`.
	if len(lhs) == 2 && !lhs[0].quoted && lhs[0].text == "@" {
		varName := strings.ToLower(lhs[1].text)
		if s.inNonDelimSubStmt {
			_, trackedMode := s.savedModes[varName]
			_, trackedCharset := s.savedCharsets[varName]
			if trackedMode || trackedCharset ||
				rhsReferencesSysVar(rhs, "sql_mode") ||
				rhsReferencesSysVar(rhs, "character_set_client") {
				return sandbox.NewExitError(
					sandbox.ExitRefusal,
					fmt.Sprintf("dump refused at line %d: sql_mode/charset variable @%s cannot be mutated inside a routine or non-delimiter sub-statement", s.currentLine(), lhs[1].text),
					nil,
				)
			}
			return nil
		}
		if isSysVarRef(rhs, "sql_mode") {
			s.savedModes[varName] = s.mode
		} else {
			delete(s.savedModes, varName)
		}
		if isSysVarRef(rhs, "character_set_client") {
			s.savedCharsets[varName] = true
		} else {
			delete(s.savedCharsets, varName)
		}
		return nil
	}

	// Fail-closed validation of `character_set_client` assignments.
	if isSysVarRef(lhs, "character_set_client") {
		if s.inNonDelimSubStmt {
			return sandbox.NewExitError(
				sandbox.ExitRefusal,
				fmt.Sprintf("dump refused at line %d: SET character_set_client is not allowed inside a routine or non-delimiter sub-statement", s.currentLine()),
				nil,
			)
		}
		if len(rhs) == 0 {
			return sandbox.NewExitError(
				sandbox.ExitRefusal,
				fmt.Sprintf("dump refused at line %d: empty character_set_client assignment", s.currentLine()),
				nil,
			)
		}
		if len(rhs) == 1 && isSafeCharsetToken(rhs[0], s.mode) {
			return nil
		}
		if len(rhs) == 2 && !rhs[0].quoted && rhs[0].text == "@" && s.savedCharsets[strings.ToLower(rhs[1].text)] {
			return nil
		}
		return sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("dump refused at line %d: unsafe or dynamic character_set_client assignment", s.currentLine()),
			nil,
		)
	}

	// Fail-closed evaluation of `sql_mode` assignments.
	if !isSysVarRef(lhs, "sql_mode") {
		return nil
	}
	if s.inNonDelimSubStmt {
		return sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("dump refused at line %d: SET sql_mode is not allowed inside a routine or non-delimiter sub-statement", s.currentLine()),
			nil,
		)
	}

	nextMode, err := s.evalSQLModeRHS(rhs)
	if err != nil {
		return err
	}
	s.mode = nextMode
	return nil
}

func rhsReferencesSysVar(rhs []setTok, name string) bool {
	if isSysVarRef(rhs, name) {
		return true
	}
	for _, t := range rhs {
		if (!t.quoted || t.quote == '`') && strings.EqualFold(t.text, name) {
			return true
		}
	}
	return false
}

// evalSQLModeRHS statically evaluates an allowed sql_mode RHS or fails closed
// with ExitRefusal (3).
func (s *streamSanitizer) evalSQLModeRHS(rhs []setTok) (sqlModeState, error) {
	if len(rhs) == 0 {
		return sqlModeState{}, sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("dump refused at line %d: empty sql_mode assignment", s.currentLine()),
			nil,
		)
	}

	// 1. DEFAULT
	if len(rhs) == 1 && !rhs[0].quoted && strings.EqualFold(rhs[0].text, "DEFAULT") {
		return sqlModeState{}, nil
	}

	// 2. Single string literal (optionally with safe ASCII-superset charset introducer).
	if str, ok, err := s.evalStaticStringAtom(rhs); err != nil {
		return sqlModeState{}, err
	} else if ok {
		return parseSQLModeString(str), nil
	}

	// 3. Known saved variable (`@OLD_SQL_MODE` previously captured from `@@SQL_MODE`).
	if len(rhs) == 2 && !rhs[0].quoted && rhs[0].text == "@" {
		if saved, ok := s.savedModes[strings.ToLower(rhs[1].text)]; ok {
			return saved, nil
		}
		return sqlModeState{}, sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("dump refused at line %d: dynamic sql_mode variable @%s is not allowed", s.currentLine(), rhs[1].text),
			nil,
		)
	}

	// 4. CONCAT(...) / CONCAT_WS(...) over static string atoms, @@sql_mode, and known saved vars.
	if len(rhs) >= 4 && !rhs[0].quoted && !rhs[1].quoted && rhs[1].text == "(" &&
		!rhs[len(rhs)-1].quoted && rhs[len(rhs)-1].text == ")" {
		fn := strings.ToUpper(rhs[0].text)
		if fn == "CONCAT" || fn == "CONCAT_WS" {
			return s.evalConcatSQLMode(fn, rhs[2:len(rhs)-1])
		}
	}

	return sqlModeState{}, sandbox.NewExitError(
		sandbox.ExitRefusal,
		fmt.Sprintf("dump refused at line %d: dynamic or non-literal sql_mode assignment is not allowed", s.currentLine()),
		nil,
	)
}

func (s *streamSanitizer) evalStaticStringAtom(toks []setTok) (string, bool, error) {
	if len(toks) == 1 && toks[0].quoted && (toks[0].quote == '\'' || (toks[0].quote == '"' && !s.mode.ansiQuotes)) {
		return toks[0].text, true, nil
	}
	if len(toks) == 2 && !toks[0].quoted && toks[1].quoted &&
		(toks[1].quote == '\'' || (toks[1].quote == '"' && !s.mode.ansiQuotes)) {
		intro := toks[0].text
		if strings.HasPrefix(intro, "_") || strings.EqualFold(intro, "N") {
			if !isSafeCharsetIntroducer(intro) {
				return "", false, sandbox.NewExitError(
					sandbox.ExitRefusal,
					fmt.Sprintf("dump refused at line %d: unsafe charset introducer %q in sql_mode assignment", s.currentLine(), intro),
					nil,
				)
			}
			return toks[1].text, true, nil
		}
	}
	return "", false, nil
}

func (s *streamSanitizer) evalConcatSQLMode(fn string, inner []setTok) (sqlModeState, error) {
	if len(inner) == 0 {
		return sqlModeState{}, sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("dump refused at line %d: empty %s() in sql_mode assignment", s.currentLine(), fn),
			nil,
		)
	}

	// Split top-level comma-separated arguments, rejecting any nested parens.
	var args [][]setTok
	start := 0
	for i := 0; i <= len(inner); i++ {
		if i < len(inner) {
			if !inner[i].quoted && (inner[i].text == "(" || inner[i].text == ")") {
				return sqlModeState{}, sandbox.NewExitError(
					sandbox.ExitRefusal,
					fmt.Sprintf("dump refused at line %d: nested expression in %s() sql_mode assignment is not allowed", s.currentLine(), fn),
					nil,
				)
			}
			if !inner[i].quoted && inner[i].text == "," {
				args = append(args, inner[start:i])
				start = i + 1
			}
		} else {
			args = append(args, inner[start:i])
		}
	}

	evalArg := func(arg []setTok) (string, error) {
		if len(arg) == 0 {
			return "", sandbox.NewExitError(
				sandbox.ExitRefusal,
				fmt.Sprintf("dump refused at line %d: empty argument in %s() sql_mode assignment", s.currentLine(), fn),
				nil,
			)
		}
		if str, ok, err := s.evalStaticStringAtom(arg); err != nil {
			return "", err
		} else if ok {
			return str, nil
		}
		if isSysVarRef(arg, "sql_mode") {
			return s.mode.canonicalString(), nil
		}
		if len(arg) == 2 && !arg[0].quoted && arg[0].text == "@" {
			if saved, ok := s.savedModes[strings.ToLower(arg[1].text)]; ok {
				return saved.canonicalString(), nil
			}
		}
		return "", sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("dump refused at line %d: non-static argument in %s() sql_mode assignment is not allowed", s.currentLine(), fn),
			nil,
		)
	}

	if fn == "CONCAT" {
		var combined strings.Builder
		for _, arg := range args {
			part, err := evalArg(arg)
			if err != nil {
				return sqlModeState{}, err
			}
			combined.WriteString(part)
		}
		return parseSQLModeString(combined.String()), nil
	}

	// CONCAT_WS(sep, arg1, ...)
	if len(args) < 2 {
		return sqlModeState{}, sandbox.NewExitError(
			sandbox.ExitRefusal,
			fmt.Sprintf("dump refused at line %d: malformed CONCAT_WS() in sql_mode assignment", s.currentLine()),
			nil,
		)
	}
	sep, err := evalArg(args[0])
	if err != nil {
		return sqlModeState{}, err
	}
	var parts []string
	for _, arg := range args[1:] {
		part, err := evalArg(arg)
		if err != nil {
			return sqlModeState{}, err
		}
		parts = append(parts, part)
	}
	return parseSQLModeString(strings.Join(parts, sep)), nil
}

func isSysVarRef(toks []setTok, name string) bool {
	if len(toks) == 0 {
		return false
	}
	last := toks[len(toks)-1]
	if !strings.EqualFold(last.text, name) {
		return false
	}
	if len(toks) == 1 {
		return true
	}
	if len(toks) == 2 && !toks[0].quoted {
		u := strings.ToUpper(toks[0].text)
		return u == "SESSION" || u == "GLOBAL" || u == "LOCAL" || u == "PERSIST" || u == "PERSIST_ONLY" || u == "@@"
	}
	if len(toks) == 4 && !toks[0].quoted && toks[0].text == "@@" && !toks[2].quoted && toks[2].text == "." {
		u := strings.ToUpper(toks[1].text)
		return u == "SESSION" || u == "GLOBAL" || u == "LOCAL" || u == "PERSIST" || u == "PERSIST_ONLY"
	}
	return false
}

func parseSQLModeString(val string) sqlModeState {
	var st sqlModeState
	for _, part := range strings.Split(val, ",") {
		m := strings.ToUpper(strings.TrimSpace(part))
		if m == "" {
			continue
		}
		if m == "NO_BACKSLASH_ESCAPES" {
			st.noBackslashEscapes = true
		}
		if _, ok := ansiQuotesImplyingModes[m]; ok {
			st.ansiQuotes = true
		}
	}
	return st
}

// handleDefinerWord rewrites `DEFINER = <user>@<host>` (or `CURRENT_USER[()]`)
// and `SQL SECURITY DEFINER` -> `SQL SECURITY INVOKER` inside CREATE/ALTER headers
// while preserving string literals, backtick identifiers, and comments.
func (s *streamSanitizer) handleDefinerWord(word []byte, lower string) error {
	switch lower {
	case "definer":
		return s.tryStripDefinerClause(word)
	case "sql":
		return s.tryRewriteSQLSecurity(word)
	default:
		return s.emit(word)
	}
}

func (s *streamSanitizer) tryStripDefinerClause(definerWord []byte) error {
	var held bytes.Buffer
	held.Write(definerWord)

	var openedExecHeader string
	if err := s.consumeTriviaForHeader(&held, &openedExecHeader); err != nil {
		return err
	}
	pk, err := s.peek(1)
	if err != nil {
		return err
	}
	if len(pk) == 0 || pk[0] != '=' {
		return s.emit(held.Bytes())
	}
	eq, err := s.readByte()
	if err != nil {
		return err
	}
	held.WriteByte(eq)

	if err := s.consumeTriviaForHeader(&held, &openedExecHeader); err != nil {
		return err
	}

	userText, isIdent, ok, err := s.consumeDefinerPart(&held, true)
	if err != nil {
		return err
	}
	if !ok {
		return s.emit(held.Bytes())
	}

	if isIdent && strings.EqualFold(userText, "current_user") {
		var afterCU bytes.Buffer
		if err := s.consumeTriviaForHeader(&afterCU, &openedExecHeader); err != nil {
			return err
		}
		pk, err := s.peek(1)
		if err != nil {
			return err
		}
		if len(pk) == 1 && pk[0] == '(' {
			lp, err := s.readByte()
			if err != nil {
				return err
			}
			afterCU.WriteByte(lp)
			if err := s.consumeTriviaForHeader(&afterCU, &openedExecHeader); err != nil {
				return err
			}
			pk2, err := s.peek(1)
			if err != nil {
				return err
			}
			if len(pk2) == 1 && pk2[0] == ')' {
				if _, err := s.readByte(); err != nil {
					return err
				}
				s.stats.StrippedDefiners++
				return s.finishStrippedDefinerExecBalance(openedExecHeader)
			}
			held.Write(afterCU.Bytes())
			return s.emit(held.Bytes())
		}
		s.stats.StrippedDefiners++
		if openedExecHeader != "" {
			if err := s.emit([]byte(openedExecHeader)); err != nil {
				return err
			}
		}
		return s.emit(afterCU.Bytes())
	}

	if err := s.consumeTriviaForHeader(&held, &openedExecHeader); err != nil {
		return err
	}
	pk, err = s.peek(1)
	if err != nil {
		return err
	}
	if len(pk) == 0 || pk[0] != '@' {
		return s.emit(held.Bytes())
	}
	at, err := s.readByte()
	if err != nil {
		return err
	}
	held.WriteByte(at)

	if err := s.consumeTriviaForHeader(&held, &openedExecHeader); err != nil {
		return err
	}
	_, _, ok, err = s.consumeDefinerPart(&held, false)
	if err != nil {
		return err
	}
	if !ok {
		return s.emit(held.Bytes())
	}

	s.stats.StrippedDefiners++
	return s.finishStrippedDefinerExecBalance(openedExecHeader)
}

// finishStrippedDefinerExecBalance balances an executable comment opened inside
// a stripped DEFINER clause (e.g. `DEFINER /*!50017 = 'u'@'h' */` or
// `DEFINER /*!50017 = 'u'@'h' SQL SECURITY DEFINER */`).
func (s *streamSanitizer) finishStrippedDefinerExecBalance(openedExecHeader string) error {
	if openedExecHeader == "" {
		return nil
	}
	var trailing bytes.Buffer
	for {
		pk, err := s.peek(2)
		if err != nil || len(pk) == 0 {
			break
		}
		if isASCIIWhitespace(pk[0]) {
			rb, err := s.readByte()
			if err != nil {
				return err
			}
			trailing.WriteByte(rb)
			continue
		}
		if s.inExecComment && len(pk) >= 2 && pk[0] == '*' && pk[1] == '/' {
			// Entire /*!NNN = user@host */ wrapper closed cleanly; drop both sides.
			if err := s.discard(2); err != nil {
				return err
			}
			s.lineHasNonWS = true
			s.inExecComment = false
			return nil
		}
		break
	}
	// More SQL follows inside the opened executable comment; re-emit the opener
	// so the downstream '*/' stays balanced.
	if err := s.emit([]byte(openedExecHeader)); err != nil {
		return err
	}
	return s.emit(trailing.Bytes())
}

func (s *streamSanitizer) consumeDefinerPart(held *bytes.Buffer, isUser bool) (val string, isUnquoted bool, ok bool, err error) {
	pk, err := s.peek(2)
	if err != nil || len(pk) == 0 {
		return "", false, false, err
	}
	b := pk[0]
	if b == '\\' {
		return "", false, false, s.rejectBackslash(pk)
	}
	if b == '`' || b == '\'' || b == '"' {
		backslashEsc := (b == '\'' && !s.mode.noBackslashEscapes) || (b == '"' && !s.mode.noBackslashEscapes && !s.mode.ansiQuotes)
		v, raw, err := s.readQuotedRaw(b, backslashEsc)
		if err != nil {
			return "", false, false, err
		}
		held.Write(raw)
		return v, false, true, nil
	}
	var part []byte
	for {
		p, err := s.peek(2)
		if err != nil {
			return "", false, false, err
		}
		if len(p) == 0 {
			break
		}
		c := p[0]
		if c == '\\' {
			return "", false, false, s.rejectBackslash(p)
		}
		if isASCIIWhitespace(c) || c == ';' || c == '(' || c == ')' || c == ',' || c == '\'' || c == '"' || c == '`' || c == '#' {
			break
		}
		if isUser && c == '@' {
			break
		}
		if len(p) >= 2 && ((c == '*' && p[1] == '/') || (c == '/' && p[1] == '*')) {
			break
		}
		if !s.inExecComment && len(s.activeDelim) > 0 {
			dp, err := s.peek(len(s.activeDelim))
			if err != nil {
				return "", false, false, err
			}
			if len(dp) >= len(s.activeDelim) && string(dp[:len(s.activeDelim)]) == s.activeDelim {
				break
			}
		}
		rb, err := s.readByte()
		if err != nil {
			return "", false, false, err
		}
		part = append(part, rb)
		held.WriteByte(rb)
	}
	if len(part) == 0 {
		return "", false, false, nil
	}
	return string(part), true, true, nil
}

func (s *streamSanitizer) tryRewriteSQLSecurity(sqlWord []byte) error {
	var held bytes.Buffer
	held.Write(sqlWord)

	if err := s.consumeTriviaForHeader(&held, nil); err != nil {
		return err
	}
	pk, err := s.peek(1)
	if err != nil {
		return err
	}
	if len(pk) == 0 || !isIdentStart(pk[0]) {
		return s.emit(held.Bytes())
	}
	secWord, err := s.readWordBytes()
	if err != nil {
		return err
	}
	held.Write(secWord)
	if !strings.EqualFold(string(secWord), "security") {
		return s.emit(held.Bytes())
	}

	if err := s.consumeTriviaForHeader(&held, nil); err != nil {
		return err
	}
	pk, err = s.peek(1)
	if err != nil {
		return err
	}
	if len(pk) == 0 || !isIdentStart(pk[0]) {
		return s.emit(held.Bytes())
	}
	modeWord, err := s.readWordBytes()
	if err != nil {
		return err
	}
	if strings.EqualFold(string(modeWord), "definer") {
		held.WriteString("INVOKER")
		return s.emit(held.Bytes())
	}
	held.Write(modeWord)
	return s.emit(held.Bytes())
}

// consumeTriviaForHeader consumes whitespace, non-executable comments, and
// balanced /*! ... */ wrappers during DEFINER / SQL SECURITY header parsing,
// enforcing Scope A and rejecting nested '/*' inside executable comments.
func (s *streamSanitizer) consumeTriviaForHeader(dst *bytes.Buffer, openedExecHeader *string) error {
	for {
		pk, err := s.peek(4)
		if err != nil || len(pk) == 0 {
			return err
		}
		b := pk[0]
		if b == '\\' {
			return s.rejectBackslash(pk)
		}
		if isASCIIWhitespace(b) {
			rb, err := s.readByte()
			if err != nil {
				return err
			}
			dst.WriteByte(rb)
			continue
		}
		if s.inExecComment && len(pk) >= 2 && pk[0] == '*' && pk[1] == '/' {
			// For SQL SECURITY (openedExecHeader == nil) or closing a wrapper
			// that opened inside the current DEFINER clause, consume '*/'.
			if openedExecHeader == nil || *openedExecHeader != "" {
				if err := s.discard(2); err != nil {
					return err
				}
				s.lineHasNonWS = true
				s.inExecComment = false
				dst.WriteString("*/")
				if openedExecHeader != nil {
					*openedExecHeader = ""
				}
				continue
			}
			return nil
		}
		if b == '#' || (b == '-' && len(pk) >= 2 && pk[1] == '-' && (len(pk) == 2 || isMySQLDashCommentFollower(pk[2]))) {
			s.lineHasNonWS = true
			for {
				rb, err := s.readByte()
				if errors.Is(err, io.EOF) {
					return nil
				}
				if err != nil {
					return err
				}
				dst.WriteByte(rb)
				if rb == '\n' {
					break
				}
			}
			continue
		}
		if b == '/' && len(pk) >= 2 && pk[1] == '*' {
			if s.inExecComment {
				return sandbox.NewExitError(
					sandbox.ExitRefusal,
					fmt.Sprintf("dump refused at line %d: nested block comment '/*' inside executable comment is not allowed", s.currentLine()),
					nil,
				)
			}
			s.lineHasNonWS = true
			isExec := false
			prefixLen := 0
			if len(pk) >= 3 && pk[2] == '!' {
				isExec = true
				prefixLen = 3
			} else if len(pk) >= 4 && (pk[2] == 'M' || pk[2] == 'm') && pk[3] == '!' {
				isExec = true
				prefixLen = 4
			}
			if isExec {
				var hdr bytes.Buffer
				hdr.Write(pk[:prefixLen])
				if err := s.discard(prefixLen); err != nil {
					return err
				}
				for {
					d, err := s.peek(1)
					if err != nil {
						return err
					}
					if len(d) == 0 || d[0] < '0' || d[0] > '9' {
						break
					}
					rb, err := s.readByte()
					if err != nil {
						return err
					}
					hdr.WriteByte(rb)
				}
				s.inExecComment = true
				dst.Write(hdr.Bytes())
				if openedExecHeader != nil {
					*openedExecHeader = hdr.String()
				}
				continue
			}
			if err := s.discard(2); err != nil {
				return err
			}
			dst.WriteString("/*")
			prevStar := false
			for {
				rb, err := s.readByte()
				if errors.Is(err, io.EOF) {
					return nil
				}
				if err != nil {
					return err
				}
				if rb != '\n' {
					s.lineHasNonWS = true
				}
				dst.WriteByte(rb)
				if prevStar && rb == '/' {
					break
				}
				prevStar = (rb == '*')
			}
			continue
		}
		return nil
	}
}

func (s *streamSanitizer) readQuotedValue(quote byte, backslashEscapes bool) (string, error) {
	val, _, err := s.readQuotedRaw(quote, backslashEscapes)
	return val, err
}

func (s *streamSanitizer) readQuotedRaw(quote byte, backslashEscapes bool) (string, []byte, error) {
	q, err := s.readByte()
	if err != nil {
		return "", nil, err
	}
	var raw, val bytes.Buffer
	raw.WriteByte(q)
	for {
		b, err := s.readByte()
		if errors.Is(err, io.EOF) {
			return val.String(), raw.Bytes(), nil
		}
		if err != nil {
			return "", nil, err
		}
		if b != '\n' {
			s.lineHasNonWS = true
		}
		raw.WriteByte(b)
		if backslashEscapes && b == '\\' {
			next, err := s.readByte()
			if errors.Is(err, io.EOF) {
				return val.String(), raw.Bytes(), nil
			}
			if err != nil {
				return "", nil, err
			}
			if next != '\n' {
				s.lineHasNonWS = true
			}
			raw.WriteByte(next)
			val.WriteByte(next)
			continue
		}
		if b == quote {
			pk, err := s.peek(1)
			if err != nil {
				return "", nil, err
			}
			if len(pk) == 1 && pk[0] == quote {
				b2, err := s.readByte()
				if err != nil {
					return "", nil, err
				}
				raw.WriteByte(b2)
				val.WriteByte(b2)
				continue
			}
			return val.String(), raw.Bytes(), nil
		}
		val.WriteByte(b)
	}
}

func isSystemSchema(name string) bool {
	_, ok := systemSchemas[strings.ToLower(name)]
	return ok
}

func backtickEscape(ident string) string {
	return "`" + strings.ReplaceAll(ident, "`", "``") + "`"
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' || b == '\v'
}

func isMySQLDashCommentFollower(b byte) bool {
	return isASCIIWhitespace(b) || b < 0x20 || b == 0x7F
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b == '$'
}

func isIdentPart(b byte) bool {
	return isIdentStart(b) || (b >= '0' && b <= '9')
}

func isIdentToken(s string) bool {
	if len(s) == 0 || !isIdentStart(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isIdentPart(s[i]) {
			return false
		}
	}
	return true
}
