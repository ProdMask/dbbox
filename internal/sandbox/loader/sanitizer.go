package loader

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

const (
	lexerBufSize      = 64 * 1024
	maxDelimiterLen   = 16
	maxSetStmtCapture = 256 * 1024
	dumpHeaderWindow  = 4096
	maxWordLen        = 64
)

var (
	dumpHeader   = regexp.MustCompile(`(?m)^-- (?:MySQL|MariaDB) dump `)
	dumpDatabase = regexp.MustCompile(`(?m)^-- Host: .*    Database: ([^\r\n]*)`)

	// MySQL 5.7 and MariaDB write this mode into dumps, MySQL 8 refuses it.
	noAutoCreateUser = regexp.MustCompile(`(?i)NO_AUTO_CREATE_USER,|,?NO_AUTO_CREATE_USER`)
)

// SanitizeOptions configures how SanitizeStream validates and rewrites a SQL dump.
type SanitizeOptions struct {
	// TargetDB is the destination sandbox database name used when rewriting
	// single-DB USE statements. It is backtick-escaped in emitted SQL.
	TargetDB string
	// EngineFamily is "mysql" or "mariadb". It selects the few rules in which
	// the two clients differ.
	EngineFamily string
	// StripDefiner strips DEFINER=... clauses and rewrites SQL SECURITY DEFINER
	// to SQL SECURITY INVOKER in CREATE/ALTER headers.
	StripDefiner bool
	// StripGTIDPurged leaves out what is meant for the server and not for the
	// database, and needs rights that the load account doesn't have: GTID_PURGED,
	// SQL_LOG_BIN, SET GLOBAL, SET PASSWORD, replication statements, FLUSH.
	StripGTIDPurged bool
	// WrapSessionPreamble prepends fast-load session settings and appends a
	// restore trailer if the file is a dump of mysqldump or mariadb-dump. Other
	// files run with the session settings of the server.
	WrapSessionPreamble bool
	// SQLMode is the sql_mode of the server, as far as it is not its default.
	SQLMode string
	// EscapeRawCR writes a carriage return inside a text as \r. mysql.exe drops it
	// before a line feed otherwise.
	EscapeRawCR bool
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
	Statements                   int64
	// SourceDB is the name the database has in the dump, if it says so.
	SourceDB string
	// Warnings are messages for the user about a load that worked.
	Warnings []string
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
	"_dbbox":             {},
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

// unsafeClientCharsets are the character sets in which a quote or a backslash
// can be the second byte of a letter, so that text can end where it does not
// seem to.
var unsafeClientCharsets = map[string]struct{}{
	"big5":    {},
	"cp932":   {},
	"gb18030": {},
	"gbk":     {},
	"sjis":    {},
}

// routineBodyStart lists the words that begin the body of a routine. Before
// them stand the parameters and characteristics such as SQL SECURITY.
var routineBodyStart = map[string]struct{}{
	"alter": {}, "as": {}, "begin": {}, "call": {}, "case": {}, "create": {},
	"declare": {}, "delete": {}, "do": {}, "drop": {}, "execute": {}, "for": {},
	"if": {}, "insert": {}, "is": {}, "loop": {}, "prepare": {}, "repeat": {},
	"replace": {}, "return": {}, "select": {}, "set": {}, "signal": {},
	"truncate": {}, "update": {}, "values": {}, "while": {}, "with": {},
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

// pinStatement returns a SET statement that gives the server the two modes the
// lexer works with and leaves all others as they are.
func (m sqlModeState) pinStatement() string {
	expr := "@@SESSION.sql_mode"
	for _, name := range []string{"NO_BACKSLASH_ESCAPES", "ANSI_QUOTES", "ANSI", "POSTGRESQL", "ORACLE", "MSSQL", "DB2", "MAXDB"} {
		expr = "REPLACE(" + expr + ",'" + name + "','')"
	}
	if on := m.canonicalString(); on != "" {
		expr = "CONCAT(" + expr + ",'," + on + "')"
	}
	return "SET SESSION sql_mode=" + expr
}

type countingWriter struct {
	w    *bufio.Writer
	n    int64
	last byte          // the last byte written
	held *bytes.Buffer // if not nil, everything is kept here until release
}

func (cw *countingWriter) Write(p []byte) (int, error) {
	if len(p) > 0 {
		cw.last = p[len(p)-1]
	}
	if cw.held != nil {
		return cw.held.Write(p)
	}
	n, err := cw.w.Write(p)
	cw.n += int64(n)
	return n, err
}

func (cw *countingWriter) WriteByte(b byte) error {
	cw.last = b
	if cw.held != nil {
		return cw.held.WriteByte(b)
	}
	cw.n++
	return cw.w.WriteByte(b)
}

func (cw *countingWriter) WriteString(s string) (int, error) {
	return cw.Write([]byte(s))
}

// release writes first, and behind it what was held.
func (cw *countingWriter) release(first string) error {
	held := cw.held
	cw.held = nil
	if _, err := cw.WriteString(first); err != nil {
		return err
	}
	_, err := cw.Write(held.Bytes())
	return err
}

func (cw *countingWriter) Flush() error {
	return cw.w.Flush()
}

type stmtMode int

const (
	modeDeciding stmtMode = iota
	modePassthrough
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
	activeDelim string
	mode        sqlModeState
	userVars    map[string]string // user variables with a known text value

	// Executable comment state (/*!...*/ or /*M!...*/).
	inExecComment           bool
	execOpenedInCurrentStmt bool
	execDepth               int  // version comments open inside the outer one
	execOpenedOnLine        bool // /*! seen on this line and not closed yet

	// Single-DB tracking.
	primarySchemaLower string
	seenSchemas        map[string]struct{}
	inSystemDB         bool   // behind USE mysql and the like: nothing is loaded
	skippedSystemDB    string // its name
	skippedStatements  int    // statements for the server that were left out

	// Comments that mysqldump and mariadb-dump write at the start and the end.
	sawDumpHeader bool
	dumpComplete  bool
	wrapped       bool // the session preamble was written

	// Per-statement / per-substatement state.
	stmtMode         stmtMode
	atStmtStart      bool
	stmtPrefixBuf    bytes.Buffer
	firstKeyword     string // lowercased first keyword of current statement
	loadStage        loadStage
	awaitingSecondKW bool
	inHeader         bool // between CREATE/ALTER and the body of a view or stored program
	escapeCR         bool // opts.EscapeRawCR, but off in stored bodies
	wordBuf          [maxWordLen]byte

	// The character set of the tables, which the target database takes over.
	tableCharset   string   // the clause that all tables have had so far
	charsetSettled bool     // tables differ, or the dump sets that of the database
	inTable        bool     // in a CREATE TABLE, unless it can't matter
	temporary      bool     // it is a temporary one
	tableParens    int      // its open parentheses
	behindColumns  bool     // the list of columns is closed
	tableOptions   []string // the words behind it

	// A SET statement stays in stmtPrefixBuf until its end.
	inSetStmt   bool
	setOverflow bool
}

// SanitizeStream streams a SQL dump from r to w while enforcing two-scope
// client-command refusal, sql_mode tracking, single-DB rewriting, removal of
// MariaDB's sandbox comment, and optional DEFINER / GTID_PURGED stripping.
//
// It is the second line of defence: what keeps a hostile dump harmless are the
// client flags --binary-mode and --local-infile=0 and the rights of the load
// account. Text it does not understand is therefore copied, not refused.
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
		ctx:         ctx,
		br:          bufio.NewReaderSize(r, lexerBufSize),
		out:         &countingWriter{w: bufio.NewWriterSize(w, lexerBufSize)},
		opts:        opts,
		activeDelim: ";",
		userVars:    make(map[string]string),
		seenSchemas: make(map[string]struct{}),
		atStmtStart: true,
		stmtMode:    modeDeciding,
		escapeCR:    opts.EscapeRawCR,
	}

	if err := s.skipBOM(); err != nil {
		return s.finishStats(), err
	}
	head, err := s.peek(dumpHeaderWindow)
	if err != nil {
		return s.finishStats(), err
	}
	if m := dumpDatabase.FindSubmatch(head); m != nil {
		s.stats.SourceDB = strings.TrimSpace(string(m[1]))
	}
	s.wrapped = opts.WrapSessionPreamble && dumpHeader.Match(head)
	if s.wrapped {
		// On one line with the first line of the dump, so that the line numbers in
		// error messages of the client are right.
		const preamble = "SET SESSION foreign_key_checks=0; SET SESSION unique_checks=0; SET SESSION sql_mode='NO_AUTO_VALUE_ON_ZERO'; "
		if _, err := s.out.WriteString(preamble); err != nil {
			return s.finishStats(), err
		}
	} else {
		s.mode = parseSQLModeString(opts.SQLMode)
	}

	if err := s.run(); err != nil {
		return s.finishStats(), err
	}

	if s.wrapped {
		if !s.atStmtStart && s.stmtMode != modeDrop {
			if _, err := s.out.WriteString("\n" + s.activeDelim); err != nil {
				return s.finishStats(), err
			}
		}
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
	if !s.atStmtStart {
		s.stats.Statements++
	}
	if s.stats.Statements == 0 {
		s.stats.Warnings = append(s.stats.Warnings, "the dump contains no SQL statement, so the database is empty")
	} else if s.sawDumpHeader && !s.dumpComplete {
		s.stats.Warnings = append(s.stats.Warnings, "the dump looks cut off: the line \"-- Dump completed\" at its end is missing, so tables may be missing too")
	}
	if s.skippedStatements > 0 {
		s.stats.Warnings = append(s.stats.Warnings, fmt.Sprintf("left out statements for the server, such as SET GLOBAL, CHANGE MASTER or FLUSH: %d", s.skippedStatements))
	}
	if s.skippedSystemDB != "" {
		s.stats.Warnings = append(s.stats.Warnings, "left out the system database "+s.skippedSystemDB)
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
		s.execOpenedOnLine = false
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

// matchesActiveDelim also holds inside /*! ... */: the clients split there too.
func (s *streamSanitizer) matchesActiveDelim(pk []byte) bool {
	return len(pk) >= len(s.activeDelim) && string(pk[:len(s.activeDelim)]) == s.activeDelim
}

func (s *streamSanitizer) skipBOM() error {
	bom, err := s.peek(3)
	if err != nil {
		return err
	}
	if len(bom) == 3 && bom[0] == 0xEF && bom[1] == 0xBB && bom[2] == 0xBF {
		return s.discard(3)
	}
	return nil
}

// sandboxCommentLen returns the length of the comment /*!999999\- ... */ or
// /*M!999999\- ... */ at the start of b, or 0. mariadb-dump writes it at the top
// of every dump; a file with several dumps has it several times.
func sandboxCommentLen(b []byte) int {
	i := 2
	if i < len(b) && (b[i] == 'M' || b[i] == 'm') {
		i++
	}
	if i >= len(b) || b[i] != '!' {
		return 0
	}
	i++
	digitStart := i
	for i < len(b) && b[i] >= '0' && b[i] <= '9' {
		i++
	}
	if i == digitStart || i+1 >= len(b) || b[i] != '\\' || b[i+1] != '-' {
		return 0
	}
	for i += 2; i+1 < len(b) && b[i] != '\\' && b[i] != '\n'; i++ {
		if b[i] == '*' && b[i+1] == '/' {
			return i + 2
		}
	}
	return 0
}

func (s *streamSanitizer) emit(p []byte) error {
	if len(p) == 0 {
		return nil
	}
	switch s.stmtMode {
	case modeDeciding:
		s.stmtPrefixBuf.Write(p)
		return s.checkSetOverflow()
	case modeDrop:
		return s.dropBytes(p)
	default:
		if _, err := s.out.Write(p); err != nil {
			return err
		}
		return s.checkHeld()
	}
}

func (s *streamSanitizer) emitByte(b byte) error {
	switch s.stmtMode {
	case modePassthrough:
		if err := s.out.WriteByte(b); err != nil {
			return err
		}
		return s.checkHeld()
	case modeDeciding:
		s.stmtPrefixBuf.WriteByte(b)
		return s.checkSetOverflow()
	default:
		if b == '\n' {
			return s.out.WriteByte(b)
		}
		return nil
	}
}

// dropBytes keeps the line feeds of text that is left out, so that the line
// numbers in the messages of the client are those of the dump.
func (s *streamSanitizer) dropBytes(p []byte) error {
	for range bytes.Count(p, []byte{'\n'}) {
		if err := s.out.WriteByte('\n'); err != nil {
			return err
		}
	}
	return nil
}

func (s *streamSanitizer) checkSetOverflow() error {
	if !s.inSetStmt || s.stmtPrefixBuf.Len() <= maxSetStmtCapture {
		return nil
	}
	s.setOverflow = true
	return s.flushPrefixTo(modePassthrough)
}

func (s *streamSanitizer) flushPrefixTo(newMode stmtMode) error {
	s.stmtMode = newMode
	if newMode == modeDrop {
		err := s.dropBytes(s.stmtPrefixBuf.Bytes())
		s.stmtPrefixBuf.Reset()
		return err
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

// endStatement finishes the current statement and writes delim behind it,
// unless the statement is left out.
func (s *streamSanitizer) endStatement(delim string) error {
	var pin string
	if s.inSetStmt {
		var err error
		if pin, err = s.finishSet(); err != nil {
			return err
		}
	}
	if s.stmtMode == modeDeciding {
		if err := s.flushPrefixTo(modePassthrough); err != nil {
			return err
		}
	}
	if s.stmtMode != modeDrop {
		var charset string
		if s.inTable {
			var err error
			if charset, err = s.endTable(); err != nil {
				return err
			}
		}
		if pin != "" && delim != "" {
			delim += " " + pin + delim
		}
		if s.out.last == '/' && strings.HasPrefix(delim, "/") {
			// The clients would take the first two slashes of */// as the delimiter.
			delim = " " + delim
		}
		if _, err := s.out.WriteString(delim); err != nil {
			return err
		}
		if charset != "" && delim != "" {
			if _, err := s.out.WriteString(" " + s.alterCharset(charset) + delim); err != nil {
				return err
			}
		}
	}
	s.resetStatement()
	return nil
}

// maxHeldTable is how much of a CREATE TABLE is kept until its options are known.
const maxHeldTable = 1 << 20

// startTable is called in front of a CREATE TABLE. The target database gets the
// character set and collation of the first table, as long as all tables have the same:
// text parameters and variables of routines take theirs from the database, and with
// another collation than the columns they can't be compared. But a table that names
// none takes that of the database, too. So each later table is held until that is
// known. endTable and checkHeld write it.
func (s *streamSanitizer) startTable(temporary bool) {
	s.inTable, s.temporary = true, temporary
	if s.tableCharset != "" && !s.charsetSettled {
		s.out.held = new(bytes.Buffer)
	}
}

// endTable returns the clause that the database gets behind this table, or "".
func (s *streamSanitizer) endTable() (string, error) {
	clause := databaseCharset(s.tableOptions)
	if s.out.held != nil {
		if clause != "" && (s.temporary || strings.EqualFold(clause, s.tableCharset)) {
			return "", s.out.release("")
		}
		return "", s.releaseBehindDefault()
	}
	if s.charsetSettled || s.temporary {
		return "", nil
	}
	s.tableCharset, s.charsetSettled = clause, clause == ""
	return clause, nil
}

func (s *streamSanitizer) checkHeld() error {
	if s.out.held == nil || s.out.held.Len() <= maxHeldTable {
		return nil
	}
	return s.releaseBehindDefault()
}

// releaseBehindDefault writes the table that is held, and in front of it the statement
// that gives the database what a new one has. That is for good. Under another delimiter
// the server takes the ; and the table can stand in the middle of a block.
func (s *streamSanitizer) releaseBehindDefault() error {
	s.charsetSettled = true
	return s.out.release(s.alterCharset(" CHARACTER SET utf8mb4") + "; ")
}

func (s *streamSanitizer) alterCharset(clause string) string {
	return "ALTER DATABASE " + backtickEscape(s.opts.TargetDB) + clause
}

// noteTableOption remembers a word of a CREATE TABLE if it stands behind the list
// of columns and outside parentheses.
func (s *streamSanitizer) noteTableOption(word string) {
	if !s.behindColumns || s.tableParens > 0 {
		return
	}
	if strings.EqualFold(word, "select") {
		s.tableParens++ // no options from here on
	}
	s.tableOptions = append(s.tableOptions, word)
}

func (s *streamSanitizer) resetStatement() {
	if !s.atStmtStart {
		s.stats.Statements++
	}
	s.stmtPrefixBuf.Reset()
	s.stmtMode = modeDeciding
	s.atStmtStart = true
	s.execOpenedInCurrentStmt = false
	s.firstKeyword = ""
	s.loadStage = loadNone
	s.awaitingSecondKW = false
	s.inHeader = false
	s.inTable = false
	s.tableParens = 0
	s.behindColumns = false
	s.tableOptions = nil
	s.escapeCR = s.opts.EscapeRawCR
	s.inSetStmt = false
	s.setOverflow = false
}

// endAtDelimiter consumes the active delimiter. The clients end the statement
// there even when a version comment is still open.
func (s *streamSanitizer) endAtDelimiter() error {
	if err := s.discard(len(s.activeDelim)); err != nil {
		return err
	}
	s.lineHasNonWS = true
	s.inExecComment = false
	s.execDepth = 0
	return s.endStatement(s.activeDelim)
}

// consumeExecClose handles '*/' while a version comment is open.
func (s *streamSanitizer) consumeExecClose() error {
	if err := s.discard(2); err != nil {
		return err
	}
	s.lineHasNonWS = true
	s.execOpenedOnLine = false
	if s.execDepth > 0 {
		s.execDepth--
		return s.emit([]byte("*/"))
	}
	s.inExecComment = false
	if !s.execOpenedInCurrentStmt && (s.stmtMode == modeDrop || s.inSetStmt) {
		// The comment was opened before this sub-statement, so its end stays
		// even if the sub-statement is left out.
		if err := s.endStatement(""); err != nil {
			return err
		}
		_, err := s.out.WriteString("*/")
		return err
	}
	if err := s.emit([]byte("*/")); err != nil {
		return err
	}
	s.execOpenedInCurrentStmt = false
	if s.atStmtStart && s.stmtMode == modeDeciding {
		return s.flushPrefixTo(modeDeciding)
	}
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
			if s.inSetStmt {
				if _, err := s.finishSet(); err != nil {
					return err
				}
			}
			if s.stmtMode == modeDeciding {
				return s.flushPrefixTo(modePassthrough)
			}
			if s.inTable {
				_, err := s.endTable()
				return err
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
			if err := s.consumeExecClose(); err != nil {
				return err
			}
			continue
		}

		// Comments MUST be checked BEFORE activeDelim so single/multi-char
		// delimiters can never shadow comment openers.
		if isLineComment(pk) || (s.opts.EngineFamily == "mariadb" && b == '-' && len(pk) >= 2 && pk[1] == '-' && s.atBareStart()) {
			s.lineHasNonWS = true
			if s.atStmtStart {
				if err := s.noteDumpComment(); err != nil {
					return err
				}
			}
			if err := s.consumeLineComment(); err != nil {
				return err
			}
			continue
		}
		if b == '/' && len(pk) >= 2 && pk[1] == '*' {
			if s.atBareStart() {
				head, err := s.peek(256)
				if err != nil {
					return err
				}
				if n := sandboxCommentLen(head); n > 0 {
					if err := s.discard(n); err != nil {
						return err
					}
					s.stats.StrippedMariaDBSandboxHeader = true
					continue
				}
			}
			s.lineHasNonWS = true
			if err := s.consumeSlashStar(); err != nil {
				return err
			}
			continue
		}

		// Active statement delimiter match.
		if s.matchesActiveDelim(pk) {
			if err := s.endAtDelimiter(); err != nil {
				return err
			}
			continue
		}

		// ';' under another delimiter, as in `DELIMITER //\nSELECT 1; SELECT 2//`:
		// the server runs both statements one after the other.
		if b == ';' {
			if _, err := s.readByte(); err != nil {
				return err
			}
			s.lineHasNonWS = true
			if err := s.endStatement(";"); err != nil {
				return err
			}
			continue
		}

		// Whitespace.
		if isASCIIWhitespace(b) {
			if _, err := s.readByte(); err != nil {
				return err
			}
			if s.atBareStart() {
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
		if s.inTable && b == '(' {
			s.tableParens++
		} else if s.inTable && b == ')' {
			s.tableParens--
			s.behindColumns = true
		}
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

// atBareStart reports whether nothing of the next statement has been read yet.
func (s *streamSanitizer) atBareStart() bool {
	return s.atStmtStart && !s.inExecComment && s.stmtMode == modeDeciding && s.stmtPrefixBuf.Len() == 0
}

func (s *streamSanitizer) noteDumpComment() error {
	const end = "-- Dump completed"
	head, err := s.peek(len(end))
	if err != nil {
		return err
	}
	if string(head) == end {
		s.dumpComplete = true
	} else if dumpHeader.Match(head) {
		s.sawDumpHeader = true
		s.dumpComplete = false
	}
	return nil
}

// consumeLineComment reads a comment up to the end of the line. In front of a
// statement it is left out: the client mysql 8.4 keeps such comments, and behind
// some of them it does not find its command DELIMITER.
func (s *streamSanitizer) consumeLineComment() error {
	leaveOut := s.atBareStart()
	for {
		b, err := s.readByte()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if leaveOut {
			if err := s.dropBytes([]byte{b}); err != nil {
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
		s.execOpenedOnLine = true
		var hdr [4]byte
		copy(hdr[:prefixLen], pk[:prefixLen])
		if err := s.discard(prefixLen); err != nil {
			return err
		}
		if err := s.emit(hdr[:prefixLen]); err != nil {
			return err
		}
		if s.inExecComment {
			s.execDepth++
			return nil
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
		if s.stmtMode == modeDeciding || s.stmtMode == modeDrop {
			s.execOpenedInCurrentStmt = true
		}
		return nil
	}

	// Standard non-executable block comment /* ... */. In front of a statement it
	// is left out, as in consumeLineComment.
	leaveOut := s.atBareStart()
	if s.execOpenedOnLine && s.stmtMode != modeDrop {
		// mysql 8.0 and mariadb lose the text c of /*! a /* b */ c */ when all of
		// it stands on one line.
		s.execOpenedOnLine = false
		if err := s.emitByte('\n'); err != nil {
			return err
		}
	}
	if err := s.discard(2); err != nil {
		return err
	}
	if !leaveOut {
		if err := s.emit([]byte("/*")); err != nil {
			return err
		}
	}
	prevStar := false
	begin := s.currentLine()
	for {
		b, err := s.readByte()
		if errors.Is(err, io.EOF) {
			s.stats.Warnings = append(s.stats.Warnings, fmt.Sprintf("the dump ends in a comment that begins in line %d and is never closed, so nothing behind that was loaded", begin))
			return nil
		}
		if err != nil {
			return err
		}
		if b != '\n' {
			s.lineHasNonWS = true
		}
		if leaveOut {
			if err := s.dropBytes([]byte{b}); err != nil {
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
	s.noteTableOption(string(quote))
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
		if b == '\r' && backslashEscapes && s.escapeCR {
			if err := s.emit([]byte(`\r`)); err != nil {
				return err
			}
			continue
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

// copyStoredProgram copies the rest of a CREATE or ALTER PROCEDURE, FUNCTION,
// PACKAGE, TRIGGER or EVENT up to its delimiter. The body is stored and not run,
// so nothing in it is looked at; only SQL SECURITY in the header of a routine is
// rewritten.
func (s *streamSanitizer) copyStoredProgram(isRoutine bool) error {
	s.escapeCR = false
	inHeader := isRoutine && s.opts.StripDefiner
	parens, sawParens := 0, false
	for {
		pk, err := s.peek(s.peekWindow())
		if err != nil {
			return err
		}
		if len(pk) == 0 {
			return nil
		}
		b := pk[0]
		switch {
		case b == '\\':
			return s.rejectBackslash(pk)
		case s.inExecComment && len(pk) >= 2 && b == '*' && pk[1] == '/':
			err = s.consumeExecClose()
		case isLineComment(pk):
			s.lineHasNonWS = true
			err = s.consumeLineComment()
		case b == '/' && len(pk) >= 2 && pk[1] == '*':
			s.lineHasNonWS = true
			err = s.consumeSlashStar()
		case s.matchesActiveDelim(pk):
			return s.endAtDelimiter()
		case b == '\'':
			err = s.consumeQuoted(b, !s.mode.noBackslashEscapes)
		case b == '"':
			err = s.consumeQuoted(b, !s.mode.noBackslashEscapes && !s.mode.ansiQuotes)
		case b == '`':
			err = s.consumeQuoted(b, false)
		case inHeader && isIdentStart(b):
			var word []byte
			if word, err = s.readWordBytes(); err != nil {
				return err
			}
			lower := strings.ToLower(string(word))
			if lower == "sql" {
				err = s.tryRewriteSQLSecurity(word)
				break
			}
			if _, ok := routineBodyStart[lower]; ok && parens == 0 && (sawParens || lower == "as" || lower == "is") {
				inHeader = false
			}
			err = s.emit(word)
		default:
			if b == '(' {
				parens++
				sawParens = true
			} else if b == ')' {
				parens--
			}
			if _, err = s.readByte(); err == nil {
				err = s.emitByte(b)
			}
		}
		if err != nil {
			return err
		}
	}
}

// readWordBytes reads an unquoted SQL identifier/keyword, stopping immediately
// before an active non-default delimiter (e.g. `SELECT a$$` / `END$$` when
// `DELIMITER $$` is active). Only hex literals are longer than maxWordLen; they
// come in pieces. The word is valid until the next call.
func (s *streamSanitizer) readWordBytes() ([]byte, error) {
	word := s.wordBuf[:0]
	delimLen := len(s.activeDelim)
	for len(word) < maxWordLen {
		if delimLen > 0 {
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

		if s.inSystemDB && lower != "use" && lower != "create" && lower != "set" && lower != "delimiter" {
			return s.flushPrefixTo(modeDrop)
		}
		switch lower {
		case "change", "flush", "stop":
			if s.opts.StripGTIDPurged {
				s.skippedStatements++
				return s.flushPrefixTo(modeDrop)
			}
			if err := s.flushPrefixTo(modePassthrough); err != nil {
				return err
			}
			return s.emit(word)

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

		case "create", "drop", "alter", "start":
			s.awaitingSecondKW = true
			return s.emit(word)

		case "set":
			s.inSetStmt = true
			return s.emit(word)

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
		case "start":
			mode := modePassthrough
			if lower != "transaction" && s.opts.StripGTIDPurged {
				s.skippedStatements++
				mode = modeDrop
			}
			if err := s.flushPrefixTo(mode); err != nil {
				return err
			}
			return s.emit(word)

		case "create":
			if lower == "database" || lower == "schema" {
				return s.handleDatabaseDDLStatement()
			}
			mode := modePassthrough
			if s.inSystemDB {
				mode = modeDrop
			}
			if lower == "table" || lower == "temporary" || lower == "index" ||
				lower == "unique" || lower == "fulltext" || lower == "spatial" ||
				lower == "tablespace" || lower == "logfile" || lower == "server" ||
				lower == "user" || lower == "role" {
				// In version comments stand placeholders for views.
				if (lower == "table" || lower == "temporary") && !s.inExecComment && !s.inSystemDB && s.opts.TargetDB != "" {
					s.startTable(lower == "temporary")
				}
				if err := s.flushPrefixTo(mode); err != nil {
					return err
				}
				return s.emit(word)
			}
			if lower == "or" || lower == "replace" {
				s.awaitingSecondKW = true
				return s.emit(word)
			}
			s.inHeader = true
			if err := s.flushPrefixTo(mode); err != nil {
				return err
			}
			return s.handleHeaderWord(word, lower)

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
			s.inHeader = true
			if err := s.flushPrefixTo(modePassthrough); err != nil {
				return err
			}
			return s.handleHeaderWord(word, lower)
		}
	}

	if s.inHeader {
		return s.handleHeaderWord(word, lower)
	}
	if s.inTable {
		s.noteTableOption(string(word))
	}
	return s.emit(word)
}

// handleHeaderWord handles a word between CREATE or ALTER and the body of a view
// or stored program.
func (s *streamSanitizer) handleHeaderWord(word []byte, lower string) error {
	switch lower {
	case "procedure", "function", "package", "trigger", "event":
		if err := s.emit(word); err != nil {
			return err
		}
		return s.copyStoredProgram(lower != "trigger" && lower != "event")
	case "as":
		// The SELECT of a view.
		s.inHeader = false
	case "definer":
		if s.opts.StripDefiner {
			return s.tryStripDefinerClause(word)
		}
	case "sql":
		if s.opts.StripDefiner {
			return s.tryRewriteSQLSecurity(word)
		}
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
	directive := "DELIMITER " + s.activeDelim + "\n"
	if lineNum == 1 && s.wrapped {
		// The clients know DELIMITER only at the start of a line.
		directive = "\n" + directive
	}
	if _, err := s.out.WriteString(directive); err != nil {
		return err
	}
	s.atStmtStart = true
	s.resetStatement()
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

// handleUseStatement registers the schema of a `USE <schema>` statement and
// rewrites it to `USE <TargetDB>`.
func (s *streamSanitizer) handleUseStatement() error {
	schema, _, delim, err := s.consumeSchemaStatement(true)
	if err != nil {
		return err
	}
	stmt := delim
	if s.inSystemDB = isSystemSchema(schema); s.inSystemDB {
		s.skippedSystemDB = strings.ToLower(schema)
		stmt = ""
	} else if schema != "" {
		if err := s.trackUserSchema(schema); err != nil {
			return err
		}
		if s.opts.TargetDB != "" {
			schema = s.opts.TargetDB
		}
		stmt = "USE " + backtickEscape(schema) + delim
	}
	_, err = s.out.WriteString(stmt)
	s.resetStatement()
	return err
}

// handleDatabaseDDLStatement handles `CREATE|DROP|ALTER DATABASE|SCHEMA`. The
// statement is left out, but the target database gets its character set and
// collation: text parameters of routines take them from the database.
func (s *streamSanitizer) handleDatabaseDDLStatement() error {
	isDrop := s.firstKeyword == "drop"
	schema, options, delim, err := s.consumeSchemaStatement(false)
	if err != nil {
		return err
	}
	if schema != "" && !isSystemSchema(schema) {
		if err := s.trackUserSchema(schema); err != nil {
			return err
		}
	}
	s.charsetSettled = s.charsetSettled || !isDrop && !isSystemSchema(schema)
	if charset := databaseCharset(options); charset != "" && !isDrop && s.opts.TargetDB != "" && !isSystemSchema(schema) {
		if _, err := s.out.WriteString("ALTER DATABASE " + backtickEscape(s.opts.TargetDB) + charset + delim); err != nil {
			return err
		}
	}
	s.resetStatement()
	return nil
}

// databaseCharset picks CHARACTER SET and COLLATE out of the options of a CREATE
// or ALTER DATABASE statement.
func databaseCharset(options []string) string {
	var charset, collation string
	for i := 0; i+1 < len(options); i++ {
		value := options[i+1]
		if !isIdentToken(value) {
			continue
		}
		switch strings.ToLower(options[i]) {
		case "charset", "set":
			charset = " CHARACTER SET " + value
		case "collate":
			collation = " COLLATE " + value
		}
	}
	return charset + collation
}

func (s *streamSanitizer) trackUserSchema(schema string) error {
	lower := strings.ToLower(schema)
	if s.primarySchemaLower == "" {
		s.primarySchemaLower = lower
		s.seenSchemas[lower] = struct{}{}
		s.stats.RewrittenDBs = append(s.stats.RewrittenDBs, schema)
		if s.stats.SourceDB == "" {
			s.stats.SourceDB = schema
		}
		return nil
	}
	if lower != s.primarySchemaLower {
		return sandbox.NewExitErrorWithHint(
			sandbox.ExitUsage,
			fmt.Sprintf("the dump has more than one database (%q and %q), and a sandbox takes only one", s.stats.RewrittenDBs[0], schema),
			"dump a single database or split the dump per database",
			nil,
		)
	}
	return nil
}

// consumeSchemaStatement reads the rest of a USE or CREATE|DROP|ALTER
// DATABASE|SCHEMA statement up to its delimiter without writing it. options are
// the words and values behind the name, delim is what has to stand behind a
// statement that replaces this one.
func (s *streamSanitizer) consumeSchemaStatement(isUse bool) (schema string, options []string, delim string, err error) {
	if err := s.flushPrefixTo(modeDrop); err != nil {
		return "", nil, "", err
	}
	gotSchema := false
	for {
		pk, err := s.peek(s.peekWindow())
		if err != nil {
			return "", nil, "", err
		}
		if len(pk) == 0 {
			return schema, options, s.activeDelim, nil
		}
		b := pk[0]
		// In the clients USE needs no delimiter: it ends with the line.
		if isUse && gotSchema && (b == '\n' || isLineComment(pk)) {
			return schema, nil, s.activeDelim, nil
		}
		switch {
		case b == '\\':
			return "", nil, "", s.rejectBackslash(pk)
		case s.inExecComment && len(pk) >= 2 && b == '*' && pk[1] == '/':
			if s.execDepth == 0 && !s.execOpenedInCurrentStmt {
				// Leave closing '*/' for run() so the earlier emitted '/*!' stays balanced.
				return schema, options, "", nil
			}
			err = s.consumeExecClose()
		case isLineComment(pk):
			s.lineHasNonWS = true
			err = s.consumeLineComment()
		case b == '/' && len(pk) >= 2 && pk[1] == '*':
			s.lineHasNonWS = true
			err = s.consumeSlashStar()
		case s.matchesActiveDelim(pk):
			s.lineHasNonWS = true
			s.inExecComment = false
			s.execDepth = 0
			return schema, options, s.activeDelim, s.discard(len(s.activeDelim))
		case b == ';':
			s.lineHasNonWS = true
			return schema, options, ";", s.discard(1)
		case isASCIIWhitespace(b):
			if _, err = s.readByte(); err == nil {
				err = s.emitByte(b)
			}
		case b == '`' || b == '"' || b == '\'':
			s.lineHasNonWS = true
			backslashEsc := b != '`' && !s.mode.noBackslashEscapes && (b == '\'' || !s.mode.ansiQuotes)
			var val string
			if val, err = s.readQuotedValue(b, backslashEsc); gotSchema {
				options = append(options, val)
			} else if b == '`' || (b == '"' && s.mode.ansiQuotes) {
				schema = val
				gotSchema = true
			}
		default:
			s.lineHasNonWS = true
			var w string
			w, err = s.readBareToken()
			switch lower := strings.ToLower(w); {
			case w == "=":
			case gotSchema:
				options = append(options, w)
			case !isUse && (lower == "if" || lower == "not" || lower == "exists"):
			case s.firstKeyword == "alter" && (lower == "default" || lower == "character" || lower == "charset" || lower == "collate"):
				// ALTER DATABASE without a name changes the current database.
				gotSchema = true
				options = append(options, w)
			default:
				schema = w
				gotSchema = true
			}
		}
		if err != nil {
			return "", nil, "", err
		}
	}
}

// readBareToken reads the unquoted text up to white space, a quote, ';', '=', a
// comment or the active delimiter, at least one byte.
func (s *streamSanitizer) readBareToken() (string, error) {
	var tok []byte
	for {
		pk, err := s.peek(s.peekWindow())
		if err != nil {
			return "", err
		}
		if len(pk) == 0 || len(tok) > 0 && (isASCIIWhitespace(pk[0]) || bytes.IndexByte([]byte("'\"`\\;=#"), pk[0]) >= 0 ||
			s.matchesActiveDelim(pk) || len(pk) >= 2 && (pk[0] == '/' && pk[1] == '*' || pk[0] == '*' && pk[1] == '/')) {
			return string(tok), nil
		}
		b, err := s.readByte()
		if err != nil {
			return "", err
		}
		tok = append(tok, b)
	}
}

// finishSet looks at a complete SET statement in stmtPrefixBuf. It follows the
// sql_mode, leaves out assignments that the load account may not make, and
// refuses client character sets that are not safe. When the sql_mode of the
// server is not known afterwards it returns a statement that settles it.
func (s *streamSanitizer) finishSet() (pin string, err error) {
	if s.setOverflow {
		return s.mode.pinStatement(), nil
	}
	src := s.stmtPrefixBuf.Bytes()
	toks := tokenizeSetExpr(src, s.mode)[1:]
	if len(toks) == 0 {
		return "", nil
	}
	if !toks[0].quoted {
		switch kw := strings.ToUpper(toks[0].text); {
		case kw == "NAMES" || kw == "CHARSET":
			return "", s.checkClientCharset(toks[1:])
		case kw == "CHARACTER" && len(toks) > 1 && strings.EqualFold(toks[1].text, "SET"):
			return "", s.checkClientCharset(toks[2:])
		}
	}

	assignments := splitTopLevel(toks)
	setsMode := false
	var kept []string
	for _, a := range assignments {
		if len(a) == 0 {
			return "", nil
		}
		eq := 0
		for eq < len(a) && (a[eq].quoted || (a[eq].text != "=" && a[eq].text != ":=")) {
			eq++
		}
		scope, name := sysVarRef(a[:eq])
		if s.opts.StripGTIDPurged {
			switch {
			case name == "gtid_purged":
				s.stats.StrippedGTID++
				continue
			case name == "sql_log_bin":
				continue
			case scope == "global" || (name == "password" && len(a) > 1):
				s.skippedStatements++
				continue
			}
		}
		kept = append(kept, string(src[a[0].start:a[len(a)-1].end]))
		if eq >= len(a)-1 {
			continue
		}
		rhs := a[eq+1:]
		switch {
		case eq == 2 && !a[0].quoted && a[0].text == "@":
			varName := strings.ToLower(a[1].text)
			if v, ok := s.staticText(rhs); ok {
				s.userVars[varName] = v
			} else {
				delete(s.userVars, varName)
			}
		case name == "character_set_client":
			if err := s.checkClientCharset(rhs); err != nil {
				return "", err
			}
		case name == "sql_mode" && scope != "global":
			setsMode = true
			pin = ""
			if v, ok := s.staticText(rhs); ok {
				s.mode = parseSQLModeString(v)
			} else {
				pin = s.mode.pinStatement()
			}
		}
	}
	first, last := assignments[0], assignments[len(assignments)-1]
	from, to := first[0].start, last[len(last)-1].end
	switch {
	case len(kept) == len(assignments):
	case len(kept) == 0:
		return "", s.flushPrefixTo(modeDrop)
	case !bytes.Contains(src[from:to], []byte("*/")):
		rebuilt := string(src[:from]) + strings.Join(kept, ", ") + string(src[to:])
		s.stmtPrefixBuf.Reset()
		s.stmtPrefixBuf.WriteString(rebuilt)
	}
	if setsMode && s.opts.EngineFamily == "mysql" {
		known := noAutoCreateUser.ReplaceAll(s.stmtPrefixBuf.Bytes(), nil)
		s.stmtPrefixBuf.Reset()
		s.stmtPrefixBuf.Write(known)
	}
	return pin, nil
}

// checkClientCharset refuses a client character set in which text can end where
// it does not seem to.
func (s *streamSanitizer) checkClientCharset(value []setTok) error {
	if len(value) == 0 {
		return nil
	}
	name := value[0].text
	if v, ok := s.staticText(value); ok {
		name = v
	}
	if _, unsafe := unsafeClientCharsets[strings.ToLower(strings.TrimSpace(name))]; !unsafe {
		return nil
	}
	return sandbox.NewExitErrorWithHint(
		sandbox.ExitRefusal,
		fmt.Sprintf("dump refused at line %d: it switches to the character set %s, in which a quote or a backslash can be half of a letter", s.currentLine(), name),
		"make the dump with --default-character-set=utf8mb4; a view or routine that was created with this character set has to be created again first",
		nil,
	)
}

type setTok struct {
	text   string
	quoted bool
	quote  byte
	start  int // position in the statement
	end    int
}

// splitTopLevel splits at the commas that stand outside parentheses.
func splitTopLevel(toks []setTok) [][]setTok {
	var parts [][]setTok
	depth, start := 0, 0
	for i, t := range toks {
		if t.quoted {
			continue
		}
		switch t.text {
		case "(":
			depth++
		case ")":
			depth--
		case ",":
			if depth == 0 {
				parts = append(parts, toks[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, toks[start:])
}

func tokenizeSetExpr(src []byte, mode sqlModeState) []setTok {
	var toks []setTok
	i, start := 0, 0
	add := func(t setTok) {
		t.start, t.end = start, i
		toks = append(toks, t)
	}
	for i < len(src) {
		b := src[i]
		start = i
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
			add(setTok{text: buf.String(), quoted: true, quote: q})
			continue
		}
		if b == ':' && i+1 < len(src) && src[i+1] == '=' {
			i += 2
			add(setTok{text: ":="})
			continue
		}
		if b == '@' && i+1 < len(src) && src[i+1] == '@' {
			i += 2
			add(setTok{text: "@@"})
			continue
		}
		if isIdentStart(b) {
			for i < len(src) && isIdentPart(src[i]) {
				i++
			}
			add(setTok{text: string(src[start:i])})
			continue
		}
		// Numeric / hex literals (0x..., digits) MUST be preserved as tokens so
		// numeric sql_mode assignments are never silently skipped.
		if b >= '0' && b <= '9' {
			for i < len(src) && (isIdentPart(src[i]) || src[i] == '.') {
				i++
			}
			add(setTok{text: string(src[start:i])})
			continue
		}
		// Preserve every other punctuation/operator token verbatim.
		i++
		add(setTok{text: string(src[start:i])})
	}
	return toks
}

// staticText works out the text value of an expression made of literals, user
// variables with a known value, the current sql_mode and a few functions.
func (s *streamSanitizer) staticText(toks []setTok) (string, bool) {
	isText := func(t setTok) bool {
		return t.quoted && (t.quote == '\'' || (t.quote == '"' && !s.mode.ansiQuotes))
	}
	switch {
	case len(toks) == 1 && isText(toks[0]):
		return toks[0].text, true
	case len(toks) == 1 && !toks[0].quoted && strings.EqualFold(toks[0].text, "DEFAULT"):
		return s.opts.SQLMode, true
	case len(toks) == 2 && !toks[0].quoted && isText(toks[1]) && (strings.HasPrefix(toks[0].text, "_") || strings.EqualFold(toks[0].text, "N")):
		return toks[1].text, true
	case len(toks) == 2 && !toks[0].quoted && toks[0].text == "@":
		v, ok := s.userVars[strings.ToLower(toks[1].text)]
		return v, ok
	case len(toks) > 1 && !toks[0].quoted && toks[0].text == "@@":
		scope, name := sysVarRef(toks)
		if scope == "global" {
			return s.opts.SQLMode, name == "sql_mode"
		}
		return s.mode.canonicalString(), name == "sql_mode"
	}
	if len(toks) < 4 || toks[1].quoted || toks[1].text != "(" || toks[len(toks)-1].quoted || toks[len(toks)-1].text != ")" {
		return "", false
	}
	var args []string
	for _, arg := range splitTopLevel(toks[2 : len(toks)-1]) {
		v, ok := s.staticText(arg)
		if !ok {
			return "", false
		}
		args = append(args, v)
	}
	switch strings.ToUpper(toks[0].text) {
	case "CONCAT":
		return strings.Join(args, ""), true
	case "CONCAT_WS":
		return strings.Join(args[1:], args[0]), true
	case "IFNULL", "COALESCE":
		return args[0], true
	}
	return "", false
}

// sysVarRef splits a system variable such as sql_mode, SESSION sql_mode or
// @@GLOBAL.sql_mode into its scope ("session", "global" or "") and its name, both
// in lower case. The name is empty if toks is something else.
func sysVarRef(toks []setTok) (scope, name string) {
	if len(toks) == 0 {
		return "", ""
	}
	name = strings.ToLower(toks[len(toks)-1].text)
	switch {
	case len(toks) == 1:
	case len(toks) == 2:
		scope = strings.ToLower(toks[0].text)
	case len(toks) == 4 && toks[0].text == "@@" && toks[2].text == ".":
		scope = strings.ToLower(toks[1].text)
	default:
		return "", ""
	}
	switch scope {
	case "", "@@":
		return "", name
	case "session", "local":
		return "session", name
	case "global", "persist", "persist_only":
		return "global", name
	}
	return "", ""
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
		if len(s.activeDelim) > 0 {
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
// enforcing Scope A.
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
		if isLineComment(pk) {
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
			if isExec && s.inExecComment {
				return nil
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
				if s.stmtMode == modeDrop {
					s.execOpenedInCurrentStmt = true
				}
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

// isLineComment reports whether a '#' or '-- ' comment starts at pk.
func isLineComment(pk []byte) bool {
	return pk[0] == '#' || (len(pk) >= 2 && pk[0] == '-' && pk[1] == '-' && (len(pk) == 2 || isMySQLDashCommentFollower(pk[2])))
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b == '$' || b >= 0x80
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
