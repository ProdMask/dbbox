package loader

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/pkg/sandbox"
)

func runSanitize(t *testing.T, input string, opts SanitizeOptions) (string, SanitizeStats, error) {
	t.Helper()
	var out bytes.Buffer
	stats, err := SanitizeStream(context.Background(), strings.NewReader(input), &out, opts)
	return out.String(), stats, err
}

func TestSanitizeStream_NilReaderOrWriter(t *testing.T) {
	var buf bytes.Buffer
	if _, err := SanitizeStream(context.Background(), nil, &buf, SanitizeOptions{}); sandbox.ExitCode(err) != sandbox.ExitUsage {
		t.Fatalf("nil reader exit code = %d, want %d (err=%v)", sandbox.ExitCode(err), sandbox.ExitUsage, err)
	}
	if _, err := SanitizeStream(context.Background(), strings.NewReader("SELECT 1;"), nil, SanitizeOptions{}); sandbox.ExitCode(err) != sandbox.ExitUsage {
		t.Fatalf("nil writer exit code = %d, want %d (err=%v)", sandbox.ExitCode(err), sandbox.ExitUsage, err)
	}
}

func TestSanitizeStream_RejectsScopeABackslashShortcuts(t *testing.T) {
	cases := []struct {
		name string
		sql  string
	}{
		{"mid_stmt_bang", `SELECT 1 \! id;`},
		{"exec_comment_bang", `/*!999999\! id */`},
		{"mariadb_exec_comment_bang", `/*M!999999\! id */`},
		{"mariadb_lower_exec_comment_bang", `/*m!999999\! id */`},
		{"exec_comment_no_ver_bang", `/*!\! id */`},
		{"pager_shortcut", `\P sh -c id`},
		{"nopager_shortcut", `\n`},
		{"source_shortcut", `\. /etc/passwd`},
		{"tee_shortcut", `\T /tmp/x`},
		{"notee_shortcut", `\t`},
		{"edit_shortcut", `\e`},
		{"connect_shortcut", `\r other`},
		{"prompt_shortcut", `\R foo`},
		{"use_shortcut", `\u other`},
		{"charset_shortcut", `\C gbk`},
		{"quit_shortcut", `\q`},
		{"go_shortcut", `\g`},
		{"ego_shortcut", `\G`},
		{"delimiter_shortcut", `\d //`},
		{"status_shortcut", `\s`},
		{"help_shortcut", `\h`},
		{"question_shortcut", `\?`},
		{"clear_shortcut", `\c`},
		{"warnings_shortcut", `\W`},
		{"nowarning_shortcut", `\w`},
		{"rehash_shortcut", `\#`},
		{"unknown_backslash_shortcut", `SELECT 1 \Z;`},
		{"line1_mariadb_smuggled_bang", "/*!999999\\- enable \\! id */\nSELECT 1;"},
		{"line1_mariadb_trailing_bang", "/*!999999\\- enable */ \\! id\nSELECT 1;"},
		{"line2_mariadb_sandbox_directive", "SELECT 1;\n/*!999999\\- enable the sandbox mode */"},
		{"backslash_in_dropped_create_db", `CREATE DATABASE shop \! id;`},
		{"backslash_in_use_stmt", `USE shop \! id;`},
		{"backslash_in_dropped_gtid", `SET @@GLOBAL.GTID_PURGED='abc' \! id;`},
		{"double_backslash_escape_then_bang", `SELECT '\\'\! id;`},
		{"nested_block_comment_in_exec_comment", `/*!50000 SELECT 1 /* */ ;`},
		{"nested_exec_comment_in_exec_comment", `/*!50000 /*!50000 1 */ */`},
		{"nested_block_comment_in_definer_exec", `CREATE /*!50013 DEFINER /* */ = 'u'@'h' */ VIEW v AS SELECT 1;`},
	}

	opts := SanitizeOptions{TargetDB: "app", StripDefiner: true, StripGTIDPurged: true}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := runSanitize(t, tc.sql, opts)
			if err == nil {
				t.Fatalf("expected refusal error for %q, got nil", tc.sql)
			}
			if got := sandbox.ExitCode(err); got != sandbox.ExitRefusal {
				t.Fatalf("exit code = %d, want %d (err=%v)", got, sandbox.ExitRefusal, err)
			}
		})
	}
}

func TestSanitizeStream_DynamicSQLModeAndCharsetAttacks(t *testing.T) {
	rejectCases := []struct {
		name string
		sql  string
	}{
		{
			name: "no_backslash_escapes_single_quote_breakout",
			sql:  `SET sql_mode='NO_BACKSLASH_ESCAPES'; SELECT '\'\! id';`,
		},
		{
			name: "no_backslash_escapes_double_backslash_breakout",
			sql:  `SET sql_mode='NO_BACKSLASH_ESCAPES'; SELECT '\\'\! id;`,
		},
		{
			name: "session_no_backslash_escapes",
			sql:  `SET SESSION sql_mode = 'STRICT_TRANS_TABLES,NO_BACKSLASH_ESCAPES'; SELECT '\'\! id';`,
		},
		{
			name: "global_no_backslash_escapes",
			sql:  `SET GLOBAL sql_mode = 'NO_BACKSLASH_ESCAPES'; SELECT '\'\! id';`,
		},
		{
			name: "at_at_session_no_backslash_escapes",
			sql:  `SET @@SESSION.sql_mode='NO_BACKSLASH_ESCAPES'; SELECT '\'\! id';`,
		},
		{
			name: "exec_comment_multi_assign_no_backslash_escapes",
			sql:  `/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_BACKSLASH_ESCAPES' */; SELECT '\'\! id';`,
		},
		{
			name: "concat_no_backslash_escapes",
			sql:  `SET sql_mode = CONCAT(@@sql_mode, ',NO_BACKSLASH_ESCAPES'); SELECT '\'\! id';`,
		},
		{
			name: "concat_split_token_true_concatenation",
			sql:  `SET sql_mode = CONCAT('NO_BACKSLASH_', 'ESCAPES'); SELECT '\'\! id';`,
		},
		{
			name: "concat_ws_true_concatenation",
			sql:  `SET sql_mode = CONCAT_WS(',', @@sql_mode, 'NO_BACKSLASH_ESCAPES'); SELECT '\'\! id';`,
		},
		{
			name: "ansi_quotes_double_quote_breakout",
			sql:  `SET sql_mode='ANSI_QUOTES'; SELECT "\"\! id";`,
		},
		{
			name: "session_ansi_quotes_breakout",
			sql:  `SET SESSION sql_mode='ANSI_QUOTES'; SELECT "\"\! id";`,
		},
		{
			name: "composite_ansi_mode_breakout",
			sql:  `SET sql_mode='ANSI'; SELECT "\"\! id";`,
		},
		{
			name: "mariadb_exec_comment_ansi_quotes",
			sql:  `/*M!100500 SET sql_mode='ANSI_QUOTES' */; SELECT "\"\! id";`,
		},
		{
			name: "exec_comment_multi_stmt_no_backslash_escapes",
			sql:  `/*!40101 SET sql_mode='NO_BACKSLASH_ESCAPES'; SELECT '\'\! id'; */`,
		},
		{
			name: "exec_comment_second_substmt_set_no_backslash_escapes",
			sql:  `/*!40101 SELECT 1; SET sql_mode='NO_BACKSLASH_ESCAPES'; SELECT '\'\! id'; */`,
		},
		{
			name: "custom_delimiter_multi_stmt_set_no_backslash_escapes",
			sql:  "DELIMITER //\nSELECT 1; SET sql_mode='NO_BACKSLASH_ESCAPES'; SELECT '\\'\\! id'//\nDELIMITER ;\n",
		},
		{
			name: "charset_introducer_no_backslash_escapes",
			sql:  `SET sql_mode = _utf8mb4'NO_BACKSLASH_ESCAPES'; SELECT '\'\! id';`,
		},
		{
			name: "national_string_introducer_ansi_quotes",
			sql:  `SET sql_mode = N'ANSI_QUOTES'; SELECT "\"\! id";`,
		},
		// Fail-closed non-literal / dynamic / obfuscated sql_mode forms:
		{
			name: "numeric_bitmask_524288",
			sql:  `SET sql_mode = 524288;`,
		},
		{
			name: "numeric_bitmask_4",
			sql:  `SET sql_mode = 4;`,
		},
		{
			name: "parenthesized_sql_mode",
			sql:  `SET sql_mode = ('NO_BACKSLASH_ESCAPES');`,
		},
		{
			name: "adjacent_string_literals_sql_mode",
			sql:  `SET sql_mode = 'NO_BACKSLASH_' 'ESCAPES';`,
		},
		{
			name: "hex_x_literal_sql_mode",
			sql:  `SET sql_mode = X'4e4f5f4241434b534c4153485f45534341504553';`,
		},
		{
			name: "hex_0x_literal_sql_mode",
			sql:  `SET sql_mode = 0x4e4f5f4241434b534c4153485f45534341504553;`,
		},
		{
			name: "unknown_user_var_sql_mode",
			sql:  `SET @m = 'NO_BACKSLASH_ESCAPES'; SET sql_mode = @m;`,
		},
		{
			name: "overwritten_saved_var_sql_mode",
			sql:  `SET @OLD = @@SQL_MODE; SET @OLD = 'NO_BACKSLASH_ESCAPES'; SET sql_mode = @OLD;`,
		},
		{
			name: "unsafe_charset_introducer_gbk_sql_mode",
			sql:  `SET sql_mode = _gbk'NO_BACKSLASH_ESCAPES';`,
		},
		{
			name: "set_capture_overflow_256kb_padding",
			sql:  "SET @pad = '" + strings.Repeat("x", maxSetStmtCapture+1024) + "', sql_mode = 'NO_BACKSLASH_ESCAPES';",
		},
		// Unsafe / dynamic charsets:
		{
			name: "set_names_gbk",
			sql:  `SET NAMES gbk;`,
		},
		{
			name: "set_names_sjis_quoted",
			sql:  `SET NAMES 'sjis';`,
		},
		{
			name: "set_character_set_big5",
			sql:  `SET CHARACTER SET big5;`,
		},
		{
			name: "set_charset_cp932",
			sql:  `SET CHARSET cp932;`,
		},
		{
			name: "set_character_set_client_gb18030",
			sql:  `SET SESSION character_set_client = 'gb18030';`,
		},
		{
			name: "set_character_set_client_unknown_var",
			sql:  `SET @c = 'gbk'; SET character_set_client = @c;`,
		},
		{
			name: "set_character_set_client_dynamic_concat",
			sql:  `SET character_set_client = CONCAT('gb', 'k');`,
		},
		{
			name: "set_names_inside_exec_comment_gbk",
			sql:  `/*!50503 SET NAMES gbk */;`,
		},
		// Reverse lexer desync via SET inside routine bodies / non-delimiter sub-statements:
		{
			name: "routine_body_exec_comment_set_no_backslash_escapes",
			sql:  `/*!50003 CREATE PROCEDURE p() BEGIN SELECT 1; SET SESSION sql_mode = 'NO_BACKSLASH_ESCAPES'; END */ ;`,
		},
		{
			name: "routine_body_custom_delim_set_ansi_quotes",
			sql:  "DELIMITER //\nCREATE PROCEDURE p() BEGIN SELECT 1; SET SESSION sql_mode = 'ANSI_QUOTES'; END//\nDELIMITER ;\n",
		},
		{
			name: "routine_body_saved_var_poisoning_sql_mode",
			sql:  "SET @OLD_SQL_MODE=@@SQL_MODE; SET sql_mode='NO_BACKSLASH_ESCAPES';\nDELIMITER //\nCREATE PROCEDURE p() BEGIN SELECT 1; SET @OLD_SQL_MODE=@@SQL_MODE; END//\nDELIMITER ;\n",
		},
		{
			name: "routine_body_saved_var_overwrite_literal",
			sql:  "SET @OLD_SQL_MODE=@@SQL_MODE;\nDELIMITER //\nCREATE PROCEDURE p() BEGIN SELECT 1; SET @OLD_SQL_MODE='x'; END//\nDELIMITER ;\n",
		},
		{
			name: "routine_body_set_names_refused",
			sql:  "DELIMITER //\nCREATE PROCEDURE p() BEGIN SELECT 1; SET NAMES utf8mb4; END//\nDELIMITER ;\n",
		},
		{
			name: "routine_body_set_character_set_client_refused",
			sql:  "DELIMITER //\nCREATE PROCEDURE p() BEGIN SELECT 1; SET SESSION character_set_client = utf8mb4; END//\nDELIMITER ;\n",
		},
		{
			name: "exec_comment_substmt_set_without_inner_semicolon_after_set",
			sql:  `/*!50003 SELECT 1; SET SESSION sql_mode = 'ANSI_QUOTES' */;`,
		},
	}

	opts := SanitizeOptions{TargetDB: "app", StripDefiner: true, StripGTIDPurged: true}
	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := runSanitize(t, tc.sql, opts)
			if err == nil {
				t.Fatalf("expected ExitRefusal for %s, got nil", tc.name)
			}
			if got := sandbox.ExitCode(err); got != sandbox.ExitRefusal {
				t.Fatalf("exit code = %d, want %d (err=%v)", got, sandbox.ExitRefusal, err)
			}
		})
	}

	t.Run("restore_old_sql_mode_and_charset_from_mysqldump", func(t *testing.T) {
		sql := `/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!50503 SET NAMES utf8mb4 */;
/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_BACKSLASH_ESCAPES' */;
/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;
SELECT '\'\! safely inside string';
/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;`
		_, _, err := runSanitize(t, sql, opts)
		if err != nil {
			t.Fatalf("expected clean pass for standard mysqldump save/restore header, got: %v", err)
		}
	})

	t.Run("ansi_quotes_doubled_quote_stays_inside_identifier", func(t *testing.T) {
		sql := `SET sql_mode='ANSI_QUOTES'; SELECT """\! inside ident" FROM t;`
		_, _, err := runSanitize(t, sql, opts)
		if err != nil {
			t.Fatalf("expected clean pass for doubled quote in ANSI_QUOTES identifier, got: %v", err)
		}
	})

	t.Run("routine_body_ordinary_set_passes_and_resets_state", func(t *testing.T) {
		sql := "DELIMITER //\n" +
			"CREATE PROCEDURE p() BEGIN DECLARE x INT; SET x = 1; END//\n" +
			"CREATE TRIGGER tr BEFORE UPDATE ON t FOR EACH ROW BEGIN DECLARE y INT; SET NEW.updated_at = NOW(); END//\n" +
			"DELIMITER ;\n" +
			"/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;\n" +
			"/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;\n"
		out, _, err := runSanitize(t, sql, opts)
		if err != nil {
			t.Fatalf("expected clean pass for ordinary routine-body SET statements, got: %v", err)
		}
		if !strings.Contains(out, "SET x = 1;") || !strings.Contains(out, "SET NEW.updated_at = NOW();") {
			t.Fatalf("routine body SET statements damaged: %q", out)
		}
	})
}

func TestSanitizeStream_RejectsScopeBWordDirectivesAndLoadLocal(t *testing.T) {
	cases := []struct {
		name string
		sql  string
	}{
		{"system", "system id"},
		{"system_upper", "SYSTEM id"},
		{"pager", "pager sh"},
		{"nopager", "nopager"},
		{"source", "source /etc/passwd"},
		{"tee", "tee /tmp/x"},
		{"notee", "notee"},
		{"edit", "edit"},
		{"connect", "connect other"},
		{"prompt", "prompt foo"},
		{"charset", "charset gbk"},
		{"rehash", "rehash"},
		{"warnings", "warnings"},
		{"nowarning", "nowarning"},
		{"status", "status"},
		{"help", "help"},
		{"clear", "clear"},
		{"quit", "quit"},
		{"exit", "exit"},
		{"go", "go"},
		{"ego", "ego"},
		{"print", "print"},
		{"resetconnection", "resetconnection"},
		{"query_attributes", "query_attributes k v"},
		{"ssl_session_data_print", "ssl_session_data_print"},
		{"after_comment_system", "/* lead */ system id"},
		{"after_line_comment_pager", "-- lead\npager sh"},
		{"after_stmt_source", "SELECT 1; source /etc/passwd"},
		{"after_stmt_newline_charset", "SELECT 1;\ncharset gbk"},
		{"exec_comment_system", "/*!40101 system id */"},
		{"exec_comment_substmt_pager", "/*!40101 SELECT 1; pager sh */"},
		{"custom_delim_substmt_system", "DELIMITER //\nSELECT 1; system id//\nDELIMITER ;\n"},
		{"delimiter_dollar_dollar_attached_ident_then_system", "DELIMITER $$\nSELECT a$$\nsystem id$$\n"},
		{"load_data_local", "LOAD DATA LOCAL INFILE '/etc/passwd' INTO TABLE t;"},
		{"load_xml_local", "LOAD XML LOCAL INFILE '/etc/passwd' INTO TABLE t;"},
		{"load_data_low_priority_local", "load data low_priority local infile '/etc/passwd' into table t;"},
		{"load_xml_concurrent_local", "LOAD XML CONCURRENT LOCAL INFILE '/etc/passwd' INTO TABLE t;"},
		{"load_data_comments_between_keywords", "LOAD /*a*/ DATA\n-- b\nLOCAL /*c*/ INFILE '/etc/passwd' INTO TABLE t;"},
		{"load_data_exec_comments", "LOAD /*!40101 DATA */ /*!40101 LOCAL */ INFILE '/etc/passwd' INTO TABLE t;"},
		{"load_data_inside_exec_comment", "/*!40101 LOAD DATA LOCAL INFILE '/etc/passwd' INTO TABLE t */;"},
		{"load_data_substmt_exec_comment", "/*!40101 SELECT 1; LOAD DATA LOCAL INFILE '/etc/passwd' INTO TABLE t */;"},
		{"load_data_substmt_custom_delim", "DELIMITER //\nSELECT 1; LOAD DATA LOCAL INFILE '/etc/passwd' INTO TABLE t//\n"},
	}

	opts := SanitizeOptions{TargetDB: "app", StripDefiner: true, StripGTIDPurged: true}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := runSanitize(t, tc.sql, opts)
			if err == nil {
				t.Fatalf("expected ExitRefusal for %q, got nil", tc.sql)
			}
			if got := sandbox.ExitCode(err); got != sandbox.ExitRefusal {
				t.Fatalf("exit code = %d, want %d (err=%v)", got, sandbox.ExitRefusal, err)
			}
		})
	}
}

func TestSanitizeStream_RejectsUnsafeAndMidLineDelimiter(t *testing.T) {
	cases := []struct {
		name string
		sql  string
	}{
		{"missing_token_lf", "DELIMITER\n"},
		{"missing_token_spaces", "DELIMITER   \n"},
		{"backslash", "DELIMITER \\\n"},
		{"backslash_bang", "DELIMITER \\!\n"},
		{"single_quoted", "DELIMITER ';'\n"},
		{"double_quoted", "DELIMITER \"//\"\n"},
		{"backtick_quoted", "DELIMITER `//`\n"},
		{"trailing_token", "DELIMITER // extra\n"},
		{"trailing_bang", "DELIMITER // \\! id\n"},
		{"too_long", "DELIMITER ;;;;;;;;;;;;;;;;;\n"},
		{"control_char", "DELIMITER \x07\n"},
		{"single_dash_comment_shadow", "DELIMITER -\n-- '\n"},
		{"starts_with_dash", "DELIMITER -!\n"},
		{"double_dash", "DELIMITER --\n"},
		{"single_slash", "DELIMITER /\n"},
		{"block_comment_open", "DELIMITER /*\n"},
		{"block_comment_close", "DELIMITER */\n"},
		{"hash", "DELIMITER #\n"},
		{"letters_go", "DELIMITER GO\n"},
		{"digits", "DELIMITER 12\n"},
		{"underscore", "DELIMITER _\n"},
		{"inside_exec_comment", "/*!40101 DELIMITER // */"},
		{"substmt_inside_exec_comment", "/*!40101 SELECT 1; DELIMITER // */"},
		{"mid_line_after_block_comment", "/* c */ DELIMITER //\n"},
		{"mid_line_after_exec_comment", "/*!50003 */ DELIMITER //\n"},
		{"mid_line_after_stmt", "SELECT 1; DELIMITER //\n"},
	}

	opts := SanitizeOptions{TargetDB: "app"}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := runSanitize(t, tc.sql, opts)
			if err == nil {
				t.Fatalf("expected ExitRefusal for %q, got nil", tc.sql)
			}
			if got := sandbox.ExitCode(err); got != sandbox.ExitRefusal {
				t.Fatalf("exit code = %d, want %d for %q (err=%v)", got, sandbox.ExitRefusal, tc.sql, err)
			}
		})
	}
}

func TestSanitizeStream_PositivePreservation(t *testing.T) {
	opts := SanitizeOptions{TargetDB: "app", StripDefiner: true, StripGTIDPurged: true}

	t.Run("keywords_as_column_names_and_default_charset", func(t *testing.T) {
		sql := `CREATE TABLE t (
  id INT,
  source VARCHAR(50),
  system VARCHAR(50),
  prompt TEXT,
  charset VARCHAR(20),
  status VARCHAR(20),
  help TEXT,
  exit INT,
  delimiter VARCHAR(5)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;`
		out, _, err := runSanitize(t, sql, opts)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if out != sql {
			t.Fatalf("output modified unexpectedly:\ngot:  %q\nwant: %q", out, sql)
		}
	})

	t.Run("use_index_and_character_set", func(t *testing.T) {
		sql := `SELECT * FROM t USE INDEX (idx_a);
ALTER TABLE t CONVERT TO CHARACTER SET utf8mb4;`
		out, _, err := runSanitize(t, sql, opts)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if out != sql {
			t.Fatalf("output modified:\ngot:  %q\nwant: %q", out, sql)
		}
	})

	t.Run("quoted_strings_backticks_comments_del_0x7f_and_hex", func(t *testing.T) {
		sql := "-- \\! inside line comment\n" +
			"--\x7F\\! inside DEL-follower line comment\n" +
			"# \\! inside hash comment\n" +
			"/* \\! inside block comment */\n" +
			"INSERT INTO t VALUES (1, '\\! not a command', 'pager ok', 'O\\'Brien', 0x7b2261223a317d);\n" +
			"SELECT `col\\!name`, 1--2 FROM t;\n"
		out, _, err := runSanitize(t, sql, opts)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if out != sql {
			t.Fatalf("output modified:\ngot:  %q\nwant: %q", out, sql)
		}
	})

	t.Run("delimiter_dollar_dollar_attached_to_ident_and_end", func(t *testing.T) {
		sql := "DELIMITER $$\n" +
			"CREATE DEFINER=`root`@`%` PROCEDURE p() BEGIN SELECT a; END$$\n" +
			"SELECT a$$\n" +
			"DELIMITER ;\n"
		out, stats, err := runSanitize(t, sql, opts)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if stats.StrippedDefiners != 1 {
			t.Fatalf("StrippedDefiners = %d, want 1", stats.StrippedDefiners)
		}
		if !strings.Contains(out, "END$$") || !strings.Contains(out, "SELECT a$$") {
			t.Fatalf("attached $$ delimiter damaged: %q", out)
		}
	})

	t.Run("delimiter_crlf_normalization_and_trigger_definer_strip", func(t *testing.T) {
		sql := "DELIMITER //\r\n" +
			"CREATE DEFINER=`root`@`%` TRIGGER tr AFTER INSERT ON t FOR EACH ROW BEGIN INSERT INTO log VALUES (NEW.id); END//\r\n" +
			"DELIMITER ;\r\n"
		out, stats, err := runSanitize(t, sql, opts)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if stats.StrippedDefiners != 1 {
			t.Fatalf("StrippedDefiners = %d, want 1", stats.StrippedDefiners)
		}
		if !strings.Contains(out, "DELIMITER //\n") || strings.Contains(out, "DELIMITER //\r\n") {
			t.Fatalf("expected CRLF normalized on DELIMITER //, got: %q", out)
		}
		if !strings.Contains(out, "DELIMITER ;\n") || strings.Contains(out, "DELIMITER ;\r\n") {
			t.Fatalf("expected CRLF normalized on DELIMITER ;, got: %q", out)
		}
		if strings.Contains(out, "DEFINER=") {
			t.Fatalf("expected DEFINER stripped, got: %q", out)
		}
		if !strings.Contains(out, "TRIGGER tr AFTER INSERT ON t FOR EACH ROW BEGIN INSERT INTO log VALUES (NEW.id); END//") {
			t.Fatalf("trigger body damaged: %q", out)
		}
	})

	t.Run("mysqldump_exec_comment_view_trigger_and_body_preservation", func(t *testing.T) {
		sql := "/*!50001 CREATE ALGORITHM=UNDEFINED */\n" +
			"/*!50013 DEFINER=`root`@`localhost` SQL SECURITY DEFINER */\n" +
			"/*!50001 VIEW `v` AS select 'DEFINER=`keep`@`me` SQL SECURITY DEFINER' AS txt FROM audit WHERE definer = 'x' */;\n" +
			"CREATE DEFINER /*!50017 = `root`@`localhost` */ /*!50013 SQL */ /*!50013 SECURITY */ /*!50013 DEFINER */ VIEW v2 AS SELECT 1;\n" +
			"DELIMITER ;;\n" +
			"/*!50003 CREATE*/ /*!50017 DEFINER=`root`@`localhost`*/ /*!50003 TRIGGER `tr` AFTER INSERT ON `t` FOR EACH ROW BEGIN INSERT INTO log VALUES (NEW.id); END */;;\n" +
			"DELIMITER ;\n"
		out, stats, err := runSanitize(t, sql, opts)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if stats.StrippedDefiners != 3 {
			t.Fatalf("StrippedDefiners = %d, want 3 (out=%q)", stats.StrippedDefiners, out)
		}
		if strings.Count(out, "INVOKER") != 2 {
			t.Fatalf("expected 2 SQL SECURITY INVOKER rewrites, got: %q", out)
		}
		if !strings.Contains(out, "'DEFINER=`keep`@`me` SQL SECURITY DEFINER'") {
			t.Fatalf("string literal inside view was mutated: %q", out)
		}
		if !strings.Contains(out, "WHERE definer = 'x'") {
			t.Fatalf("WHERE definer inside view body was mutated: %q", out)
		}
	})

	t.Run("mariadb_line1_sandbox_header_stripped_both_forms", func(t *testing.T) {
		inputs := []string{
			"/*!999999\\- enable the sandbox mode */\nCREATE TABLE a (id INT);",
			"/*M!999999\\- enable the sandbox mode */\r\nCREATE TABLE a (id INT);",
			"\xEF\xBB\xBF  /*!999999\\- enable the sandbox mode */  \r\nCREATE TABLE a (id INT);",
		}
		for _, in := range inputs {
			out, stats, err := runSanitize(t, in, opts)
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", in, err)
			}
			if !stats.StrippedMariaDBSandboxHeader {
				t.Fatalf("expected StrippedMariaDBSandboxHeader=true for %q", in)
			}
			if strings.Contains(out, "999999") {
				t.Fatalf("sandbox header remained in output: %q", out)
			}
			if strings.TrimSpace(out) != "CREATE TABLE a (id INT);" {
				t.Fatalf("unexpected output: %q", out)
			}
		}
	})

	t.Run("strip_gtid_purged_exec_global_and_sql_log_bin", func(t *testing.T) {
		sql := "SET @@SESSION.SQL_LOG_BIN= 0;\n" +
			"SET @@GLOBAL.GTID_PURGED='abc:1-5';\n" +
			"SET @@GLOBAL.GTID_PURGED=/*!80000 '+'*/ 'def:1-9';\n" +
			"SET /*!50003 GLOBAL */ GTID_PURGED = 'uuid:1';\n" +
			"CREATE TABLE a (id INT);\n" +
			"SET @@SESSION.SQL_LOG_BIN = @MYSQLDUMP_TEMP_LOG_BIN;\n"
		out, stats, err := runSanitize(t, sql, opts)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if stats.StrippedGTID != 3 {
			t.Fatalf("StrippedGTID = %d, want 3 (out=%q)", stats.StrippedGTID, out)
		}
		if strings.Contains(out, "GTID_PURGED") || strings.Contains(out, "SQL_LOG_BIN") {
			t.Fatalf("GTID/SQL_LOG_BIN remained in output: %q", out)
		}
		if !strings.Contains(out, "CREATE TABLE a (id INT);") {
			t.Fatalf("CREATE TABLE missing: %q", out)
		}
	})

	t.Run("single_db_create_alter_drop_database_and_use_rewrite", func(t *testing.T) {
		sql := "DROP DATABASE IF EXISTS prod_shop;\n" +
			"CREATE DATABASE /*!32312 IF NOT EXISTS*/ `prod_shop` /*!40100 DEFAULT CHARACTER SET utf8mb4 */;\n" +
			"CREATE SCHEMA IF NOT EXISTS prod_shop;\n" +
			"ALTER DATABASE prod_shop CHARACTER SET utf8mb4;\n" +
			"USE prod_shop;\n" +
			"CREATE TABLE a (id INT);\n"
		out, stats, err := runSanitize(t, sql, opts)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if strings.Contains(out, "CREATE DATABASE") || strings.Contains(out, "CREATE SCHEMA") ||
			strings.Contains(out, "ALTER DATABASE") || strings.Contains(out, "DROP DATABASE") {
			t.Fatalf("DATABASE/SCHEMA DDL should be dropped, got: %q", out)
		}
		if !strings.Contains(out, "USE `app`;") {
			t.Fatalf("expected USE `app`; rewrite, got: %q", out)
		}
		if len(stats.RewrittenDBs) != 1 || stats.RewrittenDBs[0] != "prod_shop" {
			t.Fatalf("RewrittenDBs = %v, want [prod_shop]", stats.RewrittenDBs)
		}
	})

	t.Run("multi_db_rejected_with_exit_usage", func(t *testing.T) {
		cases := []string{
			"USE shop1; USE shop2;",
			"CREATE DATABASE shop1; USE shop2;",
			"CREATE DATABASE `shop1`; CREATE DATABASE `shop2`;",
			"USE shop1; ALTER DATABASE shop2 CHARACTER SET utf8mb4;",
			"USE shop1; ALTER SCHEMA shop2 CHARACTER SET utf8mb4;",
			"DELIMITER //\nUSE shop1; USE shop2//\n",
			"DELIMITER //\nSELECT 1; USE shop1; CREATE DATABASE shop2//\n",
			"/*!40101 USE shop1; USE shop2 */",
		}
		for _, sql := range cases {
			_, _, err := runSanitize(t, sql, opts)
			if err == nil {
				t.Fatalf("expected ExitUsage for %q, got nil", sql)
			}
			if got := sandbox.ExitCode(err); got != sandbox.ExitUsage {
				t.Fatalf("exit code = %d, want %d for %q (err=%v)", got, sandbox.ExitUsage, sql, err)
			}
		}
	})

	t.Run("wrap_session_preamble_and_trailer", func(t *testing.T) {
		wopts := DefaultSanitizeOptions("app")
		out, _, err := runSanitize(t, "DELIMITER //\nSELECT 1//\n", wopts)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.HasPrefix(out, "SET SESSION foreign_key_checks=0;\nSET SESSION unique_checks=0;\n") {
			t.Fatalf("missing session preamble: %q", out)
		}
		if !strings.Contains(out, "DELIMITER ;\nSET SESSION unique_checks=1;\nSET SESSION foreign_key_checks=1;\n") {
			t.Fatalf("missing delimiter reset or restore trailer: %q", out)
		}
	})

	t.Run("large_multi_mb_single_line_no_overflow", func(t *testing.T) {
		const payloadSize = 4 * 1024 * 1024
		payload := strings.Repeat("a", payloadSize)
		sql := "INSERT INTO big VALUES (1, '" + payload + "');"
		out, stats, err := runSanitize(t, sql, opts)
		if err != nil {
			t.Fatalf("unexpected error on 4MB line: %v", err)
		}
		if len(out) != len(sql) {
			t.Fatalf("len(out) = %d, want %d", len(out), len(sql))
		}
		if stats.BytesIn != int64(len(sql)) || stats.BytesOut != int64(len(sql)) {
			t.Fatalf("byte stats mismatch: in=%d out=%d want=%d", stats.BytesIn, stats.BytesOut, len(sql))
		}
		if stats.Lines != 1 {
			t.Fatalf("Lines = %d, want 1", stats.Lines)
		}
	})

	t.Run("preserve_definer_and_gtid_when_disabled", func(t *testing.T) {
		noStrip := SanitizeOptions{TargetDB: "app", StripDefiner: false, StripGTIDPurged: false}
		sql := "SET @@GLOBAL.GTID_PURGED='abc:1-5';\nCREATE DEFINER=`root`@`%` SQL SECURITY DEFINER VIEW v AS SELECT 1;\n"
		out, stats, err := runSanitize(t, sql, noStrip)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if stats.StrippedDefiners != 0 || stats.StrippedGTID != 0 {
			t.Fatalf("expected zero strips when disabled, got definers=%d gtid=%d", stats.StrippedDefiners, stats.StrippedGTID)
		}
		if out != sql {
			t.Fatalf("output changed when strip options disabled:\ngot:  %q\nwant: %q", out, sql)
		}
	})
}
