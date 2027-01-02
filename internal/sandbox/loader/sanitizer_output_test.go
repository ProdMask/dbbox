package loader

import (
	"bytes"
	"context"
	"io"
	"runtime"
	"strings"
	"testing"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

// outputCase compares the complete output. An empty want means "unchanged".
type outputCase struct {
	name string
	in   string
	want string
	opts func(*SanitizeOptions)
}

func runOutputCases(t *testing.T, cases []outputCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := SanitizeOptions{TargetDB: "app", StripDefiner: true, StripGTIDPurged: true}
			if tc.opts != nil {
				tc.opts(&opts)
			}
			want := tc.want
			if want == "" {
				want = tc.in
			}
			out, _, err := runSanitize(t, tc.in, opts)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if out != want {
				t.Fatalf("got:\n%q\nwant:\n%q", out, want)
			}
		})
	}
}

func TestSanitizeStream_StatementsWithCommentsInside(t *testing.T) {
	runOutputCases(t, []outputCase{
		{
			name: "create_database_of_mysqldump",
			in:   "CREATE DATABASE /*!32312 IF NOT EXISTS*/ `shop` /*!40100 DEFAULT CHARACTER SET utf8mb4 */ /*!80016 DEFAULT ENCRYPTION='N' */;\nUSE `shop`;\nCREATE TABLE t (i int);\n",
			want: "ALTER DATABASE `app` CHARACTER SET utf8mb4;\nUSE `app`;\nCREATE TABLE t (i int);\n",
		},
		{
			name: "create_database_with_options_behind_the_name_only",
			in:   "CREATE DATABASE `shop` /*!40100 DEFAULT CHARACTER SET utf8mb4 */;\nSELECT 1;\n",
			want: "ALTER DATABASE `app` CHARACTER SET utf8mb4;\nSELECT 1;\n",
		},
		{
			name: "gtid_purged_of_mysqldump",
			in:   "SET @@GLOBAL.GTID_PURGED=/*!80000 '+'*/ '3e11fa47-71ca-11e1-9e33-c80aa9429562:1-5';\nCREATE TABLE t (i int);\n",
			want: "\nCREATE TABLE t (i int);\n",
		},
		{
			name: "gtid_purged_over_several_lines_keeps_the_line_numbers",
			in:   "SET @@GLOBAL.GTID_PURGED=/*!80000 '+'*/ 'aaaa:1-5,\nbbbb:1-7';\nSELECT 1;\n",
			want: "\n\nSELECT 1;\n",
		},
		{
			name: "trigger_with_block_comment",
			in: "DELIMITER ;;\n/*!50003 CREATE*/ /*!50017 DEFINER=`root`@`localhost`*/ /*!50003 TRIGGER `t_bi` BEFORE INSERT ON `t` FOR EACH ROW BEGIN\n" +
				"  /* don't forget: total; is twice i */\n  SET NEW.total = NEW.i * 2;\nEND */;;\nDELIMITER ;\n",
			want: "DELIMITER ;;\n/*!50003 CREATE*/ /*!50017 */ /*!50003 TRIGGER `t_bi` BEFORE INSERT ON `t` FOR EACH ROW BEGIN\n" +
				"  /* don't forget: total; is twice i */\n  SET NEW.total = NEW.i * 2;\nEND */;;\nDELIMITER ;\n",
		},
		{
			name: "nested_version_comment",
			in:   "CREATE TABLE t (id int)\n/*!50100 PARTITION BY KEY /*!50611 ALGORITHM = 1 */ (id)\nPARTITIONS 4 */;\nSELECT 1;\n",
		},
		{
			name: "optimizer_hint_in_view",
			in:   "/*!50001 CREATE ALGORITHM=UNDEFINED */\n/*!50013 DEFINER=`root`@`localhost` SQL SECURITY DEFINER */\n/*!50001 VIEW `v` AS select /*+ MAX_EXECUTION_TIME(1000) */ 1 AS `id` */;\n",
			want: "/*!50001 CREATE ALGORITHM=UNDEFINED */\n/*!50013  SQL SECURITY INVOKER */\n/*!50001 VIEW `v` AS select \n/*+ MAX_EXECUTION_TIME(1000) */ 1 AS `id` */;\n",
		},
		{
			name: "comment_inside_definer_clause",
			in:   "CREATE /*!50013 DEFINER /* c */ = 'u'@'h' */ VIEW v AS SELECT 1;",
			want: "CREATE /*!50013  */ VIEW v AS SELECT 1;",
		},
		{
			name: "comment_nested_in_block_comment_of_an_ordinary_statement",
			in:   "/*!50000 SELECT 1 /* it's; */ + 2 */;\nSELECT 'a';\n",
			want: "/*!50000 SELECT 1 \n/* it's; */ + 2 */;\nSELECT 'a';\n",
		},
		{
			name: "event_with_a_comment_before_its_where",
			in:   "DELIMITER ;;\n/*!50106 CREATE*/ /*!50117 DEFINER=`root`@`localhost`*/ /*!50106 EVENT `purge` ON SCHEDULE EVERY 1 DAY DO DELETE FROM audit /* old rows */ WHERE d < NOW() */ ;;\nDELIMITER ;\n",
			want: "DELIMITER ;;\n/*!50106 CREATE*/ /*!50117 */ /*!50106 EVENT `purge` ON SCHEDULE EVERY 1 DAY DO DELETE FROM audit \n/* old rows */ WHERE d < NOW() */ ;;\nDELIMITER ;\n",
		},
	})
}

// The client mysql 8.4 misses its command DELIMITER behind some forms of comments
// and white space, so only white space may stand in front of it.
func TestSanitizeStream_CommentsInFrontOfAStatement(t *testing.T) {
	const proc = "DELIMITER $$\nCREATE PROCEDURE p() SELECT 1$$\nDELIMITER ;\n"
	runOutputCases(t, []outputCase{
		{
			name: "banner",
			in:   "/***********************\n * Triggers; it's\n ***********************/\n" + proc,
			want: "\n\n\n" + proc,
		},
		{
			name: "line_comments",
			in:   "SELECT 1;\n \t\n  -- it's; a\n\t# b\n--\n" + proc,
			want: "SELECT 1;\n \t\n  \n\t\n\n" + proc,
		},
		{
			name: "several_in_one_line",
			in:   "/* a */ /** b */ -- c\n" + proc,
			want: "  \n" + proc,
		},
		{
			name: "windows_line_ends",
			in:   "SELECT 1;\r\n\r\n-- Dumping structure for procedure shop.p\r\n" + proc,
			want: "SELECT 1;\r\n\r\n\n" + proc,
		},
		{
			name: "behind_statements_that_are_left_out",
			in:   "CREATE DATABASE shop; \nFLUSH TABLES; SET GLOBAL a=1; -- why\n-- p\n" + proc,
			want: " \n  \n\n" + proc,
		},
		{
			name: "between_statements_under_another_delimiter",
			in:   "DELIMITER //\nSELECT 1; -- a\nSELECT 2; /* b */ SELECT 3//\n",
			want: "DELIMITER //\nSELECT 1; \nSELECT 2;  SELECT 3//\n",
		},
		{
			name: "inside_a_statement_they_stay",
			in:   "SELECT /* a */ 1 -- b\n;\n/*!50003 -- c\nSELECT\n/* d */ 2 */;\n",
		},
		{name: "at_the_end_of_the_file", in: "SELECT 1; -- end", want: "SELECT 1; "},
	})
}

func TestSanitizeStream_DatabaseCharset(t *testing.T) {
	runOutputCases(t, []outputCase{
		{
			name: "create",
			in: "CREATE DATABASE /*!32312 IF NOT EXISTS*/ `shop` /*!40100 DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci */ /*!80016 DEFAULT ENCRYPTION='N' */;\n" +
				"/*!50000 CREATE SCHEMA IF NOT EXISTS shop\n  CHARSET = 'latin1'\n  COLLATE = \"latin1_bin\" */;\n",
			want: "ALTER DATABASE `app` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;\n" +
				"\n\nALTER DATABASE `app` CHARACTER SET latin1 COLLATE latin1_bin;\n",
		},
		{
			name: "alter_around_a_routine",
			in:   "ALTER DATABASE `shop` CHARACTER SET latin1 COLLATE latin1_swedish_ci ;\nDELIMITER ;;\nALTER DATABASE `shop` COLLATE utf8mb4_bin ;;\nDELIMITER ;\n",
			want: "ALTER DATABASE `app` CHARACTER SET latin1 COLLATE latin1_swedish_ci;\nDELIMITER ;;\nALTER DATABASE `app` COLLATE utf8mb4_bin;;\nDELIMITER ;\n",
		},
		{
			name: "alter_without_a_name",
			in:   "USE shop;\nALTER DATABASE DEFAULT CHARACTER SET = latin1;\nALTER DATABASE COLLATE latin1_bin;\n",
			want: "USE `app`;\nALTER DATABASE `app` CHARACTER SET latin1;\nALTER DATABASE `app` COLLATE latin1_bin;\n",
		},
		{
			name: "nothing_to_change",
			in:   "CREATE OR REPLACE DATABASE shop;\nDROP DATABASE IF EXISTS shop;\nCREATE DATABASE mysql CHARACTER SET latin1;\nCREATE DATABASE shop COLLATE 'x; DROP TABLE t';\nSELECT 1;\n",
			want: "\n\n\n\nSELECT 1;\n",
		},
	})
}

// Text parameters and variables of routines get the collation of the database. It
// has to be that of the tables, or comparing them with a column fails (error 1267).
func TestSanitizeStream_DatabaseFollowsItsTables(t *testing.T) {
	const (
		unicode = " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;"
		alter   = " ALTER DATABASE `app` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
		back    = "ALTER DATABASE `app` CHARACTER SET utf8mb4; " // in front of a table that names none
	)
	runOutputCases(t, []outputCase{
		{
			name: "all_tables_alike",
			in:   "CREATE TABLE a (i int)" + unicode + "\nINSERT INTO a VALUES (1);\nCREATE TABLE b (i int)" + unicode + "\nDELIMITER ;;\nCREATE PROCEDURE p() SELECT 1 ;;\n",
			want: "CREATE TABLE a (i int)" + unicode + alter + "\nINSERT INTO a VALUES (1);\nCREATE TABLE b (i int)" + unicode + "\nDELIMITER ;;\nCREATE PROCEDURE p() SELECT 1 ;;\n",
		},
		{
			name: "one_table_differs",
			in:   "CREATE TABLE a (i int)" + unicode + "\nCREATE TABLE b (i int) DEFAULT CHARSET=latin1;\nCREATE TABLE c (i int)" + unicode + "\n",
			want: "CREATE TABLE a (i int)" + unicode + alter + "\n" + back + "CREATE TABLE b (i int) DEFAULT CHARSET=latin1;\nCREATE TABLE c (i int)" + unicode + "\n",
		},
		{
			name: "one_table_says_nothing",
			in:   "CREATE TABLE a (i int)" + unicode + "\nCREATE TABLE b LIKE a;\nCREATE TABLE c (i int)" + unicode + "\n",
			want: "CREATE TABLE a (i int)" + unicode + alter + "\n" + back + "CREATE TABLE b LIKE a;\nCREATE TABLE c (i int)" + unicode + "\n",
		},
		{
			// The last one would get latin1, and its text would be lost.
			name: "a_text_column_without_a_character_set",
			in:   "CREATE TABLE a (i int) CHARSET=latin1;\nINSERT INTO a VALUES (1);\n\n-- reviews\nCREATE TABLE b (\n  t text\n)\n;\nINSERT INTO b VALUES ('Πολύ καλό');\n",
			want: "CREATE TABLE a (i int) CHARSET=latin1; ALTER DATABASE `app` CHARACTER SET latin1;\nINSERT INTO a VALUES (1);\n\n\n" + back + "CREATE TABLE b (\n  t text\n)\n;\nINSERT INTO b VALUES ('Πολύ καλό');\n",
		},
		{
			name: "no_delimiter_behind_the_last_table",
			in:   "CREATE TABLE a (i int) CHARSET=latin1;\nCREATE TABLE b (t text)",
			want: "CREATE TABLE a (i int) CHARSET=latin1; ALTER DATABASE `app` CHARACTER SET latin1;\n" + back + "CREATE TABLE b (t text)",
		},
		{
			name: "temporary_tables",
			in:   "CREATE TABLE a (i int) CHARSET=latin1;\nCREATE TEMPORARY TABLE b (t text) CHARSET=utf8mb4;\nCREATE TEMPORARY TABLE c (t text);\nCREATE TABLE d (i int) CHARSET=latin1;\n",
			want: "CREATE TABLE a (i int) CHARSET=latin1; ALTER DATABASE `app` CHARACTER SET latin1;\nCREATE TEMPORARY TABLE b (t text) CHARSET=utf8mb4;\n" + back + "CREATE TEMPORARY TABLE c (t text);\nCREATE TABLE d (i int) CHARSET=latin1;\n",
		},
		{
			name: "a_table_that_is_too_long_to_wait_for",
			in:   "CREATE TABLE a (i int) CHARSET=latin1;\nCREATE TABLE b (i int" + strings.Repeat(" ", maxHeldTable) + ") CHARSET=latin1;\n",
			want: "CREATE TABLE a (i int) CHARSET=latin1; ALTER DATABASE `app` CHARACTER SET latin1;\n" + back + "CREATE TABLE b (i int" + strings.Repeat(" ", maxHeldTable) + ") CHARSET=latin1;\n",
		},
		{
			name: "the_first_table_says_nothing",
			in:   "CREATE TABLE a (c varchar(9) CHARACTER SET latin1 COLLATE latin1_bin) COMMENT='COLLATE x';\nCREATE TABLE b (i int)" + unicode + "\n",
		},
		{
			name: "forms_of_the_clause",
			in: "CREATE TABLE IF NOT EXISTS `charset` (i int) ENGINE = InnoDB\n CHARACTER SET = utf8mb4 -- COLLATE x\n COLLATE = utf8mb4_unicode_ci ROW_FORMAT = Dynamic;\n" +
				"CREATE OR REPLACE TABLE b (i int) collate utf8mb4_unicode_ci default charset UTF8MB4 /*!50100 PARTITION BY HASH (i) PARTITIONS 2 */;\n" +
				"CREATE TABLE c (i int) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci SELECT 1 COLLATE utf8mb4_bin;\n",
			want: "CREATE TABLE IF NOT EXISTS `charset` (i int) ENGINE = InnoDB\n CHARACTER SET = utf8mb4 -- COLLATE x\n COLLATE = utf8mb4_unicode_ci ROW_FORMAT = Dynamic;" + alter + "\n" +
				"CREATE OR REPLACE TABLE b (i int) collate utf8mb4_unicode_ci default charset UTF8MB4 /*!50100 PARTITION BY HASH (i) PARTITIONS 2 */;\n" +
				"CREATE TABLE c (i int) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci SELECT 1 COLLATE utf8mb4_bin;\n",
		},
		{
			name: "collation_alone",
			in:   "CREATE TABLE a (i int) COLLATE=utf8mb4_bin;\n",
			want: "CREATE TABLE a (i int) COLLATE=utf8mb4_bin; ALTER DATABASE `app` COLLATE utf8mb4_bin;\n",
		},
		{
			name: "names_in_quotes_count_as_no_clause",
			in:   "CREATE TABLE a (i int) CHARSET='utf8mb4' COMMENT \"x\";\nCREATE TABLE b (i int)" + unicode + "\n",
		},
		{
			name: "under_another_delimiter",
			in:   "DELIMITER //\nCREATE TABLE a (i int) CHARSET=latin1//\nCREATE TABLE b (i int); SELECT 1//\n",
			want: "DELIMITER //\nCREATE TABLE a (i int) CHARSET=latin1// ALTER DATABASE `app` CHARACTER SET latin1//\n" + back + "CREATE TABLE b (i int); SELECT 1//\n",
		},
		{
			name: "in_a_block_of_mariadb",
			in:   "CREATE TABLE a (i int) CHARSET=latin1;\nDELIMITER //\nBEGIN NOT ATOMIC DECLARE n int; CREATE TABLE b (t text); END//\n",
			want: "CREATE TABLE a (i int) CHARSET=latin1; ALTER DATABASE `app` CHARACTER SET latin1;\nDELIMITER //\nBEGIN NOT ATOMIC DECLARE n int; " + back + "CREATE TABLE b (t text); END//\n",
		},
		{
			name: "the_dump_sets_the_database",
			in:   "CREATE DATABASE shop CHARACTER SET latin1;\nUSE shop;\nCREATE TABLE a (i int)" + unicode + "\n",
			want: "ALTER DATABASE `app` CHARACTER SET latin1;\nUSE `app`;\nCREATE TABLE a (i int)" + unicode + "\n",
		},
		{
			name: "the_dump_sets_the_database_later",
			in:   "CREATE TABLE a (i int)" + unicode + "\nALTER DATABASE shop CHARACTER SET latin1;\nCREATE TABLE b (i int);\n",
			want: "CREATE TABLE a (i int)" + unicode + alter + "\nALTER DATABASE `app` CHARACTER SET latin1;\nCREATE TABLE b (i int);\n",
		},
		{
			name: "tables_that_do_not_count",
			in: "/*!50001 CREATE TABLE `v` (`id` int) ENGINE=MyISAM */;\nCREATE TEMPORARY TABLE t (i int);\nUSE mysql;\nCREATE DATABASE mysql;\nCREATE TABLE user (i int) CHARSET=utf8;\nUSE shop;\n" +
				"CREATE PROCEDURE p() CREATE TABLE x (i int);\nCREATE TABLE a (i int)" + unicode + "\n",
			want: "/*!50001 CREATE TABLE `v` (`id` int) ENGINE=MyISAM */;\nCREATE TEMPORARY TABLE t (i int);\n\n\n\nUSE `app`;\n" +
				"CREATE PROCEDURE p() CREATE TABLE x (i int);\nCREATE TABLE a (i int)" + unicode + alter + "\n",
		},
	})
}

func TestSanitizeStream_MariaDBSandboxComment(t *testing.T) {
	const header = "/*M!999999\\- enable the sandbox mode */ \n"
	runOutputCases(t, []outputCase{
		{
			name: "two_dumps_in_one_file",
			in:   header + "-- MariaDB dump 10.19\nCREATE TABLE a (i int);\n" + header + "-- MariaDB dump 10.19\nINSERT INTO a VALUES (1);\n",
			want: " \n\nCREATE TABLE a (i int);\n \n\nINSERT INTO a VALUES (1);\n",
		},
		{
			name: "below_a_comment_and_an_empty_line",
			in:   "-- made by backup.sh\n\n" + header + "CREATE TABLE a (i int);\n",
			want: "\n\n \nCREATE TABLE a (i int);\n",
		},
		{
			name: "old_form",
			in:   "SELECT 1;\n/*!999999\\- enable the sandbox mode */\nSELECT 2;\n",
			want: "SELECT 1;\n\nSELECT 2;\n",
		},
	})
}

func TestSanitizeStream_SQLModeValues(t *testing.T) {
	const pin = " SET SESSION sql_mode=REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(@@SESSION.sql_mode," +
		"'NO_BACKSLASH_ESCAPES',''),'ANSI_QUOTES',''),'ANSI',''),'POSTGRESQL',''),'ORACLE',''),'MSSQL',''),'DB2',''),'MAXDB','')"
	runOutputCases(t, []outputCase{
		{
			name: "heidisql_footer",
			in: "/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;\nSELECT 'it\\'s';\n" +
				"/*!40101 SET SQL_MODE=IFNULL(@OLD_SQL_MODE, '') */;\n",
		},
		{
			name: "sequel_ace",
			in:   "/*!40101 SET @OLD_SQL_MODE='NO_AUTO_VALUE_ON_ZERO', SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;\nSELECT 'it\\'s';\n/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;\n",
		},
		{
			name: "text_variable_with_no_backslash_escapes",
			in:   "SET @m = 'NO_BACKSLASH_ESCAPES'; SET sql_mode = @m; SELECT 'C:\\', 'a';",
		},
		{
			name: "concat_ws_and_coalesce",
			in:   "SET sql_mode = CONCAT_WS(',', COALESCE(@@sql_mode, ''), 'ANSI_QUOTES'); SELECT \"a\\\" FROM t;",
		},
		{
			name: "expression_that_cannot_be_worked_out",
			in:   "SET sql_mode=(SELECT REPLACE(@@sql_mode,'ONLY_FULL_GROUP_BY',''));\nSELECT 'it\\'s';\n",
			want: "SET sql_mode=(SELECT REPLACE(@@sql_mode,'ONLY_FULL_GROUP_BY',''));" + pin + ";\nSELECT 'it\\'s';\n",
		},
		{
			name: "values_in_other_forms",
			in:   "SET sql_mode = ('NO_BACKSLASH_ESCAPES');\nSET sql_mode = 'NO_BACKSLASH_' 'ESCAPES';\nSET @@sql_mode := X'4e4f';\nSET @OLD = @@SQL_MODE, @OLD = 4; SET sql_mode = @OLD;\nSELECT 'it\\'s';\n",
			want: "SET sql_mode = ('NO_BACKSLASH_ESCAPES');" + pin + ";\nSET sql_mode = 'NO_BACKSLASH_' 'ESCAPES';" + pin + ";\nSET @@sql_mode := X'4e4f';" + pin + ";\nSET @OLD = @@SQL_MODE, @OLD = 4; SET sql_mode = @OLD;" + pin + ";\nSELECT 'it\\'s';\n",
		},
		{
			name: "number_under_another_delimiter",
			in:   "DELIMITER ;;\nSET sql_mode = 524288;;\nSELECT 'it\\'s';;\n",
			want: "DELIMITER ;;\nSET sql_mode = 524288;;" + pin + ";;\nSELECT 'it\\'s';;\n",
		},
		{
			name: "unknown_value_while_ansi_quotes_is_on",
			in:   "SET sql_mode='ANSI_QUOTES'; SET sql_mode=@@sql_mode|4; SELECT \"a\\\" FROM t;",
			want: "SET sql_mode='ANSI_QUOTES'; SET sql_mode=@@sql_mode|4; SET SESSION sql_mode=CONCAT(" +
				strings.TrimPrefix(pin, " SET SESSION sql_mode=") + ",',ANSI_QUOTES'); SELECT \"a\\\" FROM t;",
		},
		{
			name: "very_long_set_statement",
			in:   "SET @j = '" + strings.Repeat("x", maxSetStmtCapture+1024) + "';\nSELECT 'it\\'s';\n",
			want: "SET @j = '" + strings.Repeat("x", maxSetStmtCapture+1024) + "';" + pin + ";\nSELECT 'it\\'s';\n",
		},
		{
			name: "server_default",
			in:   "SET sql_mode='ANSI_QUOTES'; SET sql_mode=DEFAULT; SELECT \"it\\\"s\";",
		},
		{
			name: "set_in_the_middle_of_a_delimited_group",
			in:   "DELIMITER //\nSELECT 1; SET sql_mode='NO_BACKSLASH_ESCAPES'; SELECT 'C:\\'//\nSELECT 'D:\\'//\nDELIMITER ;\n",
		},
	})
}

func TestSanitizeStream_ClientCharsets(t *testing.T) {
	var in strings.Builder
	for _, cs := range []string{"cp850", "greek", "cp1251", "latin2", "latin5", "koi8r", "euckr", "gb2312", "ujis", "eucjpms", "tis620", "utf8", "utf8mb3"} {
		in.WriteString("SET NAMES " + cs + ";\nSET character_set_client = '" + cs + "';\nSET CHARACTER SET " + cs + ";\n/*!50001 SET character_set_client      = " + cs + " */;\n")
	}
	in.WriteString("SET @saved_cs_client = @@character_set_client;\nSET character_set_client = @saved_cs_client;\nSET character_set_client = @never_set;\n")
	runOutputCases(t, []outputCase{{name: "accepted", in: in.String()}})

	for _, sql := range []string{
		"SET NAMES gbk;", "SET NAMES 'sjis' COLLATE 'sjis_bin';", "SET CHARACTER SET big5;", "SET CHARSET cp932;",
		"SET SESSION character_set_client = 'gb18030';", "SET @c = 'gbk'; SET character_set_client = @c;",
		"SET character_set_client = CONCAT('gb', 'k');", "/*!50503 SET NAMES gbk */;",
	} {
		_, _, err := runSanitize(t, sql, SanitizeOptions{TargetDB: "app"})
		if sandbox.ExitCode(err) != sandbox.ExitRefusal || !strings.Contains(err.Error(), "--default-character-set=utf8mb4") {
			t.Errorf("%s: want a refusal that names the way out, got %v", sql, err)
		}
	}
}

func TestSanitizeStream_StoredBodiesAreCopied(t *testing.T) {
	body := "BEGIN\n" +
		"  DECLARE EXIT HANDLER FOR SQLEXCEPTION ROLLBACK;\n" +
		"  SET SESSION sql_mode = '';\n" +
		"  SET @old = @@sql_mode;\n" +
		"  SET sql_mode = 'NO_BACKSLASH_ESCAPES';\n" +
		"  SET NAMES utf8mb4;\n" +
		"  SET NAMES gbk;\n" +
		"  SET SQL_LOG_BIN = 0;\n" +
		"  SET SQL_LOG_BIN=0, group_concat_max_len=100000;\n" +
		"  DROP DATABASE IF EXISTS app_tmp;\n" +
		"  CREATE DATABASE app_tmp;\n" +
		"  CREATE DATABASE other_tmp DEFAULT CHARACTER SET latin1;\n" +
		"  UPDATE t SET definer = CURRENT_USER WHERE definer = 'a'@'b';\n" +
		"  /* it's; /* a comment */\n" +
		"  /*!50000 SET @x = ';' */;\n" +
		"  -- don't\n" +
		"  # don't;\n" +
		"  status: LOOP\n" +
		"    SELECT 'it\\'s; $$', \"a;\", `b;`;\n" +
		"    LEAVE status;\n" +
		"  END LOOP;\n" +
		"END"
	runOutputCases(t, []outputCase{
		{
			name: "procedure",
			in:   "DELIMITER ;;\nCREATE DEFINER=`root`@`localhost` PROCEDURE `p`(IN a INT)\n    SQL SECURITY DEFINER\n    COMMENT 'SQL SECURITY DEFINER'\n" + body + " ;;\nDELIMITER ;\nSELECT 'it\\'s';\n",
			want: "DELIMITER ;;\nCREATE  PROCEDURE `p`(IN a INT)\n    SQL SECURITY INVOKER\n    COMMENT 'SQL SECURITY DEFINER'\n" + body + " ;;\nDELIMITER ;\nSELECT 'it\\'s';\n",
		},
		{
			name: "function_without_begin",
			in:   "DELIMITER $$\nCREATE DEFINER=`root`@`localhost` FUNCTION `f` (`definer` INT) RETURNS INT(11) DETERMINISTIC SQL SECURITY DEFINER RETURN x+1$$\nDELIMITER ;\n",
			want: "DELIMITER $$\nCREATE  FUNCTION `f` (`definer` INT) RETURNS INT(11) DETERMINISTIC SQL SECURITY INVOKER RETURN x+1$$\nDELIMITER ;\n",
		},
		{
			name: "function_if_not_exists",
			in:   "CREATE FUNCTION IF NOT EXISTS f (a INT) RETURNS INT SQL SECURITY DEFINER RETURN 1;",
			want: "CREATE FUNCTION IF NOT EXISTS f (a INT) RETURNS INT SQL SECURITY INVOKER RETURN 1;",
		},
		{
			name: "whole_procedure_in_one_version_comment",
			in:   "DELIMITER $$\n\n/*!50003 CREATE DEFINER=`root`@`localhost` PROCEDURE `p`()\n" + body + " */$$\n\nDELIMITER ;\n",
			want: "DELIMITER $$\n\n/*!50003 CREATE  PROCEDURE `p`()\n" + body + " */$$\n\nDELIMITER ;\n",
		},
		{
			name: "trigger",
			in:   "DELIMITER //\nCREATE TRIGGER tr BEFORE UPDATE ON t FOR EACH ROW\n" + body + "//\nDELIMITER ;\n",
		},
		{
			name: "event_with_one_statement",
			in:   "CREATE EVENT e ON SCHEDULE EVERY 1 DAY DO UPDATE t SET definer = CURRENT_USER WHERE i = 1;\nSELECT 1;\n",
		},
		{
			name: "alter_event",
			in:   "ALTER DEFINER = root@localhost EVENT e DO UPDATE t SET definer = CURRENT_USER WHERE i = 1;\n",
			want: "ALTER  EVENT e DO UPDATE t SET definer = CURRENT_USER WHERE i = 1;\n",
		},
		{
			name: "mariadb_oracle_mode",
			in: "/*!50003 SET sql_mode              = 'PIPES_AS_CONCAT,ANSI_QUOTES,ORACLE' */ ;\nDELIMITER ;;\nCREATE DEFINER=\"root\"@\"localhost\" PROCEDURE \"p\" AS\nBEGIN\n  LOOP\n    EXIT WHEN a > 1;\n  END LOOP;\n  exit;\nEND ;;\n" +
				"CREATE OR REPLACE PACKAGE BODY \"k\" SQL SECURITY DEFINER AS\n  FUNCTION f RETURN INT AS BEGIN RETURN 1; END;\n  status;\nEND ;;\nDELIMITER ;\n",
			want: "/*!50003 SET sql_mode              = 'PIPES_AS_CONCAT,ANSI_QUOTES,ORACLE' */ ;\nDELIMITER ;;\nCREATE  PROCEDURE \"p\" AS\nBEGIN\n  LOOP\n    EXIT WHEN a > 1;\n  END LOOP;\n  exit;\nEND ;;\n" +
				"CREATE OR REPLACE PACKAGE BODY \"k\" SQL SECURITY INVOKER AS\n  FUNCTION f RETURN INT AS BEGIN RETURN 1; END;\n  status;\nEND ;;\nDELIMITER ;\n",
		},
		{
			name: "definers_kept",
			in:   "DELIMITER ;;\nCREATE DEFINER=`root`@`localhost` PROCEDURE `p`() SQL SECURITY DEFINER\n" + body + ";;\n",
			opts: func(o *SanitizeOptions) { o.StripDefiner = false },
		},
		{
			name: "columns_called_definer",
			in:   "CREATE OR REPLACE TABLE t (definer int, CHECK (definer = 1));\nCREATE TABLE u (definer int, CHECK (definer = 1));\n",
		},
	})

	_, _, err := runSanitize(t, "DELIMITER ;;\nCREATE PROCEDURE p() BEGIN SELECT 1; \\! id\nEND;;\n", SanitizeOptions{})
	if sandbox.ExitCode(err) != sandbox.ExitRefusal {
		t.Errorf("a backslash command in a body must be refused, got %v", err)
	}
}

func TestSanitizeStream_ServerSettingsNextToOthers(t *testing.T) {
	runOutputCases(t, []outputCase{
		{
			name: "only_the_privileged_part_goes",
			in:   "SET SQL_LOG_BIN=0, group_concat_max_len=100000;\n/*!40101 SET @a=1, @@SESSION.SQL_LOG_BIN= 0 */;\n",
			want: "SET group_concat_max_len=100000;\n/*!40101 SET @a=1 */;\n",
		},
	})
}

const (
	mysqldumpHeader  = "-- MySQL dump 10.13  Distrib 8.4.13, for Linux (x86_64)\n--\n-- Host: localhost    Database: shop\n"
	dumpCompleted    = "-- Dump completed on 2026-12-27 12:00:00\n"
	sessionPreamble  = "SET SESSION foreign_key_checks=0; SET SESSION unique_checks=0; SET SESSION sql_mode='NO_AUTO_VALUE_ON_ZERO'; "
	sessionTrailer   = "SET SESSION unique_checks=1;\nSET SESSION foreign_key_checks=1;\n"
	mariadbDumpStart = "/*M!999999\\- enable the sandbox mode */ \n"
)

func wrapSession(o *SanitizeOptions) { o.WrapSessionPreamble = true }

func TestSanitizeStream_LastStatementWithoutDelimiter(t *testing.T) {
	pre := sessionPreamble + "\n\n\n"
	runOutputCases(t, []outputCase{
		{name: "table", in: mysqldumpHeader + "CREATE TABLE a (i int);\nCREATE TABLE b (i int)", want: pre + "CREATE TABLE a (i int);\nCREATE TABLE b (i int)\n;\n" + sessionTrailer, opts: wrapSession},
		{name: "line_comment_behind_it", in: mysqldumpHeader + "SELECT 1 -- one", want: pre + "SELECT 1 -- one\n;\n" + sessionTrailer, opts: wrapSession},
		{name: "procedure", in: mysqldumpHeader + "DELIMITER $$\nCREATE PROCEDURE p() BEGIN SELECT 1; END", want: pre + "DELIMITER $$\nCREATE PROCEDURE p() BEGIN SELECT 1; END\n$$\nDELIMITER ;\n" + sessionTrailer, opts: wrapSession},
		{name: "set", in: mysqldumpHeader + "SET @a = 1", want: pre + "SET @a = 1\n;\n" + sessionTrailer, opts: wrapSession},
		{name: "use", in: mysqldumpHeader + "USE shop", want: pre + "USE `app`;\n" + sessionTrailer, opts: wrapSession},
		{name: "comment_only", in: mysqldumpHeader + "SELECT 1;\n-- end", want: pre + "SELECT 1;\n\n" + sessionTrailer, opts: wrapSession},
		{name: "without_a_trailer_it_stays_as_it_is", in: "SELECT 1", opts: wrapSession},
	})
}

func TestSanitizeStream_SessionSettingsOnlyForDumps(t *testing.T) {
	runOutputCases(t, []outputCase{
		{name: "schema_file", in: "CREATE TABLE t (v varchar(3));\nINSERT INTO t VALUES ('abcdef');\n", opts: wrapSession},
		{name: "phpmyadmin", in: "-- phpMyAdmin SQL Dump\nSET SQL_MODE = \"NO_AUTO_VALUE_ON_ZERO\";\nSELECT 1;\n", want: "\nSET SQL_MODE = \"NO_AUTO_VALUE_ON_ZERO\";\nSELECT 1;\n", opts: wrapSession},
		{name: "mariadb_dump", in: mariadbDumpStart + "-- MariaDB dump 10.19\nSELECT 1;\n", want: sessionPreamble + " \n\nSELECT 1;\n\n" + sessionTrailer, opts: wrapSession},
		{name: "crlf", in: "-- MySQL dump 10.13\r\nSELECT 1;\r\n", want: sessionPreamble + "\nSELECT 1;\r\n\n" + sessionTrailer, opts: wrapSession},
		{name: "line_put_before_the_dump", in: "SET FOREIGN_KEY_CHECKS=0;\n-- MySQL dump 10.13\nSELECT 1;\n", want: sessionPreamble + "SET FOREIGN_KEY_CHECKS=0;\n\nSELECT 1;\n\n" + sessionTrailer, opts: wrapSession},
		{name: "delimiter_in_the_first_line", in: "DELIMITER ;;\n-- MySQL dump 10.13\nSELECT 1;;\n", want: sessionPreamble + "\nDELIMITER ;;\n\nSELECT 1;;\n\nDELIMITER ;\n" + sessionTrailer, opts: wrapSession},
		{
			name: "server_sql_mode_of_the_sandbox",
			in:   "INSERT INTO t VALUES ('C:\\');\nSET @m = @@sql_mode; SET sql_mode=''; SELECT 'it\\'s'; SET sql_mode=@m; SELECT 'D:\\'; SET sql_mode='', sql_mode=DEFAULT; SELECT 'E:\\'; SET sql_mode='', sql_mode=@@GLOBAL.sql_mode; SELECT 'F:\\';\n",
			opts: func(o *SanitizeOptions) { o.WrapSessionPreamble = true; o.SQLMode = "NO_BACKSLASH_ESCAPES" },
		},
	})
}

func TestSanitizeStream_KeepsLineNumbers(t *testing.T) {
	in := mariadbDumpStart + "-- MariaDB dump 10.19\n" +
		"SET @@GLOBAL.GTID_PURGED=/*!80000 '+'*/ 'aaaa:1-5,\nbbbb:1-7';\n" +
		"CREATE DATABASE `shop`\n  DEFAULT CHARACTER SET utf8mb4;\nUSE `shop`;\n" +
		"DELIMITER ;;\nCREATE DEFINER=`a`@`b`\nPROCEDURE p() SELECT 1 ;;\nDELIMITER ;\n" +
		"BROKEN;\n"
	// Without a CREATE DATABASE dbbox adds statements of its own.
	tables := "-- two\n\nCREATE TABLE a (\n i int\n) CHARSET=latin1;\nCREATE TABLE b (i int);\n/* a\n b */\nBROKEN;\n"
	line := func(s string) int { return strings.Count(s[:strings.Index(s, "BROKEN")], "\n") + 1 }
	for _, in := range []string{in, tables} {
		out, _, err := runSanitize(t, in, DefaultSanitizeOptions("app"))
		if err != nil {
			t.Fatal(err)
		}
		if line(out) != line(in) {
			t.Fatalf("BROKEN is in line %d of the dump and in line %d for the client:\n%s", line(in), line(out), out)
		}
	}
}

func TestSanitizeStream_Warnings(t *testing.T) {
	const (
		empty  = "contains no SQL"
		cutOff = "cut off"
	)
	for _, tc := range []struct{ name, in, want string }{
		{"empty", "", empty},
		{"only_comments", "-- nothing\n\n/* here */\n", empty},
		{"complete", mysqldumpHeader + "CREATE TABLE t (i int);\n" + dumpCompleted, ""},
		{"complete_without_date", mysqldumpHeader + "CREATE TABLE t (i int);\n-- Dump completed\n", ""},
		{"cut_off", mysqldumpHeader + "CREATE TABLE t (i int);\n", cutOff},
		{"second_dump_cut_off", mysqldumpHeader + "SELECT 1;\n" + dumpCompleted + mysqldumpHeader + "SELECT 1;\n", cutOff},
		{"text_that_looks_like_the_end", mysqldumpHeader + "INSERT INTO t VALUES ('\n" + dumpCompleted + "');\n", cutOff},
		{"hand_written", "CREATE TABLE t (i int);\n", ""},
		{"one_statement_without_delimiter", "CREATE TABLE t (i int)", ""},
	} {
		_, stats, err := runSanitize(t, tc.in, DefaultSanitizeOptions("app"))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if tc.want == "" && len(stats.Warnings) != 0 || tc.want != "" && (len(stats.Warnings) != 1 || !strings.Contains(stats.Warnings[0], tc.want)) {
			t.Errorf("%s: warnings %q, want %q", tc.name, stats.Warnings, tc.want)
		}
	}
}

func TestSanitizeStream_SourceDatabase(t *testing.T) {
	for in, want := range map[string]string{
		mysqldumpHeader + "SELECT 1;\n":                               "shop",
		"-- MySQL dump 10.13\n-- Host: h    Database: \nUSE `my-db`;": "my-db",
		"CREATE DATABASE Shop;\nUSE shop;\n":                          "Shop",
		"SELECT 1;\n":                                                 "",
	} {
		_, stats, err := runSanitize(t, in, DefaultSanitizeOptions("app"))
		if err != nil || stats.SourceDB != want {
			t.Errorf("%q: SourceDB = %q, want %q (err %v)", in, stats.SourceDB, want, err)
		}
	}
}

func TestSanitizeStream_UseWithoutSemicolon(t *testing.T) {
	runOutputCases(t, []outputCase{
		{name: "end_of_line", in: "USE shop\nCREATE TABLE a (i int);\n", want: "USE `app`;\nCREATE TABLE a (i int);\n"},
		{name: "crlf", in: "use `shop`\r\nCREATE TABLE a (i int);\r\n", want: "USE `app`;\nCREATE TABLE a (i int);\r\n"},
		{name: "comment_behind_it", in: "USE shop -- main\nCREATE TABLE a (i int);\n", want: "USE `app`;\nCREATE TABLE a (i int);\n"},
		{name: "name_on_the_next_line", in: "USE\nshop;\nSELECT 1;\n", want: "\nUSE `app`;\nSELECT 1;\n"},
	})
	_, _, err := runSanitize(t, "USE my-shop;\nUSE my-other;\n", SanitizeOptions{TargetDB: "app"})
	if sandbox.ExitCode(err) != sandbox.ExitUsage {
		t.Errorf("two databases with a dash in the name: want exit 2, got %v", err)
	}
}

func TestSanitizeStream_DashLinesOfMariaDB(t *testing.T) {
	runOutputCases(t, []outputCase{{
		name: "comment_at_the_start_of_a_statement",
		in:   "--------------\n-- Table t\n--------------\nUSE shop;\n--don't touch\nINSERT INTO t VALUES ('it\\'s');\n",
		want: "\n\n\nUSE `app`;\n\nINSERT INTO t VALUES ('it\\'s');\n",
		opts: func(o *SanitizeOptions) { o.EngineFamily = "mariadb" },
	}})
}

func TestSanitizeStream_ServerStatementsAreLeftOut(t *testing.T) {
	runOutputCases(t, []outputCase{
		{
			name: "replication_and_settings",
			in: "CHANGE MASTER TO MASTER_LOG_FILE='bin.1', MASTER_LOG_POS=4;\nCHANGE REPLICATION SOURCE TO SOURCE_LOG_FILE='bin.1';\nSTOP SLAVE;\nSTART REPLICA;\n" +
				"/*! FLUSH PRIVILEGES */;\nSET GLOBAL gtid_slave_pos='0-1-2';\n/*!40101 SET @@GLOBAL.max_connections=1 */;\nSET PERSIST x=1;\nSET PASSWORD = 'x';\n" +
				"SET GLOBAL a=1, @b=2;\nSTART TRANSACTION;\nSET @@SESSION.sql_notes=0;\nCOMMIT;\n",
			want: strings.Repeat("\n", 9) + "SET @b=2;\nSTART TRANSACTION;\nSET @@SESSION.sql_notes=0;\nCOMMIT;\n",
		},
		{
			name: "system_database_of_all_databases",
			in: "CREATE DATABASE /*!32312 IF NOT EXISTS*/ `mysql` /*!40100 DEFAULT CHARACTER SET latin1 */;\nUSE `mysql`;\n-- a table\nDROP TABLE IF EXISTS `user`;\n" +
				"/*!40101 SET @saved_cs_client     = @@character_set_client */;\nCREATE TABLE `user` (`a` enum('x;','y'))\n/*!50100 COMMENT='it''s' */;\n/*!40000 ALTER TABLE `user` DISABLE KEYS */;\n" +
				"INSERT INTO `user` VALUES ('root;\n');\nDELIMITER ;;\nCREATE DEFINER=`root`@`localhost` PROCEDURE `AddGeometryColumn`(a int) begin set @a=1; drop database x; end ;;\n" +
				"/*!50003 CREATE*/ /*!50017 DEFINER /*!50017 = `r`@`h` */ */ /*!50003 TRIGGER t BEFORE INSERT ON u FOR EACH ROW BEGIN SET @a=1; END */;;\nDELIMITER ;\n" +
				"CREATE OR REPLACE VIEW v AS SELECT 1;\nCREATE DATABASE `shop`;\nUSE `shop`;\nCREATE TABLE t (i int);\n",
			want: "\n\n\n\n/*!40101 SET @saved_cs_client     = @@character_set_client */;\n\n\n\n\n\nDELIMITER ;;\n\n\nDELIMITER ;\n\n\nUSE `app`;\nCREATE TABLE t (i int);\n",
		},
	})

	_, stats, err := runSanitize(t, "SET GLOBAL a=1;\nFLUSH PRIVILEGES;\nSET SQL_LOG_BIN=0;\nUSE mysql;\nSELECT 1;\nUSE shop;\nSELECT 1;\n", SanitizeOptions{TargetDB: "app", StripGTIDPurged: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(stats.Warnings, "\n"); len(stats.Warnings) != 2 || !strings.Contains(got, "FLUSH: 2") || !strings.Contains(got, "database mysql") {
		t.Errorf("warnings %q", stats.Warnings)
	}
}

func TestSanitizeStream_ModeThatMySQL8DoesNotKnow(t *testing.T) {
	const in = "/*!50003 SET sql_mode              = 'STRICT_TRANS_TABLES,NO_AUTO_CREATE_USER,NO_ENGINE_SUBSTITUTION' */ ;\n" +
		"SET @OLDTMP_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_CREATE_USER,ANSI_QUOTES';\nSELECT \"a\\\";\nSET sql_mode='ANSI,NO_AUTO_CREATE_USER';\nSELECT 'NO_AUTO_CREATE_USER';\n"
	runOutputCases(t, []outputCase{
		{
			name: "mysql",
			in:   in,
			want: "/*!50003 SET sql_mode              = 'STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION' */ ;\n" +
				"SET @OLDTMP_SQL_MODE=@@SQL_MODE, SQL_MODE='ANSI_QUOTES';\nSELECT \"a\\\";\nSET sql_mode='ANSI';\nSELECT 'NO_AUTO_CREATE_USER';\n",
			opts: func(o *SanitizeOptions) { o.EngineFamily = "mysql" },
		},
		{name: "mariadb", in: in, opts: func(o *SanitizeOptions) { o.EngineFamily = "mariadb" }},
	})
}

// The clients take the first // they find, also half of it from a */.
func TestSanitizeStream_SlashDelimiterBehindASlash(t *testing.T) {
	runOutputCases(t, []outputCase{
		{
			name: "version_comment",
			in:   "DELIMITER //\n/*!50003 CREATE TRIGGER t BEFORE INSERT ON a FOR EACH ROW BEGIN SELECT 1; /* x */ SELECT 2; END *///\nSELECT 1//\n",
			want: "DELIMITER //\n/*!50003 CREATE TRIGGER t BEFORE INSERT ON a FOR EACH ROW BEGIN SELECT 1; \n/* x */ SELECT 2; END */ //\nSELECT 1//\n",
		},
		{
			name: "plain_comment",
			in:   "DELIMITER //\nSELECT 1 /* x *///\nDELIMITER $$\nSELECT 1 /* x */$$\n",
			want: "DELIMITER //\nSELECT 1 /* x */ //\nDELIMITER $$\nSELECT 1 /* x */$$\n",
		},
	})
}

func TestSanitizeStream_RawCarriageReturn(t *testing.T) {
	const in = "INSERT INTO `a\r\nb` VALUES\r\n ('one\r\ntwo\\\r\n', \"x\ry\");\r\n" +
		"CREATE PROCEDURE p() SELECT 'a\r\nb';\r\nSET sql_mode='NO_BACKSLASH_ESCAPES';\r\nSELECT 'c\r\nd';\r\n"
	runOutputCases(t, []outputCase{
		{
			name: "escaped",
			in:   in,
			want: "INSERT INTO `a\r\nb` VALUES\r\n ('one\\r\ntwo\\\r\n', \"x\\ry\");\r\n" +
				"CREATE PROCEDURE p() SELECT 'a\r\nb';\r\nSET sql_mode='NO_BACKSLASH_ESCAPES';\r\nSELECT 'c\r\nd';\r\n",
			opts: func(o *SanitizeOptions) { o.EscapeRawCR = true },
		},
		{name: "kept", in: in},
	})
}

// peakWriter compares what it gets with want and remembers the largest heap.
type peakWriter struct {
	want io.Reader
	peak uint64
	bad  bool
}

func (p *peakWriter) Write(b []byte) (int, error) {
	want := make([]byte, len(b))
	if _, err := io.ReadFull(p.want, want); err != nil || !bytes.Equal(b, want) {
		p.bad = true
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	p.peak = max(p.peak, m.HeapAlloc)
	return len(b), nil
}

func TestSanitizeStream_LongHexLiteralNeedsLittleMemory(t *testing.T) {
	const size = 32 << 20
	dump := func() io.Reader {
		return io.MultiReader(strings.NewReader("INSERT INTO t VALUES (1,0x"), io.LimitReader(hexDigits{}, size), strings.NewReader(");\n"))
	}
	out := &peakWriter{want: dump()}
	stats, err := SanitizeStream(context.Background(), dump(), out, SanitizeOptions{TargetDB: "app"})
	if err != nil || out.bad || stats.BytesOut != stats.BytesIn {
		t.Errorf("the literal changed: %d bytes in, %d out, %v", stats.BytesIn, stats.BytesOut, err)
	}
	if out.peak > size {
		t.Errorf("%d MB of memory for a literal of %d MB", out.peak>>20, size>>20)
	}
}

type hexDigits struct{}

func (hexDigits) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'A'
	}
	return len(p), nil
}
