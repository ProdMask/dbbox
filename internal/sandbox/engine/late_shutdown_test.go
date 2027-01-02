package engine

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"testing"
	"time"
)

// slowServer takes longer for one of its answers than anybody waits.
type slowServer struct {
	mockSQLConnector
	slow string // "connect" or a statement
}

func (s *slowServer) Connect(ctx context.Context) (driver.Conn, error) {
	if s.slow == "connect" {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return &slowConn{mockSQLConn{c: &s.mockSQLConnector}, s}, nil
}

type slowConn struct {
	mockSQLConn
	s *slowServer
}

func (c *slowConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if query == c.s.slow {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return c.mockSQLConn.ExecContext(ctx, query, args)
}

// A busy server gets SHUTDOWN and answers late. It shuts down all the same, so nobody
// must say that it was not asked.
func TestLateAnswerToShutdown(t *testing.T) {
	for _, tc := range []struct {
		slow  string
		fast  bool
		asked bool
	}{
		{"SHUTDOWN", true, true},
		{"SHUTDOWN", false, true},
		{"connect", true, false},
		{"SET GLOBAL innodb_fast_shutdown = 0", false, false},
	} {
		for _, end := range []error{context.DeadlineExceeded, context.Canceled} {
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			if end == context.Canceled {
				ctx, cancel = context.WithCancel(context.Background())
				time.AfterFunc(200*time.Millisecond, cancel)
			}
			db := sql.OpenDB(&slowServer{slow: tc.slow})
			err := quiesceAndShutdownCommon(ctx, db, tc.fast)
			_ = db.Close()
			cancel()
			if (err == nil) != tc.asked || (err != nil && !errors.Is(err, end)) {
				t.Errorf("slow %s, %v: %v, want it to count as asked: %t", tc.slow, end, err, tc.asked)
			}
		}
	}
}
