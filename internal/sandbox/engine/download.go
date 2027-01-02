package engine

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"time"

	"github.com/ProdMask/dbbox/internal/sandbox"
)

const maxDownloadTries = 3

var (
	// There is no limit for the whole download: a slow line may take hours.
	downloadIdleLimit  = 60 * time.Second
	downloadRetryWait  = 2 * time.Second
	percentageInterval = 3 * time.Second

	errNoData = errors.New("no data")
)

const (
	otherSourcesHint = "use DBBOX_MIRROR_URL or an installed server with --engine-dir <path>"
	otherDiskHint    = "free some space, or set DBBOX_CACHE to a folder on another disk"
)

// downloadError is a failed try. With again set, another try can help.
type downloadError struct {
	summary string
	hint    string
	again   bool
	moved   bool // the server does not have the file (any more)
	cause   error
}

func (e *downloadError) Error() string {
	if e.cause != nil {
		return fmt.Sprintf("%s: %v", e.summary, e.cause)
	}
	return e.summary
}

func (e *downloadError) Unwrap() error { return e.cause }

// downloadResumable loads rawURL into partPath and continues what an earlier
// try or an earlier run has left there.
// otherURLs are for a file that is no longer at rawURL.
func (m *Manager) downloadResumable(ctx context.Context, rawURL, partPath string, expectedSize int64, otherURLs ...string) error {
	resume := true
	for try := 1; ; {
		restart, err := m.downloadResumableAttempt(ctx, rawURL, partPath, expectedSize, resume)
		resume = !restart
		if restart {
			continue
		}
		if err == nil {
			return nil
		}
		var de *downloadError
		if !errors.As(err, &de) {
			return err
		}
		if ctx.Err() == nil && de.moved && len(otherURLs) > 0 {
			m.notef("%v; looking for it at %s", de, hostOf(otherURLs[0]))
			rawURL, otherURLs = otherURLs[0], otherURLs[1:]
			continue
		}
		if ctx.Err() == nil && de.again && try < maxDownloadTries {
			try++
			m.notef("%v; trying again (%d of %d)", de, try, maxDownloadTries)
			select {
			case <-time.After(downloadRetryWait):
				continue
			case <-ctx.Done():
			}
		}
		resumeHint := "run the command again"
		if done := fileSize(partPath); done > 0 {
			resumeHint += ", the download continues at " + sizeProgress(done, expectedSize)
			de.hint = resumeHint + "; or " + de.hint
		}
		if ctx.Err() != nil {
			return sandbox.NewExitErrorWithHint(sandbox.ExitRuntime, "download stopped", resumeHint, ctx.Err())
		}
		return sandbox.NewExitErrorWithHint(sandbox.ExitRuntime, de.summary, de.hint, de.cause)
	}
}

func fileSize(path string) int64 {
	if fi, err := os.Stat(path); err == nil && fi.Mode().IsRegular() {
		return fi.Size()
	}
	return 0
}

// downloadResumableAttempt makes one request. restart means that the server did
// not continue where asked to; the caller then calls again without allowResume.
func (m *Manager) downloadResumableAttempt(
	parent context.Context,
	rawURL, partPath string,
	expectedSize int64,
	allowResume bool,
) (restart bool, err error) {
	existingSize := fileSize(partPath)
	if !allowResume || (expectedSize > 0 && existingSize > expectedSize) || existingSize > maxDownloadBytes {
		// Oversized, corrupt or rejected partial file: start from offset 0.
		_ = sandbox.RemoveWithRetry(partPath)
		existingSize = 0
	}
	if expectedSize > 0 && existingSize == expectedSize {
		return false, nil
	}

	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	idle := time.AfterFunc(downloadIdleLimit, func() { cancel(errNoData) })
	defer idle.Stop()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return false, &downloadError{summary: fmt.Sprintf("build download request for %q", displayURL(rawURL)), hint: otherSourcesHint, cause: withoutURL(err)}
	}
	// Disable transparent content-encoding decoding so archive bytes match pinned SHA-256.
	req.Header.Set("Accept-Encoding", "identity")
	if existingSize > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", existingSize))
	}
	host := req.URL.Host

	connectionError := func(summary string, err error) *downloadError {
		if context.Cause(ctx) == errNoData {
			summary, err = fmt.Sprintf("no data from %s for %s", host, downloadIdleLimit), nil
		}
		var badCertificate *tls.CertificateVerificationError
		return &downloadError{
			summary: summary,
			hint:    "check the network and proxy settings, or " + otherSourcesHint,
			again:   !errors.As(err, &badCertificate),
			cause:   err,
		}
	}

	resp, err := m.httpClient().Do(req)
	if err != nil {
		return false, connectionError("cannot reach "+host, withoutURL(err))
	}
	defer func() { _ = resp.Body.Close() }()

	flags := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
	switch resp.StatusCode {
	case http.StatusOK:
		existingSize = 0
	case http.StatusRequestedRangeNotSatisfiable:
		if total, ok := parseContentRange416(resp.Header.Get("Content-Range")); ok && total > 0 && existingSize == total {
			return false, nil
		}
		_ = sandbox.RemoveWithRetry(partPath)
		if allowResume {
			return true, nil
		}
		return false, statusError(resp.StatusCode, req.URL)
	case http.StatusPartialContent:
		start, end, total, hasTotal, ok := parseContentRange206(resp.Header.Get("Content-Range"))
		if existingSize == 0 || !ok || start != existingSize || end < start || (hasTotal && (end >= total || total > maxDownloadBytes)) {
			_ = sandbox.RemoveWithRetry(partPath)
			if allowResume && existingSize > 0 {
				return true, nil
			}
			return false, &downloadError{
				summary: fmt.Sprintf("%s sent the wrong part of the file (HTTP 206, Content-Range %q)", host, resp.Header.Get("Content-Range")),
				hint:    otherSourcesHint,
			}
		}
		flags = os.O_WRONLY | os.O_APPEND
	default:
		return false, statusError(resp.StatusCode, req.URL)
	}

	f, err := os.OpenFile(partPath, flags, 0o644)
	if err != nil {
		return false, &downloadError{summary: fmt.Sprintf("open download file %q", partPath), hint: otherDiskHint, cause: err}
	}
	body := &downloadReader{r: resp.Body, idle: idle, line: m.newProgressLine(), done: existingSize, total: expectedSize}
	n, copyErr := io.Copy(f, &io.LimitedReader{R: body, N: maxDownloadBytes - existingSize + 1})
	body.line.end()
	if copyErr == nil {
		copyErr = f.Sync()
	}
	if err := f.Close(); copyErr == nil {
		copyErr = err
	}
	switch {
	case body.err != nil:
		return false, connectionError("lost the connection to "+host, body.err)
	case copyErr != nil:
		return false, &downloadError{summary: fmt.Sprintf("save the download to %q", partPath), hint: otherDiskHint, cause: copyErr}
	case existingSize+n > maxDownloadBytes:
		_ = sandbox.RemoveWithRetry(partPath)
		return false, &downloadError{summary: fmt.Sprintf("download %q exceeded maximum allowed size (%d bytes)", displayURL(rawURL), maxDownloadBytes)}
	}
	return false, nil
}

func statusError(status int, u *url.URL) *downloadError {
	e := &downloadError{
		summary: fmt.Sprintf("%s answered with HTTP %d for %s", u.Host, status, path.Base(u.Path)),
		hint:    otherSourcesHint,
	}
	switch {
	case status == http.StatusNotFound || status == http.StatusGone:
		e.moved = true
		e.summary = fmt.Sprintf("%s does not have %s (HTTP %d)", u.Host, path.Base(u.Path), status)
		e.hint = "the file may have moved: update this program, or " + otherSourcesHint
	case status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusProxyAuthRequired:
		e.hint = "check the user and password of the mirror (DBBOX_MIRROR_URL) or proxy"
	case status >= 500 || status == http.StatusTooManyRequests || status == http.StatusRequestTimeout:
		e.again = true
		e.hint = "try again later, or " + otherSourcesHint
	}
	return e
}

// downloadReader restarts the idle timer with every piece of data, keeps the
// read error apart from write errors, and shows the progress.
type downloadReader struct {
	r           io.Reader
	idle        *time.Timer
	line        *progressLine
	done, total int64
	err         error
}

func (d *downloadReader) Read(p []byte) (int, error) {
	n, err := d.r.Read(p)
	if n > 0 {
		d.idle.Reset(downloadIdleLimit)
		d.done += int64(n)
		d.line.show(d.done, d.total)
	}
	if err != nil && err != io.EOF {
		d.err = err
	}
	return n, err
}
