package engine

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDownloadErrors_NeverShowCredentials(t *testing.T) {
	quickRetries(t, 10*time.Second)
	const secret = "S3cretToken"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/redirect/"):
			http.Redirect(w, r, "http://127.0.0.1:1/x?sig="+secret, http.StatusFound)
		case strings.HasPrefix(r.URL.Path, "/206/"):
			w.WriteHeader(http.StatusPartialContent)
		case strings.HasPrefix(r.URL.Path, "/416/"):
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	for name, mirror := range map[string]string{
		"password":      "http://ci:" + secret + "@" + host + "/401",
		"token as user": "http://" + secret + "@" + host + "/401",
		"redirect":      "http://ci:" + secret + "@" + host + "/redirect",
		"206":           "http://ci:" + secret + "@" + host + "/206",
		"416":           "http://ci:" + secret + "@" + host + "/416",
		"host down":     "http://ci:" + secret + "@127.0.0.1:1/x",
		"wrong scheme":  "ftp://ci:" + secret + "@" + host + "/x",
		"not a URL":     "http://ci:" + secret + " @" + host + "/x",
		"bad port":      "http://ci@host:" + secret + "/x",
		"no scheme":     secret + "@mirror.example/x",
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			m := newMockManager(t, []byte("x"), nil)
			m.MirrorURL, m.Progress = mirror, &out
			_, err := m.Resolve(context.Background(), mysql84, "")
			if err == nil {
				t.Fatal("expected an error")
			}
			if strings.Contains(err.Error()+out.String(), secret) {
				t.Fatalf("secret in message: %v\n%s", err, out.String())
			}
		})
	}
}
