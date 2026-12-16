package httpapi

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type releaseTransport func(*http.Request) (*http.Response, error)

func (rt releaseTransport) RoundTrip(r *http.Request) (*http.Response, error) { return rt(r) }
func testArchive(t *testing.T, prefix, extra string, windows bool) []byte {
	t.Helper()
	var raw bytes.Buffer
	entries := map[string]string{"VERSION": "v2.22\n"}
	if extra != "" {
		entries[extra] = "bad"
	}
	if windows {
		entries["dnsmgr.exe"] = "replacement"
		z := zip.NewWriter(&raw)
		for name, value := range entries {
			out, e := z.Create(prefix + "/" + name)
			if e != nil {
				t.Fatal(e)
			}
			io.WriteString(out, value)
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
	} else {
		entries["dnsmgr"] = "replacement"
		gz := gzip.NewWriter(&raw)
		tw := tar.NewWriter(gz)
		for name, value := range entries {
			if err := tw.WriteHeader(&tar.Header{Name: prefix + "/" + name, Mode: 0755, Size: int64(len(value))}); err != nil {
				t.Fatal(err)
			}
			io.WriteString(tw, value)
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return raw.Bytes()
}
func TestUpdateIntegrityAndInstall(t *testing.T) {
	a := testAPI(t)
	a.Version = "2.21"
	_, session, csrf := testUser(t, a, "admin")
	_, restricted, _ := testUser(t, a, "restricted")
	endpoint := "/api/v1/system/update"
	if w := requestAPI(a, "GET", endpoint, restricted, "", nil); w.Code != 403 {
		t.Fatal(w.Code)
	}
	target := filepath.Join(t.TempDir(), "dnsmgr")
	if err := os.WriteFile(target, []byte("original"), 0755); err != nil {
		t.Fatal(err)
	}
	a.updater.executable = target
	prefix := "dnsmgr_2.22_" + runtime.GOOS + "_" + runtime.GOARCH
	name := prefix + ".tar.gz"
	if runtime.GOOS == "windows" {
		name = prefix + ".zip"
	}
	archive := testArchive(t, prefix, "", runtime.GOOS == "windows")
	sum := sha256.Sum256(nil)
	a.updater.client.Transport = releaseTransport(func(r *http.Request) (*http.Response, error) {
		var data []byte
		switch filepath.Base(r.URL.Path) {
		case "latest":
			data = []byte(fmt.Sprintf(`{"tag_name":"v2.22","assets":[{"name":%q},{"name":"checksums.txt"}]}`, name))
		case "checksums.txt":
			data = fmt.Appendf(nil, "%x  %s\n", sum, name)
		case name:
			data = archive
		default:
			t.Fatal("unexpected URL", r.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data)), Header: http.Header{}}, nil
	})
	if w := requestAPI(a, "GET", endpoint, session, csrf, nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"available":true`) {
		t.Fatal(w.Body.String())
	}
	install := func(expected int) {
		w := requestAPI(a, "POST", endpoint, session, csrf, map[string]string{"version": "2.22"})
		if w.Code != expected {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	install(502)
	check := func(path, want string) {
		data, err := os.ReadFile(path)
		if err != nil || string(data) != want {
			t.Fatal(path, err)
		}
	}
	check(target, "original")
	sum = sha256.Sum256(archive)
	install(200)
	check(target, "replacement")
	check(target+".previous", "original")
	install(409)
}
func TestReleaseArchivePaths(t *testing.T) {
	for _, windows := range []bool{true, false} {
		status := releaseStatus{Package: "bundle.tar.gz", Latest: "2.22"}
		if windows {
			status.Package = "bundle.zip"
		}
		for _, extra := range []string{"", "../file", "nested/file", "..\\file"} {
			var dest bytes.Buffer
			err := unpackRelease(testArchive(t, "bundle", extra, windows), status, &dest)
			if extra == "" && (err != nil || dest.String() != "replacement") {
				t.Fatal(err)
			}
			if extra != "" && err == nil {
				t.Fatal(extra)
			}
		}
	}
}
