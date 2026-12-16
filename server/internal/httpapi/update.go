package httpapi

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/semver"
)

const releaseRepo = "Rfym21/DnsManager"
const archiveLimit = 192 << 20

var errInvalidPackage = errors.New("更新包格式、路径或校验值不正确")

type releaseUpdater struct {
	client     *http.Client
	executable string
	mu         sync.Mutex
	installed  string
}
type releaseStatus struct {
	Current   string `json:"current"`
	Latest    string `json:"latest"`
	Available bool   `json:"available"`
	Restart   bool   `json:"restart_required"`
	Platform  string `json:"platform"`
	Notes     string `json:"notes"`
	Package   string `json:"package"`
}

func newReleaseUpdater() *releaseUpdater {
	file, _ := os.Executable()
	return &releaseUpdater{executable: file, client: &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 5 || req.URL.Scheme != "https" || !strings.HasSuffix(req.URL.Hostname(), ".githubusercontent.com") {
			return errors.New("更新源重定向无效")
		}
		return nil
	}}}
}
func (u *releaseUpdater) get(ctx context.Context, endpoint string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, errors.New("无法连接 GitHub 发布服务")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("无法获取发布文件（HTTP %d）", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, errInvalidPackage
	}
	return raw, nil
}
func normalizedVersion(value string) string {
	core, pre, hasPre := strings.Cut(strings.TrimPrefix(value, "v"), "-")
	if strings.Count(core, ".") == 1 {
		core += ".0"
	}
	if hasPre {
		core += "-" + pre
	}
	return "v" + core
}
func (u *releaseUpdater) check(ctx context.Context, version string) (releaseStatus, error) {
	status := releaseStatus{Current: version, Platform: runtime.GOOS + "/" + runtime.GOARCH}
	if u.installed != "" {
		status.Latest = u.installed
		status.Restart = true
		return status, nil
	}
	raw, err := u.get(ctx, "https://api.github.com/repos/"+releaseRepo+"/releases/latest", 2<<20)
	if err != nil {
		return status, err
	}
	var release struct {
		Tag    string `json:"tag_name"`
		Notes  string `json:"body"`
		Assets []struct {
			Name string `json:"name"`
		} `json:"assets"`
	}
	if json.Unmarshal(raw, &release) != nil || !semver.IsValid(release.Tag) || strings.ContainsAny(release.Tag, "-+") {
		return status, errors.New("发布版本无效")
	}
	status.Latest = strings.TrimPrefix(release.Tag, "v")
	status.Notes = release.Notes
	status.Available = semver.IsValid(normalizedVersion(version)) && semver.Compare(normalizedVersion(version), release.Tag) < 0
	ext := ".tar.gz"
	if runtime.GOOS == "windows" {
		ext = ".zip"
	}
	status.Package = "dnsmgr_" + status.Latest + "_" + runtime.GOOS + "_" + runtime.GOARCH + ext
	havePackage, haveSums := false, false
	for _, asset := range release.Assets {
		havePackage = havePackage || asset.Name == status.Package
		haveSums = haveSums || asset.Name == "checksums.txt"
	}
	if status.Available && (!havePackage || !haveSums) {
		return status, errors.New("缺少当前平台更新包或校验文件")
	}
	return status, nil
}
func (a *API) checkUpdate(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	u := a.updater
	if !u.mu.TryLock() {
		a.fail(w, r, 409, "busy", "更新正在进行")
		return
	}
	defer u.mu.Unlock()
	status, err := u.check(r.Context(), a.Version)
	if err != nil {
		a.fail(w, r, 502, "update_check_failed", err.Error())
		return
	}
	send(w, 200, status)
}
func (a *API) installUpdate(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	var request struct {
		Version string `json:"version"`
	}
	if !a.decode(w, r, &request) {
		return
	}
	u := a.updater
	if !u.mu.TryLock() {
		a.fail(w, r, 409, "busy", "更新正在进行")
		return
	}
	defer u.mu.Unlock()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(5 * time.Minute))
	status, err := u.check(r.Context(), a.Version)
	if err != nil {
		a.fail(w, r, 502, "update_check_failed", err.Error())
		return
	}
	if !status.Available || request.Version != status.Latest {
		a.fail(w, r, 409, "version_changed", "请重新检查可用版本")
		return
	}
	if err = u.install(r.Context(), status); err != nil {
		a.fail(w, r, 502, "update_failed", err.Error())
		return
	}
	u.installed = status.Latest
	status.Restart = true
	status.Available = false
	send(w, 200, status)
}
func (u *releaseUpdater) install(ctx context.Context, status releaseStatus) error {
	base := "https://github.com/" + releaseRepo + "/releases/download/v" + status.Latest + "/"
	sums, err := u.get(ctx, base+"checksums.txt", 1<<20)
	if err != nil {
		return err
	}
	digest := ""
	for _, line := range strings.Split(string(sums), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == status.Package {
			if digest != "" {
				return errInvalidPackage
			}
			digest = fields[0]
		}
	}
	if len(digest) != 64 {
		return errInvalidPackage
	}
	raw, err := u.get(ctx, base+status.Package, archiveLimit)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	if !strings.EqualFold(digest, hex.EncodeToString(sum[:])) {
		return errInvalidPackage
	}
	file, err := os.CreateTemp(filepath.Dir(u.executable), ".dnsmgr-install-*")
	if err != nil {
		return errors.New("程序目录无法写入，请检查安装权限或使用容器镜像升级")
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err = unpackRelease(raw, status, file); err != nil {
		return err
	}
	if file.Chmod(0755) != nil || file.Sync() != nil || file.Close() != nil {
		return errors.New("写入更新文件失败")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	backup := u.executable + ".previous"
	if err = os.Link(u.executable, file.Name()+".old"); err != nil {
		return errors.New("无法备份当前版本")
	}
	defer os.Remove(file.Name() + ".old")
	if err = os.Rename(file.Name()+".old", backup); err != nil {
		return errors.New("无法保留上一版本")
	}
	if err = os.Rename(file.Name(), u.executable); err != nil {
		return errors.New("无法替换程序文件，请检查文件权限及占用状态")
	}
	return nil
}

// Extract only the executable into a private staging file. Archive names are never filesystem paths.
func unpackRelease(raw []byte, status releaseStatus, dest io.Writer) error {
	prefix := strings.TrimSuffix(strings.TrimSuffix(status.Package, ".tar.gz"), ".zip") + "/"
	binary := "dnsmgr"
	if strings.HasSuffix(status.Package, ".zip") {
		binary += ".exe"
	}
	seen := map[string]bool{}
	var total int64
	visit := func(name string, mode os.FileMode, size int64, reader io.Reader) error {
		if mode.IsDir() && name == prefix {
			return nil
		}
		file, ok := strings.CutPrefix(name, prefix)
		if !ok || !mode.IsRegular() || file == "" || file == "." || file == ".." || strings.ContainsAny(file, "/\\:") || seen[file] || size < 0 || size > archiveLimit-total || len(seen) >= 32 {
			return errInvalidPackage
		}
		seen[file] = true
		total += size
		switch file {
		case binary:
			if size == 0 {
				return errInvalidPackage
			}
			n, err := io.Copy(dest, io.LimitReader(reader, size+1))
			if err != nil || n != size {
				return errInvalidPackage
			}
		case "VERSION":
			version, err := io.ReadAll(io.LimitReader(reader, 256))
			if err != nil || size > 128 || strings.TrimPrefix(strings.TrimSpace(string(version)), "v") != status.Latest {
				return errInvalidPackage
			}
		}
		return nil
	}
	if binary == "dnsmgr.exe" {
		archive, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			return errInvalidPackage
		}
		for _, file := range archive.File {
			reader, err := file.Open()
			if err != nil {
				return errInvalidPackage
			}
			err = visit(file.Name, file.Mode(), int64(file.UncompressedSize64), reader)
			reader.Close()
			if err != nil {
				return err
			}
		}
	} else {
		compressed, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return errInvalidPackage
		}
		defer compressed.Close()
		archive := tar.NewReader(io.LimitReader(compressed, archiveLimit+1<<20))
		for {
			header, err := archive.Next()
			if err == io.EOF {
				break
			}
			if err != nil || (header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeDir) {
				return errInvalidPackage
			}
			if err = visit(header.Name, header.FileInfo().Mode(), header.Size, archive); err != nil {
				return err
			}
		}
	}
	if !seen[binary] || !seen["VERSION"] {
		return errInvalidPackage
	}
	return nil
}
