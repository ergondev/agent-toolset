package main

// The `layer` and `layer-check` commands: build one software layer image from a layer.yaml spec
// (agent-toolset). The image is FROM scratch with exactly one tar layer, and the same input gives the same digest.
//
//	data-images layer -spec layers/temurin-25/layer.yaml [-work DIR] [-dry-run [-check] [-out FILE]] [-registry HOST] [-insecure]
//	data-images layer-check -spec layers/temurin-25/layer.yaml -tar FILE [-work DIR]
//
// Both read the scratch folder from -work or $WORK, and remove what they create in it.

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/ulikunitz/xz"
	"gopkg.in/yaml.v3"
)

const (
	// annotationSpec holds the layer.yaml text in the manifest, so a layer image tells how to mount and use it.
	annotationSpec = "dev.ergondev.layer.yaml"
	// defaultEpoch is the mtime of every entry when SOURCE_DATE_EPOCH is not set (1 January 1980).
	defaultEpoch  = 315532800
	layerNameMax  = 55
	defaultServer = "ghcr.io"
)

// httpClient downloads the source archive. Tests replace it.
var httpClient = &http.Client{Timeout: 30 * time.Minute}

var (
	dnsLabelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	versionRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	sha256RE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	sha512RE   = regexp.MustCompile(`^[0-9a-f]{128}$`)
	envNameRE  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// Source kinds. An archive is a tar (plain, gzip or xz) or a zip with one top folder, which is dropped.
// A rust-installer archive is a Rust dist component (rustc, cargo, rust-std, ...): its top folder holds a `components`
// file and one folder for each component, with a manifest.in. The files that the manifest names are copied into the
// tree, as install.sh --prefix would do, but without running a script from the download.
// sha512RELen is the length of a SHA-512 checksum in hex digits.
const sha512RELen = 128

const (
	kindArchive       = "archive"
	kindRustInstaller = "rust-installer"
)

// layerSource is where the files come from and the checksum that the download must have.
type layerSource struct {
	URL    string `yaml:"url"`
	SHA256 string `yaml:"sha256,omitempty"`
	// SHA512 is used instead of SHA256 when the vendor publishes only SHA-512 (for example Microsoft for .NET).
	SHA512 string `yaml:"sha512,omitempty"`
	// Kind is archive (default) or rust-installer.
	Kind string `yaml:"kind,omitempty"`
	// NoTopFolder is true for an archive whose files are not inside one top folder (the .NET SDK tarball): nothing is dropped.
	NoTopFolder bool `yaml:"noTopFolder,omitempty"`
	// Into is a folder below the layer root where an archive goes (for a zip that holds one binary). Default: the root.
	Into string `yaml:"into,omitempty"`
	// Remove lists files and folders (relative to the layer root) that earlier sources wrote and that this source
	// replaces. They are deleted before this archive is unpacked, and each must exist, so a changed upstream tree
	// fails the build instead of leaving a stale copy. A wheel that replaces a bundled Python package uses it.
	Remove []string `yaml:"remove,omitempty"`
}

// layerFile is the layer.yaml contract (design: "Contract").
type layerFile struct {
	Name      string            `yaml:"name"`
	Version   string            `yaml:"version"`
	MountPath string            `yaml:"mountPath"`
	Path      []string          `yaml:"path"`
	Env       map[string]string `yaml:"env"`
	Default   map[string]string `yaml:"default"`
	Requires  []string          `yaml:"requires"`
	Check     string            `yaml:"check"`
	// Source is one archive. Sources is a list of archives that are unpacked into one tree, in order (a file that two
	// of them write is an error). A layer has one of the two.
	Source  layerSource   `yaml:"source"`
	Sources []layerSource `yaml:"sources"`
	// Scan is true when the layer workflow scans the unpacked tree for HIGH and CRITICAL findings and fails on any.
	Scan bool `yaml:"scan,omitempty"`
	// Files are small files and symlinks that the build writes into the tree after the archives (for example the
	// accepted-licence hashes of the Android SDK, or a symlink to a mount that another image volume fills).
	Files []layerEntry `yaml:"files"`
}

// layerEntry is one file or symlink that layer.yaml writes into the tree. Set Content (a file, mode 0644) or Symlink.
type layerEntry struct {
	// Path is a normalised relative path below the layer root. The folders above it are made.
	Path    string `yaml:"path"`
	Content string `yaml:"content,omitempty"`
	// Symlink is the target of a symbolic link (relative to the link, or absolute, for a path outside the layer).
	Symlink string `yaml:"symlink,omitempty"`
}

// sourceList returns the sources of the layer in order.
func (l *layerFile) sourceList() []layerSource {
	if len(l.Sources) > 0 {
		return l.Sources
	}
	return []layerSource{l.Source}
}

// parseLayer reads and checks a layer.yaml. Unknown keys are an error, so a typo never passes.
func parseLayer(data []byte) (*layerFile, error) {
	var l layerFile
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&l); err != nil {
		return nil, fmt.Errorf("layer.yaml: %w", err)
	}
	return &l, l.validate()
}

func (l *layerFile) validate() error {
	if !dnsLabelRE.MatchString(l.Name) || len(l.Name) > layerNameMax {
		return fmt.Errorf("name %q must be a lower case DNS label of at most %d characters", l.Name, layerNameMax)
	}
	if !versionRE.MatchString(l.Version) || len(l.Version) > 100 {
		return fmt.Errorf("version %q must use letters, digits and . _ + - only", l.Version)
	}
	if !normAbs(l.MountPath) || strings.Contains(l.MountPath, ":") {
		return fmt.Errorf("mountPath %q must be a normalised absolute path without a colon", l.MountPath)
	}
	for _, p := range l.Path {
		if p == "" || path.IsAbs(p) || path.Clean(p) != p || p == ".." || strings.HasPrefix(p, "../") || strings.Contains(p, ":") {
			return fmt.Errorf("path entry %q must be a normalised relative path without a colon", p)
		}
	}
	for what, m := range map[string]map[string]string{"env": l.Env, "default": l.Default} {
		for k := range m {
			if !envNameRE.MatchString(k) {
				return fmt.Errorf("%s variable %q is not a valid name", what, k)
			}
		}
	}
	for k := range l.Env {
		if _, both := l.Default[k]; both {
			return fmt.Errorf("variable %s is in both env and default", k)
		}
	}
	if strings.TrimSpace(l.Check) == "" {
		return errors.New("check is empty")
	}
	if len(l.Sources) > 0 && !reflect.DeepEqual(l.Source, layerSource{}) {
		return errors.New("use source or sources, not both")
	}
	for _, s := range l.sourceList() {
		if err := s.validate(); err != nil {
			return err
		}
	}
	seen := map[string]bool{}
	for _, e := range l.Files {
		if err := e.validate(); err != nil {
			return err
		}
		if seen[e.Path] {
			return fmt.Errorf("files: path %q is listed twice", e.Path)
		}
		seen[e.Path] = true
	}
	return nil
}

func (e layerEntry) validate() error {
	if e.Path == "" || path.IsAbs(e.Path) || path.Clean(e.Path) != e.Path || e.Path == ".." || strings.HasPrefix(e.Path, "../") {
		return fmt.Errorf("files: path %q must be a normalised relative path", e.Path)
	}
	if (e.Content == "") == (e.Symlink == "") {
		return fmt.Errorf("files: %s needs exactly one of content and symlink", e.Path)
	}
	if len(e.Symlink) > maxSymlinkTarget || strings.ContainsRune(e.Symlink, 0) {
		return fmt.Errorf("files: %s has a bad symlink target", e.Path)
	}
	return nil
}

func (s layerSource) validate() error {
	if !strings.HasPrefix(s.URL, "https://") || strings.ContainsAny(s.URL, " \t\r\n") {
		return fmt.Errorf("source url %q must be an https URL", s.URL)
	}
	if (s.SHA256 == "") == (s.SHA512 == "") {
		return fmt.Errorf("source %s: set exactly one of sha256 and sha512", s.URL)
	}
	if s.SHA256 != "" && !sha256RE.MatchString(s.SHA256) {
		return fmt.Errorf("source sha256 %q must be 64 lower case hex digits", s.SHA256)
	}
	if s.SHA512 != "" && !sha512RE.MatchString(s.SHA512) {
		return fmt.Errorf("source sha512 %q must be 128 lower case hex digits", s.SHA512)
	}
	switch s.Kind {
	case "", kindArchive:
	case kindRustInstaller:
		if s.NoTopFolder {
			return fmt.Errorf("source %s: noTopFolder does not work with kind %s", s.URL, s.Kind)
		}
		if s.Into != "" {
			return fmt.Errorf("source %s: into does not work with kind %s", s.URL, s.Kind)
		}
	default:
		return fmt.Errorf("source %s: kind %q must be %s or %s", s.URL, s.Kind, kindArchive, kindRustInstaller)
	}
	for _, r := range s.Remove {
		if r == "" || r == "." || path.IsAbs(r) || path.Clean(r) != r || r == ".." || strings.HasPrefix(r, "../") {
			return fmt.Errorf("source %s: remove %q must be a normalised relative path below the layer root", s.URL, r)
		}
	}
	if len(s.Remove) > 0 && s.Kind == kindRustInstaller {
		return fmt.Errorf("source %s: remove does not work with kind %s", s.URL, s.Kind)
	}
	if s.Into != "" && (path.IsAbs(s.Into) || path.Clean(s.Into) != s.Into || s.Into == ".." || strings.HasPrefix(s.Into, "../")) {
		return fmt.Errorf("source %s: into %q must be a normalised relative path", s.URL, s.Into)
	}
	return nil
}

func normAbs(p string) bool {
	return path.IsAbs(p) && p != "/" && path.Clean(p) == p
}

// tag is the version with + changed to - (a registry tag cannot hold +).
func (l *layerFile) tag() string { return strings.ReplaceAll(l.Version, "+", "-") }

// repo is the registry path of the layer image.
func (l *layerFile) repo() string { return "layer-" + l.Name }

// expand replaces ${LAYER} with the directory that holds the layer.
func expand(s, dir string) string { return strings.ReplaceAll(s, "${LAYER}", dir) }

// epoch reads SOURCE_DATE_EPOCH (seconds), or returns the default.
func epoch(env string) (time.Time, error) {
	if env == "" {
		return time.Unix(defaultEpoch, 0).UTC(), nil
	}
	n, err := strconv.ParseInt(env, 10, 64)
	if err != nil || n < 0 {
		return time.Time{}, fmt.Errorf("SOURCE_DATE_EPOCH %q is not a number of seconds", env)
	}
	return time.Unix(n, 0).UTC(), nil
}

// sum returns the checksum that a source declares: SHA-512 (128 hex digits) or SHA-256 (64 hex digits).
func (s layerSource) sum() string {
	if s.SHA512 != "" {
		return s.SHA512
	}
	return s.SHA256
}

// download fetches url into dst and checks its SHA-256, or its SHA-512 when want has 128 hex digits. A wrong checksum deletes the file and fails.
func download(client *http.Client, url, dst, want string) error {
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: %s", url, resp.Status)
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	var h hash.Hash = sha256.New()
	if len(want) == sha512RELen {
		h = sha512.New()
	}
	_, err = io.Copy(io.MultiWriter(f, h), resp.Body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(dst)
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		os.Remove(dst)
		return fmt.Errorf("checksum mismatch for %s: want %s, got %s", url, want, got)
	}
	return nil
}

// Limits for one layer build. The total counts uncompressed bytes of every archive (a decompression bomb stops at the
// limit) and the entries of every archive.
const (
	maxUnpackBytes   = 12 << 30
	maxUnpackEntries = 500000
	maxSymlinkTarget = 4096
)

// budget is shared by all archives of one layer build.
type budget struct {
	bytes, entries       int64
	maxBytes, maxEntries int64
}

// unpackState holds the budget and the set of paths written so far. The set is shared by the sources of one tree:
// a file or symlink that two archives write (or one archive writes twice) is an error.
type unpackState struct {
	b       *budget
	written map[string]bool
}

func newUnpackState(maxBytes, maxEntries int64) *unpackState {
	return &unpackState{b: &budget{maxBytes: maxBytes, maxEntries: maxEntries}, written: map[string]bool{}}
}

func defaultUnpackState() *unpackState { return newUnpackState(maxUnpackBytes, maxUnpackEntries) }

// stage returns a state for a scratch tree: the same budget, a new set of written paths.
func (s *unpackState) stage() *unpackState { return &unpackState{b: s.b, written: map[string]bool{}} }

func (s *unpackState) entry() error {
	s.b.entries++
	if s.b.entries > s.b.maxEntries {
		return fmt.Errorf("the archives hold more than %d entries", s.b.maxEntries)
	}
	return nil
}

func (s *unpackState) addBytes(n int64) error {
	s.b.bytes += n
	if s.b.bytes > s.b.maxBytes {
		return fmt.Errorf("the archives hold more than %d uncompressed bytes", s.b.maxBytes)
	}
	return nil
}

// unclaim forgets the files that were written at rel or below it, after a source removed them.
func (s *unpackState) unclaim(rel string) {
	for k := range s.written {
		if k == rel || strings.HasPrefix(k, rel+"/") {
			delete(s.written, k)
		}
	}
}

// claim records that rel (a path below the tree) is written, and refuses a second write.
func (s *unpackState) claim(rel string) error {
	if s.written[rel] {
		return fmt.Errorf("%s: written twice", rel)
	}
	s.written[rel] = true
	return nil
}

// budgetReader counts the bytes that it reads and fails over the budget.
type budgetReader struct {
	r  io.Reader
	st *unpackState
}

func (b budgetReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if aerr := b.st.addBytes(int64(n)); aerr != nil {
		return n, aerr
	}
	return n, err
}

// budgetWriter counts the bytes that it writes and fails over the budget.
type budgetWriter struct {
	w  io.Writer
	st *unpackState
}

func (b budgetWriter) Write(p []byte) (int, error) {
	if err := b.st.addBytes(int64(len(p))); err != nil {
		return 0, err
	}
	return b.w.Write(p)
}

// createExcl makes a new file (it never opens an existing one) below root with the mode, and fills it from r.
func createExcl(root *os.Root, rel string, perm fs.FileMode, r io.Reader) error {
	if err := root.MkdirAll(path.Dir(rel), 0o755); err != nil {
		return err
	}
	f, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm|0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return root.Chmod(rel, perm|0o400)
}

// unpackTar extracts a tar stream below dst. It drops `strip` leading path folders, refuses a path that leaves dst,
// and refuses hard links, devices and FIFOs. Symlinks are stored as they are (never followed while unpacking: every
// write goes through os.Root, which cannot leave dst).
func unpackTar(r io.Reader, dst string, strip int) error {
	root, err := os.OpenRoot(dst)
	if err != nil {
		return err
	}
	defer root.Close()
	return unpackTarRoot(r, root, "", strip, defaultUnpackState())
}

// unpackTarRoot is unpackTar into an open root. prefix is the path of root below the tree (for the set of written paths).
func unpackTarRoot(r io.Reader, root *os.Root, prefix string, strip int, st *unpackState) error {
	tr := tar.NewReader(budgetReader{r, st})
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := st.entry(); err != nil {
			return err
		}
		parts := strings.Split(strings.Trim(path.Clean("/"+h.Name), "/"), "/")
		if len(parts) <= strip {
			continue // the top folder itself
		}
		rel := path.Join(parts[strip:]...)
		if rel == "" || rel == "." {
			continue
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(rel, 0o755); err != nil {
				return err
			}
			if err := root.Chmod(rel, fs.FileMode(h.Mode).Perm()|0o700); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := st.claim(path.Join(prefix, rel)); err != nil {
				return err
			}
			if err := createExcl(root, rel, fs.FileMode(h.Mode).Perm(), tr); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := st.claim(path.Join(prefix, rel)); err != nil {
				return err
			}
			if len(h.Linkname) > maxSymlinkTarget {
				return fmt.Errorf("%s: symlink target is longer than %d bytes", h.Name, maxSymlinkTarget)
			}
			if err := root.MkdirAll(path.Dir(rel), 0o755); err != nil {
				return err
			}
			if err := root.Symlink(h.Linkname, rel); err != nil {
				return err
			}
		case tar.TypeXGlobalHeader:
		default:
			return fmt.Errorf("%s: unsupported entry type %q", h.Name, string(h.Typeflag))
		}
	}
}

// Archive magic numbers.
var (
	magicGzip = []byte{0x1f, 0x8b}
	magicZip  = []byte{'P', 'K', 0x03, 0x04}
	magicXZ   = []byte{0xFD, '7', 'z', 'X', 'Z', 0x00}
)

// unpackSource opens the downloaded archive (tar, tar.gz, tar.xz or zip, found by its first bytes) and unpacks it, stripping
// the top folder.
func unpackSource(file, dst string) error {
	root, err := os.OpenRoot(dst)
	if err != nil {
		return err
	}
	defer root.Close()
	return unpackArchive(file, root, "", defaultUnpackState())
}

// unpackArchive unpacks one archive into root, stripping the top folder.
func unpackArchive(file string, root *os.Root, prefix string, st *unpackState) error {
	return unpackArchiveStrip(file, root, prefix, 1, st)
}

// unpackArchiveStrip unpacks one archive into root and drops `strip` leading folders (0 for an archive without a top
// folder, such as the .NET SDK tarball).
func unpackArchiveStrip(file string, root *os.Root, prefix string, strip int, st *unpackState) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	br := bufio.NewReader(f)
	head, _ := br.Peek(len(magicXZ))
	switch {
	case bytes.HasPrefix(head, magicZip):
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		return unpackZip(f, fi.Size(), root, prefix, strip, st)
	case bytes.HasPrefix(head, magicGzip):
		gz, err := gzip.NewReader(br)
		if err != nil {
			return err
		}
		defer gz.Close()
		return unpackTarRoot(gz, root, prefix, strip, st)
	case bytes.HasPrefix(head, magicXZ):
		xr, err := xz.NewReader(br)
		if err != nil {
			return err
		}
		return unpackTarRoot(xr, root, prefix, strip, st)
	}
	return unpackTarRoot(br, root, prefix, strip, st)
}

// unpackZip extracts a zip below root with the same rules as unpackTarRoot: it drops `strip` leading folders, and it
// never leaves root (every write goes through os.Root). Symlinks are stored as they are.
func unpackZip(r io.ReaderAt, size int64, root *os.Root, prefix string, strip int, st *unpackState) error {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return err
	}
	for _, zf := range zr.File {
		if err := st.entry(); err != nil {
			return err
		}
		parts := strings.Split(strings.Trim(path.Clean("/"+zf.Name), "/"), "/")
		if len(parts) <= strip {
			continue
		}
		rel := path.Join(parts[strip:]...)
		if rel == "" || rel == "." {
			continue
		}
		mode := zf.Mode()
		switch {
		case mode.IsDir():
			if err := root.MkdirAll(rel, 0o755); err != nil {
				return err
			}
			if err := root.Chmod(rel, mode.Perm()|0o700); err != nil {
				return err
			}
		case mode&fs.ModeSymlink != 0:
			if err := st.claim(path.Join(prefix, rel)); err != nil {
				return err
			}
			rc, err := zf.Open()
			if err != nil {
				return err
			}
			target, err := io.ReadAll(io.LimitReader(rc, maxSymlinkTarget+1))
			rc.Close()
			if err != nil {
				return err
			}
			if len(target) > maxSymlinkTarget {
				return fmt.Errorf("%s: symlink target is longer than %d bytes", zf.Name, maxSymlinkTarget)
			}
			if err := root.MkdirAll(path.Dir(rel), 0o755); err != nil {
				return err
			}
			if err := root.Symlink(string(target), rel); err != nil {
				return err
			}
		case mode.IsRegular():
			if err := st.claim(path.Join(prefix, rel)); err != nil {
				return err
			}
			rc, err := zf.Open()
			if err != nil {
				return err
			}
			// The writer counts the real bytes, so a wrong size in the header does not help.
			err = createExcl(root, rel, mode.Perm(), readerFunc(func(p []byte) (int, error) {
				n, err := rc.Read(p)
				if aerr := st.addBytes(int64(n)); aerr != nil {
					return n, aerr
				}
				return n, err
			}))
			rc.Close()
			if err != nil {
				return err
			}
		default:
			return fmt.Errorf("%s: unsupported entry type %v", zf.Name, mode.Type())
		}
	}
	return nil
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

var componentRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// unpackRustInstaller unpacks a Rust dist archive into stage and copies what each component names in its manifest.in
// into tree. This is what `install.sh --prefix=<tree>` copies (the install manifest, the install log and the uninstall
// data are not written: a layer is read-only and never uninstalled). The stage folder is removed by the caller.
// Every read of the stage and every write of the tree goes through os.Root, so a symlink in a component cannot lead
// outside either folder. A file that two components both write is an error.
func unpackRustInstaller(file, stage string, treeRoot *os.Root, st *unpackState) error {
	stageRoot, err := os.OpenRoot(stage)
	if err != nil {
		return err
	}
	defer stageRoot.Close()
	if err := unpackArchive(file, stageRoot, "", st.stage()); err != nil {
		return err
	}
	list, err := stageRoot.ReadFile("components")
	if err != nil {
		return fmt.Errorf("not a rust-installer archive: %w", err)
	}
	n := 0
	for _, c := range strings.Fields(string(list)) {
		if !componentRE.MatchString(c) {
			return fmt.Errorf("bad component name %q", c)
		}
		compRoot, err := stageRoot.OpenRoot(c)
		if err != nil {
			return fmt.Errorf("component %s: %w", c, err)
		}
		err = installComponent(compRoot, treeRoot, st)
		compRoot.Close()
		if err != nil {
			return fmt.Errorf("component %s: %w", c, err)
		}
		n++
	}
	if n == 0 {
		return errors.New("the archive names no component")
	}
	return nil
}

// installComponent copies the entries of manifest.in (`file:<path>` and `dir:<path>`, relative to the component root
// src) into dst.
func installComponent(src, dst *os.Root, st *unpackState) error {
	manifest, err := src.ReadFile("manifest.in")
	if err != nil {
		return err
	}
	n := 0
	for _, line := range strings.Split(string(manifest), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		kind, rel, ok := strings.Cut(line, ":")
		if !ok || (kind != "file" && kind != "dir") || rel == "" || path.IsAbs(rel) || path.Clean(rel) != rel || rel == ".." || strings.HasPrefix(rel, "../") {
			return fmt.Errorf("bad manifest line %q", line)
		}
		fi, err := src.Lstat(rel)
		if err != nil {
			return fmt.Errorf("manifest entry %q: %w", line, err)
		}
		if kind == "dir" && !fi.IsDir() || kind == "file" && fi.IsDir() {
			return fmt.Errorf("manifest entry %q is not a %s", line, kind)
		}
		if err := copyEntry(src, dst, rel, st); err != nil {
			return fmt.Errorf("manifest entry %q: %w", line, err)
		}
		n++
	}
	if n == 0 {
		return errors.New("manifest.in is empty")
	}
	return nil
}

// copyEntry copies the file, symlink or folder rel from src to the same path in dst. Folders merge. A file or symlink
// that already exists is an error. Modes are kept. All access goes through the two roots.
func copyEntry(src, dst *os.Root, rel string, st *unpackState) error {
	fi, err := src.Lstat(rel)
	if err != nil {
		return err
	}
	switch {
	case fi.IsDir():
		if err := dst.MkdirAll(rel, 0o755); err != nil {
			return err
		}
		if err := dst.Chmod(rel, fi.Mode().Perm()|0o700); err != nil {
			return err
		}
		d, err := src.Open(rel)
		if err != nil {
			return err
		}
		kids, err := d.ReadDir(-1)
		d.Close()
		if err != nil {
			return err
		}
		sort.Slice(kids, func(i, j int) bool { return kids[i].Name() < kids[j].Name() })
		for _, k := range kids {
			if err := copyEntry(src, dst, path.Join(rel, k.Name()), st); err != nil {
				return err
			}
		}
		return nil
	case fi.Mode()&fs.ModeSymlink != 0:
		if err := st.claim(rel); err != nil {
			return err
		}
		link, err := src.Readlink(rel)
		if err != nil {
			return err
		}
		if err := dst.MkdirAll(path.Dir(rel), 0o755); err != nil {
			return err
		}
		return dst.Symlink(link, rel)
	case fi.Mode().IsRegular():
		if err := st.claim(rel); err != nil {
			return err
		}
		in, err := src.Open(rel)
		if err != nil {
			return err
		}
		defer in.Close()
		return createExcl(dst, rel, fi.Mode().Perm(), in)
	}
	return fmt.Errorf("%s: only files, symlinks and folders can go in a layer", rel)
}

// openInto makes the folder `into` below the tree (never through a symlink) and opens it as a root.
func openInto(treeRoot *os.Root, into string) (*os.Root, error) {
	p := ""
	for _, part := range strings.Split(into, "/") {
		p = path.Join(p, part)
		fi, err := treeRoot.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			if err := treeRoot.Mkdir(p, 0o755); err != nil {
				return nil, err
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
			return nil, fmt.Errorf("into %q: %s is not a plain folder", into, p)
		}
	}
	return treeRoot.OpenRoot(into)
}

// removeFromTree deletes rel (a file, symlink or folder) from the tree. Every parent folder must be a plain folder (never a
// symlink), as in openInto, and rel itself must exist. A folder is removed with all it holds.
func removeFromTree(treeRoot *os.Root, rel string) error {
	parts := strings.Split(rel, "/")
	p := ""
	for i, part := range parts {
		p = path.Join(p, part)
		fi, err := treeRoot.Lstat(p)
		if err != nil {
			return err
		}
		if i < len(parts)-1 && (fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir()) {
			return fmt.Errorf("%s is not a plain folder", p)
		}
	}
	return treeRoot.RemoveAll(rel)
}

// fetchSources downloads every source (checking each SHA-256) and unpacks them in order into tree. work is a scratch
// folder for the downloads and stages. It is removed by the caller.
func fetchSources(l *layerFile, work, tree string, logOut io.Writer) error {
	treeRoot, err := os.OpenRoot(tree)
	if err != nil {
		return err
	}
	defer treeRoot.Close()
	st := defaultUnpackState()
	if err := fetchInto(l, work, treeRoot, st, logOut); err != nil {
		return err
	}
	return writeFiles(l, treeRoot, st)
}

// writeFiles writes the `files` of layer.yaml into the tree, after the archives. A path that an archive wrote, or that
// exists as a folder, is an error. Every write goes through os.Root.
func writeFiles(l *layerFile, treeRoot *os.Root, st *unpackState) error {
	for _, e := range l.Files {
		if err := st.claim(e.Path); err != nil {
			return fmt.Errorf("files: %w", err)
		}
		if err := treeRoot.MkdirAll(path.Dir(e.Path), 0o755); err != nil {
			return fmt.Errorf("files: %s: %w", e.Path, err)
		}
		if e.Symlink != "" {
			if err := treeRoot.Symlink(e.Symlink, e.Path); err != nil {
				return fmt.Errorf("files: %s: %w", e.Path, err)
			}
			continue
		}
		if err := createExcl(treeRoot, e.Path, 0o644, strings.NewReader(e.Content)); err != nil {
			return fmt.Errorf("files: %s: %w", e.Path, err)
		}
	}
	return nil
}

func fetchInto(l *layerFile, work string, treeRoot *os.Root, st *unpackState, logOut io.Writer) error {
	for i, src := range l.sourceList() {
		archive := filepath.Join(work, fmt.Sprintf("source-%d", i))
		fmt.Fprintf(logOut, "download %s\n", src.URL)
		if err := download(httpClient, src.URL, archive, src.sum()); err != nil {
			return err
		}
		fmt.Fprintf(logOut, "checksum %s ok\n", src.sum())
		for _, rel := range src.Remove {
			if err := removeFromTree(treeRoot, rel); err != nil {
				return fmt.Errorf("source %s: remove %s: %w", src.URL, rel, err)
			}
			st.unclaim(rel)
		}
		switch src.Kind {
		case kindRustInstaller:
			stage := filepath.Join(work, fmt.Sprintf("stage-%d", i))
			if err := os.Mkdir(stage, 0o755); err != nil {
				return err
			}
			err := unpackRustInstaller(archive, stage, treeRoot, st)
			os.RemoveAll(stage)
			if err != nil {
				return fmt.Errorf("unpack %s: %w", src.URL, err)
			}
		default:
			dst, prefix := treeRoot, ""
			if src.Into != "" {
				sub, err := openInto(treeRoot, src.Into)
				if err != nil {
					return err
				}
				defer sub.Close()
				dst, prefix = sub, src.Into
			}
			strip := 1
			if src.NoTopFolder {
				strip = 0
			}
			if err := unpackArchiveStrip(archive, dst, prefix, strip, st); err != nil {
				return fmt.Errorf("unpack %s: %w", src.URL, err)
			}
		}
		os.Remove(archive)
	}
	return nil
}

// collect lists the files, symlinks and empty folders below root, sorted. An empty folder ends in "/".
func collect(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if kids, err := os.ReadDir(p); err != nil {
				return err
			} else if len(kids) == 0 {
				out = append(out, rel+"/")
			}
			return nil
		}
		out = append(out, rel)
		return nil
	})
	sort.Strings(out)
	return out, err
}

// writeTar writes the layer tar: sorted entries, parent folders first, owner 1000:1000, mode with read added and
// setuid, setgid and sticky dropped, and one fixed mtime on everything. The same tree gives the same bytes.
func writeTar(w io.Writer, root string, files []string, mtime time.Time) error {
	tw := tar.NewWriter(w)
	seen := map[string]bool{}
	dirHeader := func(d string) error {
		return tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: d + "/", Mode: 0o755, Uid: ownerID, Gid: ownerID, ModTime: mtime, Format: tar.FormatPAX})
	}
	for _, rel := range files {
		isDir := strings.HasSuffix(rel, "/")
		rel = strings.TrimSuffix(rel, "/")
		var chain []string
		start := path.Dir(rel)
		if isDir {
			start = rel
		}
		for d := start; d != "." && !seen[d]; d = path.Dir(d) {
			chain = append([]string{d}, chain...)
			seen[d] = true
		}
		for _, d := range chain {
			if err := dirHeader(d); err != nil {
				return err
			}
		}
		if isDir {
			continue
		}
		full := filepath.Join(root, rel)
		fi, err := os.Lstat(full)
		if err != nil {
			return err
		}
		link := ""
		if fi.Mode()&fs.ModeSymlink != 0 {
			if link, err = os.Readlink(full); err != nil {
				return err
			}
		}
		h, err := tar.FileInfoHeader(fi, link)
		if err != nil {
			return err
		}
		h.Name = rel
		h.Uid, h.Gid, h.Uname, h.Gname = ownerID, ownerID, "", ""
		h.Mode = int64(fi.Mode().Perm()|0o444) & 0o777
		h.ModTime = mtime
		h.AccessTime, h.ChangeTime = time.Time{}, time.Time{}
		h.Format = tar.FormatPAX
		if !fi.Mode().IsRegular() && fi.Mode()&fs.ModeSymlink == 0 {
			return fmt.Errorf("%s: only files, symlinks and folders can go in a layer", rel)
		}
		if fi.Mode().IsRegular() {
			h.Size = fi.Size()
		}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if fi.Mode().IsRegular() {
			fh, err := os.Open(full)
			if err != nil {
				return err
			}
			_, err = io.Copy(tw, io.LimitReader(fh, fi.Size()))
			fh.Close()
			if err != nil {
				return err
			}
		}
	}
	return tw.Close()
}

// buildLayerImage wraps the tar file in a FROM scratch image with one layer and the layer.yaml annotation.
func buildLayerImage(tarFile string, spec []byte, l *layerFile, mtime time.Time) (v1.Image, error) {
	return buildLayerImageFrom(func() (io.ReadCloser, error) { return os.Open(tarFile) }, spec, l, mtime)
}

// treeOpener returns an opener that writes the layer tar from the staged tree through a pipe, so no tar file is needed.
// The library calls it once for the digests (it hashes the tar and the gzip of it in that one pass) and once more for
// each push. The bytes are the same as writeTarFile gives: a test compares them.
func treeOpener(tree string, files []string, mtime time.Time) tarball.Opener {
	return func() (io.ReadCloser, error) {
		pr, pw := io.Pipe()
		go func() { pw.CloseWithError(writeTar(pw, tree, files, mtime)) }()
		return pr, nil
	}
}

// buildLayerImageFrom is buildLayerImage for any source of the tar bytes.
func buildLayerImageFrom(open tarball.Opener, spec []byte, l *layerFile, mtime time.Time) (v1.Image, error) {
	layer, err := tarball.LayerFromOpener(open,
		tarball.WithMediaType(types.OCILayer), tarball.WithCompressionLevel(gzip.BestCompression))
	if err != nil {
		return nil, err
	}
	img := mutate.MediaType(empty.Image, types.OCIManifestSchema1)
	img = mutate.ConfigMediaType(img, types.OCIConfigJSON)
	cfg := &v1.ConfigFile{Architecture: "amd64", OS: "linux", Created: v1.Time{Time: mtime},
		Config: v1.Config{Labels: map[string]string{
			"org.opencontainers.image.title":   "layer-" + l.Name,
			"org.opencontainers.image.version": l.Version,
		}}}
	if img, err = mutate.ConfigFile(img, cfg); err != nil {
		return nil, err
	}
	img, err = mutate.Append(img, mutate.Addendum{Layer: layer, History: v1.History{CreatedBy: "data-images layer " + l.Name, Created: v1.Time{Time: mtime}}})
	if err != nil {
		return nil, err
	}
	anns := map[string]string{
		annotationSpec:                     string(spec),
		"org.opencontainers.image.title":   "layer-" + l.Name,
		"org.opencontainers.image.version": l.Version,
	}
	annotated, ok := mutate.Annotations(img, anns).(v1.Image)
	if !ok {
		return nil, errors.New("cannot annotate the image")
	}
	return annotated, nil
}

// checkNotPublished is the immutable-tag rule: an existing tag with another digest is an error. The same digest is
// a rerun and needs no push. It returns true when the push must happen.
func checkNotPublished(ref name.Reference, digest v1.Hash, opts ...remote.Option) (bool, error) {
	desc, err := remote.Head(ref, opts...)
	if err != nil {
		var te *transport.Error
		if errors.As(err, &te) && te.StatusCode == http.StatusNotFound {
			return true, nil
		}
		return false, fmt.Errorf("cannot check whether %s exists: %w", ref, err)
	}
	if desc.Digest == digest {
		return false, nil
	}
	return false, fmt.Errorf("%s already exists with digest %s (new build: %s); a version tag is never overwritten, publish a new version", ref, desc.Digest, digest)
}

// runLayer builds a layer image and publishes it, or with -dry-run writes the tar and prints the digest. It returns an
// error (and never exits) so that its scratch folder is always removed.
func runLayer(args []string) error {
	return runLayerWithIO(args, os.Stdout, os.Stderr)
}

func runLayerWithIO(args []string, stdout, stderr io.Writer) error {
	fl := flag.NewFlagSet("layer", flag.ContinueOnError)
	fl.SetOutput(stderr)
	spec := fl.String("spec", "", "path of layer.yaml")
	work := fl.String("work", "", "scratch directory (default: $WORK; never /tmp)")
	dry := fl.Bool("dry-run", false, "build the tar, print the digest, push nothing")
	out := fl.String("out", "", "with -dry-run: write the tar here (default: no tar file, the digest is computed while the tar streams from the staged tree)")
	check := fl.Bool("check", false, "with -dry-run and no -out: run the check command of layer.yaml on the staged tree before it is deleted")
	registry := fl.String("registry", defaultServer, "registry host to push to")
	insecure := fl.Bool("insecure", false, "use plain HTTP for the registry (the in-cluster endpoint)")
	verify := fl.Bool("verify-remote", false, "with -dry-run: also fail when the tag exists in the registry with another digest")
	jsonOut := fl.Bool("json", false, "write a deterministic JSON build summary to stdout and progress logs to stderr")
	if err := fl.Parse(args); err != nil {
		return err
	}
	logOut := stdout
	if *jsonOut {
		logOut = stderr
	}
	if *spec == "" {
		return errors.New("layer needs -spec")
	}
	text, err := os.ReadFile(*spec)
	if err != nil {
		return err
	}
	l, err := parseLayer(text)
	if err != nil {
		return fmt.Errorf("%s: %w", *spec, err)
	}
	mtime, err := epoch(os.Getenv("SOURCE_DATE_EPOCH"))
	if err != nil {
		return err
	}
	scratch := *work
	if scratch == "" {
		scratch = os.Getenv("WORK")
	}
	if scratch == "" {
		return errors.New("set -work or WORK to a scratch folder (not /tmp)")
	}
	if scratch, err = filepath.Abs(scratch); err != nil {
		return err
	}
	if err := os.MkdirAll(scratch, 0o755); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(scratch, "layer-"+l.Name+"-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	tree := filepath.Join(dir, "tree")
	if err := os.Mkdir(tree, 0o755); err != nil {
		return err
	}
	if err := fetchSources(l, dir, tree, logOut); err != nil {
		return err
	}
	files, err := collect(tree)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return errors.New("the archive holds no files")
	}
	if *check && (!*dry || *out != "") {
		return errors.New("-check needs -dry-run and no -out (it checks the staged tree, which a tar file replaces)")
	}
	// A dry run without -out needs no tar file: the digests are computed in one pass while the tar streams from the
	// staged tree, so the peak disk use is the tree only. A publish (or -out) writes the tar and deletes the tree
	// first, because the push reads the layer a second time and must not compress it twice.
	tarFile := ""
	var img v1.Image
	if *dry && *out == "" {
		img, err = buildLayerImageFrom(treeOpener(tree, files, mtime), text, l, mtime)
		if err != nil {
			return fmt.Errorf("tar: %w", err)
		}
	} else {
		tarFile = filepath.Join(dir, "layer.tar")
		if *dry {
			tarFile = *out
		}
		if err := writeTarFile(tarFile, tree, files, mtime); err != nil {
			return fmt.Errorf("tar: %w", err)
		}
		os.RemoveAll(tree)
		if img, err = buildLayerImage(tarFile, text, l, mtime); err != nil {
			return err
		}
	}
	digest, err := img.Digest()
	if err != nil {
		return err
	}
	layers, err := img.Layers()
	if err != nil || len(layers) != 1 {
		return fmt.Errorf("the image must have one layer: %v", err)
	}
	diffID, _ := layers[0].DiffID()
	layerSize, err := layers[0].Size()
	if err != nil {
		return fmt.Errorf("layer size: %w", err)
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	platform := cfg.OS + "/" + cfg.Architecture
	fmt.Fprintf(logOut, "layer %s %s: %d entries, one tar layer, diff id %s\n", l.Name, l.Version, len(files), diffID)
	ref := fmt.Sprintf("%s/%s:%s", *registry, l.repo(), l.tag())
	var nameOpts []name.Option
	if *insecure {
		nameOpts = append(nameOpts, name.Insecure)
	}
	r, err := name.ParseReference(ref, nameOpts...)
	if err != nil {
		return err
	}
	pinnedRef := fmt.Sprintf("%s@%s", r.Context().Name(), digest)
	emitJSON := func() error {
		return writeBuildSummary(stdout, buildSummary{
			Command:    "layer",
			TargetRef:  ref,
			Digest:     digest.String(),
			PinnedRef:  pinnedRef,
			Platform:   platform,
			LayerCount: len(layers),
			TotalBytes: layerSize,
		})
	}
	auth := authn.Anonymous
	if u := os.Getenv("REGISTRY_USER"); u != "" {
		auth = authn.FromConfig(authn.AuthConfig{Username: u, Password: os.Getenv("REGISTRY_PASSWORD")})
	}
	if *dry {
		if *verify {
			if _, err := checkNotPublished(r, digest, remote.WithAuth(auth)); err != nil {
				return err
			}
		}
		if *check {
			if err := runCheckCommand(l, tree, logOut, stderr); err != nil {
				return err
			}
		}
		if tarFile != "" {
			fmt.Fprintf(logOut, "tar %s\n", tarFile)
		}
		fmt.Fprintf(logOut, "ref %s\ndigest %s\n", ref, digest)
		if *jsonOut {
			return emitJSON()
		}
		return nil
	}
	push, err := checkNotPublished(r, digest, remote.WithAuth(auth))
	if err != nil {
		return err
	}
	if !push {
		fmt.Fprintf(logOut, "%s is already published with this digest: nothing to push\ndigest %s\n", ref, digest)
		if *jsonOut {
			return emitJSON()
		}
		return nil
	}
	if err := remote.Write(r, img, remote.WithAuth(auth), remote.WithJobs(2)); err != nil {
		return fmt.Errorf("push failed: %w", err)
	}
	fmt.Fprintf(logOut, "pushed %s@%s\ndigest %s\n", ref, digest, digest)
	if *jsonOut {
		return emitJSON()
	}
	return nil
}

func writeTarFile(dst, tree string, files []string, mtime time.Time) error {
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	err = writeTar(f, tree, files, mtime)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// checkEnv builds the environment for a layer check: the layer env and defaults, and its PATH entries first.
func checkEnv(l *layerFile, dir string, base []string) []string {
	env := append([]string{}, base...)
	var paths []string
	for _, p := range l.Path {
		paths = append(paths, filepath.Join(dir, p))
	}
	for _, kv := range base {
		if v, ok := strings.CutPrefix(kv, "PATH="); ok {
			paths = append(paths, v)
		}
	}
	env = append(env, "PATH="+strings.Join(paths, ":"))
	for _, m := range []map[string]string{l.Env, l.Default} {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			env = append(env, k+"="+expand(m[k], dir))
		}
	}
	return env
}

// runLayerCheck unpacks a layer tar into a folder and runs the check command of layer.yaml on it, on this machine.
// The folder stands in for mountPath: a layer must be relocatable to its mount path only, so any folder works.
func runLayerCheck(args []string) error {
	fl := flag.NewFlagSet("layer-check", flag.ContinueOnError)
	spec := fl.String("spec", "", "path of layer.yaml")
	tarFile := fl.String("tar", "", "the layer tar written by `layer -dry-run`")
	work := fl.String("work", "", "scratch directory (default: $WORK; never /tmp)")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *spec == "" || *tarFile == "" {
		return errors.New("layer-check needs -spec and -tar")
	}
	text, err := os.ReadFile(*spec)
	if err != nil {
		return err
	}
	l, err := parseLayer(text)
	if err != nil {
		return fmt.Errorf("%s: %w", *spec, err)
	}
	scratch := *work
	if scratch == "" {
		scratch = os.Getenv("WORK")
	}
	if scratch == "" {
		return errors.New("set -work or WORK to a scratch folder (not /tmp)")
	}
	if scratch, err = filepath.Abs(scratch); err != nil {
		return err
	}
	if err := os.MkdirAll(scratch, 0o755); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(scratch, "check-"+l.Name+"-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	f, err := os.Open(*tarFile)
	if err != nil {
		return err
	}
	err = unpackTar(f, dir, 0)
	f.Close()
	if err != nil {
		return fmt.Errorf("unpack: %w", err)
	}
	return runCheckCommand(l, dir, os.Stdout, os.Stderr)
}

// runCheckCommand runs the check command of layer.yaml with dir standing in for mountPath, on this machine.
func runCheckCommand(l *layerFile, dir string, stdout, stderr io.Writer) error {
	cmdline := expand(l.Check, dir)
	fmt.Fprintf(stdout, "check: %s\n", cmdline)
	cmd := exec.Command("sh", "-c", cmdline)
	cmd.Env = checkEnv(l, dir, os.Environ())
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("check failed for layer %s: %w", l.Name, err)
	}
	fmt.Fprintf(stdout, "check ok for layer %s\n", l.Name)
	return nil
}

// runLayerInfo prints what the layer workflow needs from a layer.yaml, one `key=value` per line, as the tool parsed it:
// `scan` is `true` or `false` (YAML spellings such as `yes` or `True` are the same as `true`), and `mountPath` is checked.
func runLayerInfo(args []string) error {
	fl := flag.NewFlagSet("layer-info", flag.ContinueOnError)
	spec := fl.String("spec", "", "path of layer.yaml")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *spec == "" {
		return errors.New("layer-info needs -spec")
	}
	text, err := os.ReadFile(*spec)
	if err != nil {
		return err
	}
	l, err := parseLayer(text)
	if err != nil {
		return fmt.Errorf("%s: %w", *spec, err)
	}
	fmt.Printf("name=%s\nversion=%s\nmountPath=%s\nscan=%t\n", l.Name, l.Version, l.MountPath, l.Scan)
	return nil
}
