// data-images builds a data-only OCI image (FROM scratch, files only, no OS, no entrypoint) from a directory tree
// and pushes it to a registry without a Docker daemon or BuildKit. Each layer is a streamed, gzip-compressed tar,
// so nothing big is written to local disk.
//
// Manifest file (see README.md):
//
//	exclude <glob>     path segment glob; any file with a matching segment is dropped (repeatable). It matches a name at any depth:
//	                   `exclude Intermediate` drops every folder of that name. Prefer exclude-path.
//	exclude-path <glob>  anchored path glob, matched against the whole relative path of a file or folder (repeatable). A match drops
//	                   the file, or the folder and everything below it. `*` stays inside one name, `**` crosses folders, `?` is one
//	                   character, `{a,b}` is a choice. `Engine/DerivedDataCache` drops only that top-level folder.
//	include <path>     relative path prefix that wins over every exclude and exclude-path: the folder, its files and its subfolders
//	                   are kept although an exclude matches (repeatable; nothing else changes)
//	allow <file>       only the paths listed in <file> (one relative path per line) are included
//	layer <name>       starts a layer
//	<relative path>    file, symlink or directory prefix owned by the current layer; the longest prefix wins,
//	                   "." takes everything no other layer claims
package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/stream"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

const ownerID = 1000

const buildSummarySchemaVersion = 1

// buildSummary is the deterministic machine-readable JSON output emitted by
// `layer` and `append` when -json is set.
type buildSummary struct {
	SchemaVersion int    `json:"schema_version"`
	Command       string `json:"command"`
	TargetRef     string `json:"target_ref"`
	Digest        string `json:"digest"`
	PinnedRef     string `json:"pinned_ref"`
	Platform      string `json:"platform"`
	LayerCount    int    `json:"layer_count"`
	TotalBytes    int64  `json:"total_bytes"`
}

func writeBuildSummary(w io.Writer, s buildSummary) error {
	s.SchemaVersion = buildSummarySchemaVersion
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(s)
}

type layerSpec struct {
	name     string
	prefixes []string
	files    []string // relative paths of files and symlinks, sorted
	bytes    int64
}

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "data-images: "+format+"\n", a...)
	os.Exit(1)
}

func main() {
	// `layer`, `layer-check` and `layer-info` work on software layer images (layer.go), `append` adds one published layer to a published
	// image (append.go); anything else is the data-image tool below.
	if len(os.Args) > 1 && (os.Args[1] == "layer" || os.Args[1] == "layer-check" || os.Args[1] == "layer-info" || os.Args[1] == "append") {
		run := runLayer
		switch os.Args[1] {
		case "layer-check":
			run = runLayerCheck
		case "layer-info":
			run = runLayerInfo
		case "append":
			run = runAppend
		}
		if err := run(os.Args[2:]); err != nil {
			die("%v", err)
		}
		return
	}
	root := flag.String("root", "", "directory whose contents become the image root")
	manifest := flag.String("manifest", "", "layer manifest file")
	ref := flag.String("ref", "", "image reference to push, e.g. registry.example/repo:tag")
	label := flag.String("label", "", "comma-separated key=value image labels")
	dry := flag.Bool("dry-run", false, "list the layers and exit without pushing")
	level := flag.Int("level", gzip.BestSpeed, "gzip level")
	jobs := flag.Int("jobs", 3, "parallel layer uploads")
	flag.Parse()
	if *root == "" || *manifest == "" || (*ref == "" && !*dry) {
		die("need -root, -manifest and -ref (or -dry-run)")
	}
	layers, rules := parseManifest(*manifest)
	assign(*root, layers, rules)
	var total int64
	for _, l := range layers {
		fmt.Printf("layer %-22s %8d files %10.2f GiB\n", l.name, len(l.files), float64(l.bytes)/(1<<30))
		total += l.bytes
	}
	fmt.Printf("uncompressed total %.2f GiB\n", float64(total)/(1<<30))
	if *dry {
		return
	}

	img := mutate.MediaType(empty.Image, types.OCIManifestSchema1)
	img = mutate.ConfigMediaType(img, types.OCIConfigJSON)
	cfg := &v1.ConfigFile{Architecture: "amd64", OS: "linux", Config: v1.Config{Labels: map[string]string{}}}
	for _, kv := range strings.Split(*label, ",") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			cfg.Config.Labels[k] = v
		}
	}
	img, err := mutate.ConfigFile(img, cfg)
	if err != nil {
		die("%v", err)
	}
	var adds []mutate.Addendum
	for _, l := range layers {
		l := l
		sl := stream.NewLayer(tarReader(*root, l.files), stream.WithMediaType(types.OCILayer), stream.WithCompressionLevel(*level))
		adds = append(adds, mutate.Addendum{Layer: sl, History: v1.History{CreatedBy: "data-images layer " + l.name}})
	}
	img, err = mutate.Append(img, adds...)
	if err != nil {
		die("%v", err)
	}
	r, err := name.ParseReference(*ref)
	if err != nil {
		die("%v", err)
	}
	auth := authn.Anonymous
	if u := os.Getenv("REGISTRY_USER"); u != "" {
		auth = authn.FromConfig(authn.AuthConfig{Username: u, Password: os.Getenv("REGISTRY_PASSWORD")})
	}
	if err := remote.Write(r, img, remote.WithAuth(auth), remote.WithJobs(*jobs)); err != nil {
		die("push failed: %v", err)
	}
	d, _ := img.Digest()
	fmt.Printf("pushed %s@%s\n", *ref, d)
}

// manifestRules are the file rules of a manifest, besides its layers.
type manifestRules struct {
	excludes     []string        // segment globs
	excludePaths []*pathGlob     // anchored path globs
	includes     []string        // path prefixes that win over the excludes
	allow        map[string]bool // when not nil, only these paths
}

func parseManifest(p string) ([]*layerSpec, *manifestRules) {
	f, err := os.Open(p)
	if err != nil {
		die("%v", err)
	}
	defer f.Close()
	var layers []*layerSpec
	r := &manifestRules{}
	var cur *layerSpec
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "exclude-path "):
			g, err := newPathGlob(strings.TrimSpace(line[13:]))
			if err != nil {
				die("bad exclude-path: %s: %v", line, err)
			}
			r.excludePaths = append(r.excludePaths, g)
		case strings.HasPrefix(line, "exclude "):
			r.excludes = append(r.excludes, strings.TrimSpace(line[8:]))
		case strings.HasPrefix(line, "include "):
			inc := path.Clean(strings.TrimSpace(line[8:]))
			if inc == "." || inc == "/" || path.IsAbs(inc) || inc == ".." || strings.HasPrefix(inc, "../") {
				die("bad include path: %s", line)
			}
			r.includes = append(r.includes, inc)
		case strings.HasPrefix(line, "allow "):
			r.allow = map[string]bool{}
			af, err := os.Open(filepath.Join(filepath.Dir(p), strings.TrimSpace(line[6:])))
			if err != nil {
				die("%v", err)
			}
			s := bufio.NewScanner(af)
			s.Buffer(make([]byte, 1<<20), 1<<20)
			for s.Scan() {
				r.allow[path.Clean(s.Text())] = true
			}
			af.Close()
		case strings.HasPrefix(line, "layer "):
			cur = &layerSpec{name: strings.TrimSpace(line[6:])}
			layers = append(layers, cur)
		default:
			if cur == nil {
				die("path before first layer: %s", line)
			}
			cur.prefixes = append(cur.prefixes, path.Clean(line))
		}
	}
	return layers, r
}

func excluded(rel string, globs []string) bool {
	for _, seg := range strings.Split(rel, "/") {
		for _, g := range globs {
			if ok, _ := path.Match(g, seg); ok {
				return true
			}
		}
	}
	return false
}

// pathGlob is an anchored path pattern: `*` is any run of characters inside one name, `**` crosses folders, `?` is one
// character, `{a,b}` is a choice. The whole relative path (or one of its parent folders) must match.
type pathGlob struct {
	text string
	re   *regexp.Regexp
}

func newPathGlob(text string) (*pathGlob, error) {
	if text == "" || strings.HasPrefix(text, "/") || strings.HasSuffix(text, "/") || strings.Contains(text, "..") {
		return nil, errors.New("a path glob is relative, has no trailing slash and no `..`")
	}
	var b strings.Builder
	b.WriteString("^")
	braces := 0
	for i := 0; i < len(text); i++ {
		switch c := text[i]; c {
		case '*':
			if i+1 < len(text) && text[i+1] == '*' {
				b.WriteString(".*")
				i++
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		case '{':
			braces++
			b.WriteString("(?:")
		case '}':
			if braces == 0 {
				return nil, errors.New("unbalanced }")
			}
			braces--
			b.WriteString(")")
		case ',':
			if braces > 0 {
				b.WriteString("|")
			} else {
				b.WriteString(",")
			}
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	if braces != 0 {
		return nil, errors.New("unbalanced {")
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil, err
	}
	return &pathGlob{text: text, re: re}, nil
}

// matches is true when rel, or one of its parent folders, matches the glob.
func (g *pathGlob) matches(rel string) bool {
	for p := rel; p != "." && p != "/" && p != ""; p = path.Dir(p) {
		if g.re.MatchString(p) {
			return true
		}
	}
	return false
}

func (r *manifestRules) excludedPath(rel string) bool {
	if excluded(rel, r.excludes) {
		return true
	}
	for _, g := range r.excludePaths {
		if g.matches(rel) {
			return true
		}
	}
	return false
}

// skipped reports how the walk treats rel. A path under an include prefix is kept although an exclude matches. A folder
// above an include prefix is entered (its own files stay excluded), so the walk can reach the include. Every other path
// that matches an exclude is dropped, and a dropped folder is skipped whole.
func skipped(rel string, isDir bool, r *manifestRules) (drop, skipDir bool) {
	if !r.excludedPath(rel) {
		return false, false
	}
	for _, inc := range r.includes {
		if rel == inc || strings.HasPrefix(rel, inc+"/") {
			return false, false
		}
		if isDir && strings.HasPrefix(inc, rel+"/") {
			return true, false
		}
	}
	return true, isDir
}

func assign(root string, layers []*layerSpec, r *manifestRules) {
	owner := map[string]*layerSpec{}
	for _, l := range layers {
		for _, p := range l.prefixes {
			owner[p] = l
		}
	}
	find := func(rel string) *layerSpec {
		for p := rel; ; p = path.Dir(p) {
			if l, ok := owner[p]; ok {
				return l
			}
			if p == "." || p == "/" {
				return nil
			}
		}
	}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if drop, skipDir := skipped(rel, d.IsDir(), r); drop {
			if skipDir {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if r.allow != nil && !r.allow[rel] {
			return nil
		}
		l := find(rel)
		if l == nil {
			return nil
		}
		l.files = append(l.files, rel)
		if info, err := d.Info(); err == nil && info.Mode().IsRegular() {
			l.bytes += info.Size()
		}
		return nil
	})
	if err != nil {
		die("walk: %v", err)
	}
	for _, l := range layers {
		sort.Strings(l.files)
		if len(l.files) == 0 {
			die("layer %s is empty", l.name)
		}
	}
}

// tarReader streams the layer as a tar: parent directories first (once), then each file or symlink with owner
// 1000:1000, group/other read added, and setuid/setgid dropped.
func tarReader(root string, files []string) io.ReadCloser {
	pr, pw := io.Pipe()
	go func() {
		tw := tar.NewWriter(pw)
		seen := map[string]bool{}
		fail := func(err error) { pw.CloseWithError(err) }
		for _, rel := range files {
			var chain []string
			for d := path.Dir(rel); d != "." && !seen[d]; d = path.Dir(d) {
				chain = append([]string{d}, chain...)
				seen[d] = true
			}
			for _, d := range chain {
				di, err := os.Lstat(filepath.Join(root, d))
				if err != nil {
					fail(err)
					return
				}
				h := &tar.Header{Typeflag: tar.TypeDir, Name: d + "/", Mode: 0o755, Uid: ownerID, Gid: ownerID, ModTime: di.ModTime().Truncate(1e9), Format: tar.FormatPAX}
				if err := tw.WriteHeader(h); err != nil {
					fail(err)
					return
				}
			}
			full := filepath.Join(root, rel)
			fi, err := os.Lstat(full)
			if err != nil {
				fail(err)
				return
			}
			link := ""
			if fi.Mode()&fs.ModeSymlink != 0 {
				if link, err = os.Readlink(full); err != nil {
					fail(err)
					return
				}
			}
			h, err := tar.FileInfoHeader(fi, link)
			if err != nil {
				fail(err)
				return
			}
			h.Name = rel
			h.Uid, h.Gid, h.Uname, h.Gname = ownerID, ownerID, "", ""
			h.Mode = int64(fi.Mode().Perm()|0o444) & 0o777
			h.ModTime = fi.ModTime().Truncate(1e9)
			h.AccessTime, h.ChangeTime = time.Time{}, time.Time{}
			h.Format = tar.FormatPAX
			if fi.Mode().IsRegular() {
				fh, err := os.Open(full)
				if err != nil {
					fail(err)
					return
				}
				h.Size = fi.Size()
				if err := tw.WriteHeader(h); err != nil {
					fh.Close()
					fail(err)
					return
				}
				_, err = io.Copy(tw, io.LimitReader(fh, fi.Size()))
				fh.Close()
				if err != nil {
					fail(err)
					return
				}
			} else if err := tw.WriteHeader(h); err != nil {
				fail(err)
				return
			}
		}
		fail(tw.Close())
		pw.Close()
	}()
	return pr
}
