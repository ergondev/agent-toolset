package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/ulikunitz/xz"
)

func hexSum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// layerFiles are the files of the synthetic layer.
var layerFiles = map[string]string{
	"Engine/Intermediate/Build/BuildRules/UE5Rules.dll":                          "rules dll bytes",
	"Engine/Intermediate/Build/Linux/UnrealEditor/Inc/Core/UHT/Core.generated.h": "#pragma once\n",
	"Engine/Source/Developer/DerivedDataCache/DerivedDataCache.Build.cs":         "using UnrealBuildTool;\n",
}

type tarOpts struct {
	extra       []tar.Header // extra entries (with body "x" for files)
	owner       int
	fileMode    int64
	dirMode     int64
	skipFile    string
	tamper      string // a file whose content gets other bytes of the same size
	dupFile     string
	xattrFile   string            // a listed file whose header carries a SCHILY.xattr PAX record
	addFiles    map[string]string // listed files that are added to the list and the layer
	omitFolders bool
}

// makeLayer builds a layer tar and gzip in the form of the Job: new folders first, then the files sorted, owner 1000:1000.
func makeLayer(t *testing.T, files map[string]string, o tarOpts) (blob []byte, digest, diffid string) {
	t.Helper()
	if o.owner == 0 {
		o.owner = 1000
	}
	if o.fileMode == 0 {
		o.fileMode = 0o644
	}
	if o.dirMode == 0 {
		o.dirMode = 0o755
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	dirs := map[string]bool{}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
		for d := path.Dir(n); d != "."; d = path.Dir(d) {
			dirs[d] = true
		}
	}
	sort.Strings(names)
	var dl []string
	for d := range dirs {
		dl = append(dl, d)
	}
	sort.Strings(dl)
	if !o.omitFolders {
		for _, d := range dl {
			if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: d + "/", Mode: o.dirMode, Uid: o.owner, Gid: o.owner, Format: tar.FormatPAX}); err != nil {
				t.Fatal(err)
			}
		}
	}
	write := func(n, body string) {
		h := &tar.Header{Typeflag: tar.TypeReg, Name: n, Mode: o.fileMode, Size: int64(len(body)), Uid: o.owner, Gid: o.owner, Format: tar.FormatPAX}
		if n == o.xattrFile {
			h.PAXRecords = map[string]string{"SCHILY.xattr.security.capability": "x"}
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	for _, n := range names {
		if n == o.skipFile {
			continue
		}
		body := files[n]
		if n == o.tamper {
			body = strings.ToUpper(body)
		}
		write(n, body)
		if n == o.dupFile {
			write(n, body)
		}
	}
	for _, h := range o.extra {
		h.Format = tar.FormatPAX
		if h.Uid == 0 && h.Gid == 0 {
			h.Uid, h.Gid = 1000, 1000
		}
		if h.Typeflag == tar.TypeReg {
			h.Size = 1
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			tw.Write([]byte("x"))
		}
	}
	tw.Close()
	diff := sha256.Sum256(buf.Bytes())
	var zb bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&zb, gzip.BestCompression)
	zw.Write(buf.Bytes())
	zw.Close()
	d := sha256.Sum256(zb.Bytes())
	return zb.Bytes(), "sha256:" + hex.EncodeToString(d[:]), "sha256:" + hex.EncodeToString(diff[:])
}

func listText(files map[string]string) []byte {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		fmt.Fprintf(&b, "%s\t%d\t%08x\n", n, len(files[n]), crc32.ChecksumIEEE([]byte(files[n])))
	}
	return []byte(b.String())
}

func writeXZ(t *testing.T, path string, data []byte) {
	t.Helper()
	var b bytes.Buffer
	w, err := xz.NewWriter(&b)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(data)
	w.Close()
	if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// spy counts the requests of a registry.
type spy struct {
	mu   sync.Mutex
	log  []string
	h    http.Handler
	hide string // a blob digest that a HEAD in the engine repository never finds (the in-memory registry keeps blobs in one global map)
}

func (s *spy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.log = append(s.log, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
	hide := s.hide
	s.mu.Unlock()
	if hide != "" && r.Method == http.MethodHead && r.URL.Path == "/v2/data-image/blobs/"+hide {
		http.NotFound(w, r)
		return
	}
	// The in-memory registry does not implement a blob mount. zot does: it answers 201 when the source repository holds the blob.
	if hide != "" && r.Method == http.MethodPost && r.URL.Path == "/v2/data-image/blobs/uploads/" &&
		r.URL.Query().Get("mount") == hide && r.URL.Query().Get("from") == "example/delta-layer" {
		w.Header().Set("Docker-Content-Digest", hide)
		w.Header().Set("Location", "/v2/data-image/blobs/"+hide)
		w.WriteHeader(http.StatusCreated)
		return
	}
	s.h.ServeHTTP(w, r)
}

func (s *spy) lines(contains string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, l := range s.log {
		if strings.Contains(l, contains) {
			out = append(out, l)
		}
	}
	return out
}

func (s *spy) count(method, contains string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, l := range s.log {
		if strings.HasPrefix(l, method+" ") && strings.Contains(l, contains) {
			n++
		}
	}
	return n
}

type fixture struct {
	t        *testing.T
	host     string
	spy      *spy
	base     v1.Image
	spec     *appendSpec
	specPath string
	listPath string
	files    map[string]string
	dir      string
}

func quiet() http.Handler { return registry.New(registry.Logger(nilLogger())) }

// newFixture publishes an OCI base image (two layers) and the artefact (one layer) to an in-memory registry and writes the spec
// and the list.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	sp := &spy{h: quiet()}
	srv := httptest.NewServer(sp)
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "http://")
	base, err := random.Image(2048, 2)
	if err != nil {
		t.Fatal(err)
	}
	base = mutate.MediaType(base, types.OCIManifestSchema1)
	base = mutate.ConfigMediaType(base, types.OCIConfigJSON)
	cfg, _ := base.ConfigFile()
	cfg = cfg.DeepCopy()
	cfg.OS, cfg.Architecture = "linux", "amd64"
	if base, err = mutate.ConfigFile(base, cfg); err != nil {
		t.Fatal(err)
	}
	bref, _ := name.ParseReference(host+"/data-image:1.0.0", name.Insecure)
	if err := remote.Write(bref, base); err != nil {
		t.Fatal(err)
	}
	bd, _ := base.Digest()
	f := &fixture{t: t, host: host, spy: sp, base: base, files: layerFiles, dir: t.TempDir()}
	f.publishArtefact(tarOpts{})
	f.listPath = filepath.Join(f.dir, "r1.files.tsv.xz")
	f.specPath = filepath.Join(f.dir, "r1.yaml")
	f.spec.Base = "registry.example/data-image:1.0.0@" + bd.String()
	f.write()
	return f
}

// publishArtefact builds a layer, pushes it as the artefact and sets the pins of the spec.
func (f *fixture) publishArtefact(o tarOpts) {
	f.t.Helper()
	blob, digest, diffid := makeLayer(f.t, f.files, o)
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(blob)), nil },
		tarball.WithMediaType(types.OCILayer))
	if err != nil {
		f.t.Fatal(err)
	}
	if got, _ := layer.Digest(); got.String() != digest {
		f.t.Fatalf("test layer digest %s != %s", got, digest) // the gzip bytes are the pushed bytes
	}
	art := mutate.MediaType(empty.Image, types.OCIManifestSchema1)
	art = mutate.ConfigMediaType(art, types.OCIConfigJSON)
	art, err = mutate.Append(art, mutate.Addendum{Layer: layer, Annotations: map[string]string{
		"dev.ergondev.layer.diffid":      diffid,
		"dev.ergondev.layer.files":       fmt.Sprint(len(f.files)),
		"dev.ergondev.layer.bytes":       fmt.Sprint(totalBytes(f.files)),
		"dev.ergondev.layer.list-sha256": hexSum(listText(f.files)),
	}})
	if err != nil {
		f.t.Fatal(err)
	}
	aref, _ := name.ParseReference(f.host+"/example/delta-layer:1.0.0", name.Insecure)
	if err := remote.Write(aref, art); err != nil {
		f.t.Fatal(err)
	}
	ad, _ := art.Digest()
	if f.spec == nil {
		f.spec = &appendSpec{Tag: "1.0.0-r1"}
		f.spec.Artefact.Repository = "example/delta-layer"
	}
	f.spec.Artefact.Digest = ad.String()
	f.spec.Layer.Digest, f.spec.Layer.DiffID = digest, diffid
	f.spec.Layer.Files, f.spec.Layer.Bytes = len(f.files), totalBytes(f.files)
	f.spec.Layer.ListSHA256 = hexSum(listText(f.files))
}

func totalBytes(files map[string]string) int64 {
	var n int64
	for _, b := range files {
		n += int64(len(b))
	}
	return n
}

func (f *fixture) write() {
	f.t.Helper()
	writeXZ(f.t, f.listPath, listText(f.files))
	text := fmt.Sprintf("base: %s\ntag: %s\nartefact:\n  repository: %s\n  digest: %s\nlayer:\n  digest: %s\n  diffid: %s\n  files: %d\n  bytes: %d\n  list_sha256: %s\n",
		f.spec.Base, f.spec.Tag, f.spec.Artefact.Repository, f.spec.Artefact.Digest, f.spec.Layer.Digest, f.spec.Layer.DiffID,
		f.spec.Layer.Files, f.spec.Layer.Bytes, f.spec.Layer.ListSHA256)
	if err := os.WriteFile(f.specPath, []byte(text), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) args(extra ...string) []string {
	return append(append([]string{}, extra...), "-spec", f.specPath, "-list", f.listPath, "-registry", f.host, "-insecure")
}

func TestAppendSpecRefusals(t *testing.T) {
	f := newFixture(t)
	good := *f.spec
	if err := good.validate(); err != nil {
		t.Fatalf("the good spec: %v", err)
	}
	cases := map[string]func(s *appendSpec){
		"base without a digest":     func(s *appendSpec) { s.Base = "registry.example/data-image:1.0.0" },
		"new tag is the base tag":   func(s *appendSpec) { s.Tag = "1.0.0" },
		"bad tag":                   func(s *appendSpec) { s.Tag = "bad tag" },
		"artefact by tag":           func(s *appendSpec) { s.Artefact.Digest = "5.9.0-preview1" },
		"artefact digest too short": func(s *appendSpec) { s.Artefact.Digest = "sha256:abc" },
		"artefact repository empty": func(s *appendSpec) { s.Artefact.Repository = "" },
		"artefact repository tag":   func(s *appendSpec) { s.Artefact.Repository = "example/x:tag" },
		"layer digest bad":          func(s *appendSpec) { s.Layer.Digest = "sha256:zz" },
		"layer diffid bad":          func(s *appendSpec) { s.Layer.DiffID = "" },
		"list hash bad":             func(s *appendSpec) { s.Layer.ListSHA256 = "ABC" },
		"no files":                  func(s *appendSpec) { s.Layer.Files = 0 },
		"no bytes":                  func(s *appendSpec) { s.Layer.Bytes = 0 },
	}
	for label, mut := range cases {
		s := good
		mut(&s)
		if err := s.validate(); err == nil {
			t.Errorf("%s: the spec was accepted", label)
		}
	}
	if _, err := parseAppendSpec([]byte("base: x\nunknown: 1\n")); err == nil {
		t.Error("an unknown key was accepted")
	}
}

func TestReadListChecksHashCountAndNames(t *testing.T) {
	f := newFixture(t)
	if _, dirs, err := readList(f.listPath, f.spec); err != nil || !dirs["Engine/Source/Developer"] || dirs["Engine/Source/Developer/DerivedDataCache/DerivedDataCache.Build.cs"] {
		t.Fatalf("good list: %v %v", err, dirs)
	}
	bad := *f.spec
	bad.Layer.ListSHA256 = strings.Repeat("0", 64)
	if _, _, err := readList(f.listPath, &bad); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Errorf("a list with another hash: %v", err)
	}
	bad = *f.spec
	bad.Layer.Files++
	if _, _, err := readList(f.listPath, &bad); err == nil || !strings.Contains(err.Error(), "files") {
		t.Errorf("a list with another count: %v", err)
	}
	bad = *f.spec
	bad.Layer.Bytes++
	if _, _, err := readList(f.listPath, &bad); err == nil {
		t.Error("a list with another byte count was accepted")
	}
	for label, line := range map[string]string{
		"a parent segment": "Engine/../x\t1\t00000000\n", "a leading slash": "/Engine/x\t1\t00000000\n",
		"a backslash": "Engine\\x\t1\t00000000\n", "an empty segment": "Engine//x\t1\t00000000\n",
		"a bad size": "Engine/x\tabc\t00000000\n", "a bad crc": "Engine/x\t1\tzz\n", "two fields": "Engine/x\t1\n",
	} {
		p := filepath.Join(t.TempDir(), "l.tsv")
		os.WriteFile(p, []byte(line), 0o644)
		s := *f.spec
		s.Layer.ListSHA256 = hexSum([]byte(line))
		if _, _, err := readList(p, &s); err == nil {
			t.Errorf("%s: the list was accepted", label)
		}
	}
	dup := "Engine/x\t1\t00000000\nEngine/x\t1\t00000000\n"
	p := filepath.Join(t.TempDir(), "d.tsv")
	os.WriteFile(p, []byte(dup), 0o644)
	s := *f.spec
	s.Layer.ListSHA256 = hexSum([]byte(dup))
	if _, _, err := readList(p, &s); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("a file listed twice: %v", err)
	}
}

func TestVerifyLayerAcceptsTheGoodLayerAndRefusesEveryDeviation(t *testing.T) {
	f := newFixture(t)
	entries, dirs, err := readList(f.listPath, f.spec)
	if err != nil {
		t.Fatal(err)
	}
	check := func(o tarOpts, mutateSpec func(s *appendSpec)) error {
		files, ents, ds := f.files, entries, dirs
		if len(o.addFiles) > 0 { // the extra files are listed too: the list is not what refuses them
			files, ents, ds = map[string]string{}, map[string]listEntry{}, map[string]bool{}
			for n, b := range f.files {
				files[n] = b
			}
			for n, e := range entries {
				ents[n] = e
			}
			for d := range dirs {
				ds[d] = true
			}
			for n, b := range o.addFiles {
				files[n] = b
				ents[n] = listEntry{size: int64(len(b)), crc: crc32.ChecksumIEEE([]byte(b))}
				for d := path.Dir(n); d != "."; d = path.Dir(d) {
					ds[d] = true
				}
			}
		}
		blob, digest, diffid := makeLayer(t, files, o)
		s := *f.spec
		s.Layer.Digest, s.Layer.DiffID = digest, diffid
		s.Layer.Files, s.Layer.Bytes = len(ents), totalBytes(files)
		if mutateSpec != nil {
			mutateSpec(&s)
		}
		_, _, err := verifyLayer(bytes.NewReader(blob), &s, ents, ds)
		return err
	}
	if err := check(tarOpts{}, nil); err != nil {
		t.Fatalf("the good layer: %v", err)
	}
	someFile := "Engine/Intermediate/Build/BuildRules/UE5Rules.dll"
	cases := map[string]struct {
		o tarOpts
		m func(s *appendSpec)
	}{
		"a file that is not in the list":         {o: tarOpts{extra: []tar.Header{{Typeflag: tar.TypeReg, Name: "Engine/Binaries/Linux/UnrealEditor", Mode: 0o644}}}},
		"a path that escapes":                    {o: tarOpts{extra: []tar.Header{{Typeflag: tar.TypeReg, Name: "../../etc/x", Mode: 0o644}}}},
		"a symlink":                              {o: tarOpts{extra: []tar.Header{{Typeflag: tar.TypeSymlink, Name: "Engine/Intermediate/link", Linkname: "/etc/passwd", Mode: 0o777}}}},
		"a hard link":                            {o: tarOpts{extra: []tar.Header{{Typeflag: tar.TypeLink, Name: "Engine/Intermediate/h", Linkname: someFile, Mode: 0o644}}}},
		"a folder that is not above a file":      {o: tarOpts{extra: []tar.Header{{Typeflag: tar.TypeDir, Name: "Engine/Plugins/", Mode: 0o755}}}},
		"another owner":                          {o: tarOpts{owner: 1001}},
		"another file mode":                      {o: tarOpts{fileMode: 0o4755}},
		"an executable file":                     {o: tarOpts{fileMode: 0o755}},
		"another folder mode":                    {o: tarOpts{dirMode: 0o700}},
		"a changed file (same size)":             {o: tarOpts{tamper: someFile}},
		"a missing file":                         {o: tarOpts{skipFile: someFile}},
		"a file twice":                           {o: tarOpts{dupFile: someFile}},
		"an extended attribute on a listed file": {o: tarOpts{xattrFile: someFile}},
		"a whiteout name that the list holds":    {o: tarOpts{addFiles: map[string]string{"Engine/Intermediate/Build/Linux/.wh.gone": "x"}}},
		"another layer digest in the spec":       {m: func(s *appendSpec) { s.Layer.Digest = "sha256:" + strings.Repeat("1", 64) }},
		"another diff ID in the spec":            {m: func(s *appendSpec) { s.Layer.DiffID = "sha256:" + strings.Repeat("2", 64) }},
		"another byte count in the spec":         {m: func(s *appendSpec) { s.Layer.Bytes++ }},
	}
	for label, c := range cases {
		if err := check(c.o, c.m); err == nil {
			t.Errorf("%s: the layer was accepted", label)
		}
	}
	if _, _, err := verifyLayer(strings.NewReader("not gzip"), f.spec, entries, dirs); err == nil {
		t.Error("a blob that is not gzip was accepted")
	}
	if err := check(tarOpts{omitFolders: true}, nil); err != nil {
		t.Errorf("a layer with no folder entries is fine (the registry makes folders): %v", err)
	}
}

func TestRunAppendDryRunPublishRerunAndNeverOverwrite(t *testing.T) {
	f := newFixture(t)
	f.spy.hide = f.spec.Layer.Digest
	if err := runAppend(f.args("-dry-run")); err != nil {
		t.Fatalf("dry run: %v", err)
	}
	target, _ := name.ParseReference(f.host+"/data-image:1.0.0-r1", name.Insecure)
	if _, err := remote.Head(target); err == nil {
		t.Fatal("a dry run pushed the tag")
	}
	if err := runAppend(f.args()); err != nil {
		t.Fatalf("publish: %v", err)
	}
	img, err := remote.Image(target)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := img.Manifest()
	bm, _ := f.base.Manifest()
	if len(m.Layers) != len(bm.Layers)+1 || m.MediaType != types.OCIManifestSchema1 {
		t.Fatalf("pushed manifest: %d layers, %s", len(m.Layers), m.MediaType)
	}
	for i := range bm.Layers {
		if m.Layers[i].Digest != bm.Layers[i].Digest {
			t.Fatalf("base layer %d changed", i)
		}
	}
	if m.Layers[len(m.Layers)-1].Digest.String() != f.spec.Layer.Digest {
		t.Fatal("the new layer is not the pinned layer")
	}
	cfg, _ := img.ConfigFile()
	if n := len(cfg.RootFS.DiffIDs); cfg.RootFS.DiffIDs[n-1].String() != f.spec.Layer.DiffID {
		t.Fatal("the config does not end with the pinned diff ID")
	}
	// The runner must not upload the layer blob: the registry mounts it from the artefact repository. The spy hides the blob from HEAD in
	// the engine repository, so the library has to ask for a mount. Exactly one upload request is a mount request with the layer
	// digest and the artefact repository as the source; no upload request carries the layer digest for the engine repository.
	hex := strings.TrimPrefix(f.spec.Layer.Digest, "sha256:")
	var mounts []string
	for _, l := range f.spy.lines("POST /v2/data-image/blobs/uploads/") {
		if strings.Contains(l, "mount=sha256%3A"+hex) && strings.Contains(l, "from=example%2Fdelta-layer") {
			mounts = append(mounts, l)
		}
	}
	if len(mounts) != 1 {
		t.Errorf("want exactly one mount request for the layer blob, got %d: %v", len(mounts), f.spy.lines("blobs/uploads"))
	}
	for _, l := range f.spy.lines("/v2/data-image/blobs/uploads/") {
		if strings.HasPrefix(l, "PUT ") && strings.Contains(l, hex) {
			t.Errorf("the layer blob was uploaded, not mounted: %s", l)
		}
	}
	// the same run again is a rerun
	if err := runAppend(f.args()); err != nil {
		t.Fatalf("rerun: %v", err)
	}
	// another layer under the same tag is refused
	f.files = map[string]string{"Engine/Intermediate/Build/BuildRules/UE5Rules.dll": "other content"}
	f.publishArtefact(tarOpts{})
	f.write()
	err = runAppend(f.args())
	if err == nil || !strings.Contains(err.Error(), "never overwritten") {
		t.Fatalf("want a refusal to overwrite, got %v", err)
	}
}

func TestRunAppendRefusesAnArtefactThatDoesNotMatchThePins(t *testing.T) {
	f := newFixture(t)
	good := *f.spec
	cases := map[string]func(s *appendSpec){
		"another artefact digest": func(s *appendSpec) { s.Artefact.Digest = "sha256:" + strings.Repeat("3", 64) },
		"another layer digest":    func(s *appendSpec) { s.Layer.Digest = "sha256:" + strings.Repeat("4", 64) },
		"another diff ID":         func(s *appendSpec) { s.Layer.DiffID = "sha256:" + strings.Repeat("5", 64) },
		"another list hash":       func(s *appendSpec) { s.Layer.ListSHA256 = strings.Repeat("6", 64) },
		"a base that is not there": func(s *appendSpec) {
			s.Base = "registry.example/data-image:1.0.0@sha256:" + strings.Repeat("7", 64)
		},
	}
	for label, mut := range cases {
		*f.spec = good
		mut(f.spec)
		f.write()
		if err := runAppend(f.args("-dry-run")); err == nil {
			t.Errorf("%s: the run was accepted", label)
		}
	}
	*f.spec = good
	f.write()
	if err := runAppend(f.args("-dry-run")); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func TestCheckResultIsAnImageVolumeThatOnlyAddsTheOneLayer(t *testing.T) {
	f := newFixture(t)
	_, art, _, err := f.spec.refs(f.host, true)
	if err != nil {
		t.Fatal(err)
	}
	res, err := buildAppended(f.base, art, f.spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkResult(f.base, res, f.spec); err != nil {
		t.Fatalf("a good result: %v", err)
	}
	if err := checkResult(f.base, mutate.MediaType(res, types.DockerManifestSchema2), f.spec); err == nil || !strings.Contains(err.Error(), "image volume") {
		t.Errorf("a Docker manifest: %v", err)
	}
	other := *f.spec
	other.Layer.Digest = "sha256:" + strings.Repeat("8", 64)
	if err := checkResult(f.base, res, &other); err == nil {
		t.Error("a result with another new layer was accepted")
	}
	other = *f.spec
	other.Layer.DiffID = "sha256:" + strings.Repeat("9", 64)
	if err := checkResult(f.base, res, &other); err == nil || !strings.Contains(err.Error(), "diff ID") {
		t.Errorf("another diff ID: %v", err)
	}
	cfg, _ := res.ConfigFile()
	cfg = cfg.DeepCopy()
	cfg.OS = "windows"
	bad, _ := mutate.ConfigFile(res, cfg)
	if err := checkResult(f.base, bad, f.spec); err == nil || !strings.Contains(err.Error(), "linux/amd64") {
		t.Errorf("a windows config: %v", err)
	}
	layers, _ := f.base.Layers()
	short, _ := mutate.Append(mutate.MediaType(mutate.ConfigMediaType(emptyLinux(t), types.OCIConfigJSON), types.OCIManifestSchema1), mutate.Addendum{Layer: layers[0]})
	if _, err := buildAppended(short, art, f.spec); err != nil {
		t.Fatal(err)
	}
	extra, _ := buildAppended(short, art, f.spec)
	if err := checkResult(f.base, extra, f.spec); err == nil || !strings.Contains(err.Error(), "layers") {
		t.Errorf("a result with a missing base layer: %v", err)
	}
}

func emptyLinux(t *testing.T) v1.Image {
	t.Helper()
	img, err := random.Image(16, 0)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := img.ConfigFile()
	cfg = cfg.DeepCopy()
	cfg.OS, cfg.Architecture = "linux", "amd64"
	img, _ = mutate.ConfigFile(img, cfg)
	return img
}
