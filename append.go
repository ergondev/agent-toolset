// `append` adds one layer to a published data image, by digest. The layer is not built here: an earlier build job created it
// and published it as an OCI artefact. This command takes that artefact by digest, checks it against the pins of a spec in Git,
// and writes a new tag of the target image: the layers of the base image and the artefact layer on top. The big blobs are not
// copied through the runner: the registry mounts the layer blob from the artefact repository into the target repository.
//
//	data-images append -spec <layer-rules/<tag>.yaml> [-list <files.tsv.xz>] [-registry HOST] [-insecure] [-dry-run]
//
// What it checks, and what each check stops:
//   - the base is named by digest, and the artefact is named by digest (a tag could move);
//   - the artefact manifest has exactly one layer, with the pinned layer digest, diff ID, file count, byte count and list hash;
//   - the committed list (name, size, CRC-32 per file) has the pinned SHA-256, file count and byte count;
//   - the layer blob is read once: its SHA-256 equals the layer digest, the SHA-256 of the tar equals the diff ID, every tar entry is a
//     listed file with the listed size and CRC-32 (or a folder above one), the owner is 1000:1000 and the modes are 0755 and 0644,
//     and every listed file is there once. Per-file SHA-256 values are not pinned: the CRC-32 comes from the upstream archive, and the layer
//     digest pins the whole content;
//   - the result is an OCI image manifest with the base layers first and exactly one new layer (the pinned one), valid as an image
//     volume (checked without reading the base layers);
//   - the tool never overwrites a tag (the registry does not enforce it): an existing tag with the same digest is a rerun, another
//     digest is an error;
//   - the tar has no extended attributes and no whiteout name (.wh.*): an overlay would read a whiteout as a delete of a lower file.
package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/ulikunitz/xz"
	"gopkg.in/yaml.v3"
)

var (
	tagRE          = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	sha256DigestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

type appendSpec struct {
	Base     string `yaml:"base"` // repo:tag@sha256:<digest> of the published base image
	Tag      string `yaml:"tag"`  // the new tag, in the repository of the base
	Artefact struct {
		Repository string `yaml:"repository"` // the repository of the artefact, in the registry of the base
		Digest     string `yaml:"digest"`     // the manifest digest, never a tag
	} `yaml:"artefact"`
	Layer struct {
		Digest     string `yaml:"digest"`      // compressed blob
		DiffID     string `yaml:"diffid"`      // SHA-256 of the tar
		Files      int    `yaml:"files"`       // regular files
		Bytes      int64  `yaml:"bytes"`       // their bytes
		ListSHA256 string `yaml:"list_sha256"` // of the committed list file (uncompressed)
	} `yaml:"layer"`
}

func parseAppendSpec(data []byte) (*appendSpec, error) {
	var s appendSpec
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("spec: %w", err)
	}
	return &s, s.validate()
}

func (s *appendSpec) validate() error {
	ref, err := name.ParseReference(s.Base)
	if err != nil {
		return fmt.Errorf("base: %w", err)
	}
	if _, ok := ref.(name.Digest); !ok || !strings.Contains(s.Base, "@sha256:") {
		return fmt.Errorf("base %q must name the image by digest (repo:tag@sha256:...): a moving tag would change the result", s.Base)
	}
	if !tagRE.MatchString(s.Tag) {
		return fmt.Errorf("tag %q is not a valid tag", s.Tag)
	}
	if tagOf(s.Base) == s.Tag {
		return fmt.Errorf("tag %q is the tag of the base: a tag is never overwritten", s.Tag)
	}
	if s.Artefact.Repository == "" || strings.ContainsAny(s.Artefact.Repository, " :@") {
		return fmt.Errorf("artefact.repository %q is not a repository name", s.Artefact.Repository)
	}
	if !sha256DigestRE.MatchString(s.Artefact.Digest) {
		return fmt.Errorf("artefact.digest %q must be sha256:<64 hex digits>: a tag could move", s.Artefact.Digest)
	}
	if !sha256DigestRE.MatchString(s.Layer.Digest) || !sha256DigestRE.MatchString(s.Layer.DiffID) {
		return errors.New("layer.digest and layer.diffid must be sha256:<64 hex digits>")
	}
	if len(s.Layer.ListSHA256) != 64 || strings.Trim(s.Layer.ListSHA256, "0123456789abcdef") != "" {
		return errors.New("layer.list_sha256 must be 64 lower case hex digits")
	}
	if s.Layer.Files <= 0 || s.Layer.Bytes <= 0 {
		return errors.New("layer.files and layer.bytes must be positive")
	}
	return nil
}

// tagOf returns the tag part of repo:tag@sha256:..., or "" when there is none.
func tagOf(base string) string {
	head, _, _ := strings.Cut(base, "@")
	i := strings.LastIndex(head, ":")
	if i < 0 || strings.Contains(head[i:], "/") {
		return ""
	}
	return head[i+1:]
}

// refs gives the base (by digest), the artefact (by digest) and the target tag. A non-empty registryHost replaces the registry of the
// spec (the in-cluster endpoint). The digests are kept.
func (s *appendSpec) refs(registryHost string, insecure bool) (base, art name.Digest, target name.Tag, err error) {
	var opts []name.Option
	if insecure {
		opts = append(opts, name.Insecure)
	}
	orig, err := name.ParseReference(s.Base)
	if err != nil {
		return base, art, target, err
	}
	host := orig.Context().RegistryStr()
	if registryHost != "" {
		host = registryHost
	}
	if base, err = name.NewDigest(host+"/"+orig.Context().RepositoryStr()+"@"+orig.(name.Digest).DigestStr(), opts...); err != nil {
		return
	}
	if art, err = name.NewDigest(host+"/"+s.Artefact.Repository+"@"+s.Artefact.Digest, opts...); err != nil {
		return
	}
	target, err = name.NewTag(base.Context().Name()+":"+s.Tag, opts...)
	return
}

// listEntry is one line of the committed list: the file name, its size and its CRC-32 in the upstream archive.
type listEntry struct {
	size int64
	crc  uint32
}

// readList reads the committed list (xz, or plain when the name does not end in .xz), checks its SHA-256, file count and byte count
// against the spec, and returns the entries and the folders above them.
func readList(file string, s *appendSpec) (map[string]listEntry, map[string]bool, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	var r io.Reader = bufio.NewReaderSize(f, 1<<20)
	if strings.HasSuffix(file, ".xz") {
		if r, err = xz.NewReader(r); err != nil {
			return nil, nil, err
		}
	}
	h := sha256.New()
	sc := bufio.NewScanner(io.TeeReader(r, h))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	entries := map[string]listEntry{}
	dirs := map[string]bool{}
	var total int64
	for sc.Scan() {
		parts := strings.Split(sc.Text(), "\t")
		if len(parts) != 3 {
			return nil, nil, fmt.Errorf("list line %q: want name, size and CRC-32", sc.Text())
		}
		n := parts[0]
		if n == "" || strings.HasPrefix(n, "/") || strings.Contains(n, "\\") || strings.Contains(n, "\x00") {
			return nil, nil, fmt.Errorf("list: unsafe name %q", n)
		}
		for _, seg := range strings.Split(n, "/") {
			if seg == "" || seg == "." || seg == ".." {
				return nil, nil, fmt.Errorf("list: unsafe name %q", n)
			}
		}
		size, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil || size < 0 {
			return nil, nil, fmt.Errorf("list line %q: bad size", sc.Text())
		}
		crc, err := strconv.ParseUint(parts[2], 16, 32)
		if err != nil {
			return nil, nil, fmt.Errorf("list line %q: bad CRC-32", sc.Text())
		}
		if _, dup := entries[n]; dup {
			return nil, nil, fmt.Errorf("list: %s is listed twice", n)
		}
		entries[n] = listEntry{size: size, crc: uint32(crc)}
		total += size
		for d := path.Dir(n); d != "."; d = path.Dir(d) {
			dirs[d] = true
		}
	}
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}
	if _, err := io.Copy(io.Discard, r); err != nil { // the scanner may stop before the end of the stream
		return nil, nil, err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != s.Layer.ListSHA256 {
		return nil, nil, fmt.Errorf("the list has SHA-256 %s, the spec pins %s", got, s.Layer.ListSHA256)
	}
	if len(entries) != s.Layer.Files || total != s.Layer.Bytes {
		return nil, nil, fmt.Errorf("the list has %d files and %d bytes, the spec pins %d and %d", len(entries), total, s.Layer.Files, s.Layer.Bytes)
	}
	return entries, dirs, nil
}

// artefactLayer reads the artefact manifest by digest and checks it against the spec: one layer, the pinned digest and annotations.
func artefactLayer(art name.Digest, s *appendSpec, opts ...remote.Option) (v1.Descriptor, error) {
	desc, err := remote.Get(art, opts...)
	if err != nil {
		return v1.Descriptor{}, fmt.Errorf("read the artefact %s: %w", art, err)
	}
	if desc.Digest.String() != s.Artefact.Digest {
		return v1.Descriptor{}, fmt.Errorf("the artefact manifest has digest %s, the spec pins %s", desc.Digest, s.Artefact.Digest)
	}
	m, err := v1.ParseManifest(bytes.NewReader(desc.Manifest))
	if err != nil {
		return v1.Descriptor{}, err
	}
	if len(m.Layers) != 1 {
		return v1.Descriptor{}, fmt.Errorf("the artefact has %d layers, want exactly one", len(m.Layers))
	}
	l := m.Layers[0]
	if l.MediaType != types.OCILayer {
		return v1.Descriptor{}, fmt.Errorf("the artefact layer has media type %s, want %s", l.MediaType, types.OCILayer)
	}
	if l.Digest.String() != s.Layer.Digest {
		return v1.Descriptor{}, fmt.Errorf("the artefact layer has digest %s, the spec pins %s", l.Digest, s.Layer.Digest)
	}
	want := map[string]string{
		"dev.ergondev.layer.diffid":      s.Layer.DiffID,
		"dev.ergondev.layer.files":       strconv.Itoa(s.Layer.Files),
		"dev.ergondev.layer.bytes":       strconv.FormatInt(s.Layer.Bytes, 10),
		"dev.ergondev.layer.list-sha256": s.Layer.ListSHA256,
	}
	for k, v := range want {
		if l.Annotations[k] != v {
			return v1.Descriptor{}, fmt.Errorf("artefact annotation %s is %q, the spec pins %q", k, l.Annotations[k], v)
		}
	}
	return l, nil
}

// teeHash copies r to w and hashes what it reads.
type hashReader struct {
	r io.Reader
	h hash.Hash
	n int64
}

func (t *hashReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	t.h.Write(p[:n])
	t.n += int64(n)
	return n, err
}

// verifyLayer reads the compressed layer once and checks everything that the spec pins and the list gives.
func verifyLayer(compressed io.Reader, s *appendSpec, entries map[string]listEntry, dirs map[string]bool) (blobBytes, tarBytes int64, err error) {
	comp := &hashReader{r: compressed, h: sha256.New()}
	gz, err := gzip.NewReader(comp)
	if err != nil {
		return 0, 0, fmt.Errorf("the layer is not gzip: %w", err)
	}
	un := &hashReader{r: gz, h: sha256.New()}
	tr := tar.NewReader(un)
	seen := map[string]bool{}
	var files int
	var total int64
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, 0, fmt.Errorf("the layer tar: %w", err)
		}
		if h.Uid != 1000 || h.Gid != 1000 {
			return 0, 0, fmt.Errorf("%s: owner %d:%d, want 1000:1000", h.Name, h.Uid, h.Gid)
		}
		n := strings.TrimSuffix(h.Name, "/")
		// extended attributes could carry capabilities or security labels, and a name that starts with .wh. is a whiteout, which an
		// overlay reads as "delete this file of a lower layer"
		if len(h.Xattrs) > 0 { //nolint:staticcheck // the old field is where a PAX xattr lands in some readers
			return 0, 0, fmt.Errorf("%s: extended attributes are not allowed in the layer", h.Name)
		}
		for k := range h.PAXRecords {
			if strings.HasPrefix(k, "SCHILY.xattr.") {
				return 0, 0, fmt.Errorf("%s: extended attributes (%s) are not allowed in the layer", h.Name, k)
			}
		}
		if strings.HasPrefix(path.Base(n), ".wh.") {
			return 0, 0, fmt.Errorf("%s: a whiteout name is not allowed in the layer", h.Name)
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if !dirs[n] || h.Mode&0o7777 != 0o755 {
				return 0, 0, fmt.Errorf("folder %s is not above a listed file, or its mode is %o, want 0755", h.Name, h.Mode)
			}
		case tar.TypeReg:
			e, ok := entries[n]
			if !ok {
				return 0, 0, fmt.Errorf("file %s is not in the list", h.Name)
			}
			if seen[n] {
				return 0, 0, fmt.Errorf("file %s is in the layer twice", h.Name)
			}
			if h.Size != e.size || h.Mode&0o7777 != 0o644 {
				return 0, 0, fmt.Errorf("file %s has size %d and mode %o, the list says %d and 0644", h.Name, h.Size, h.Mode, e.size)
			}
			c := crc32.NewIEEE()
			if copied, err := io.Copy(c, tr); err != nil || copied != e.size {
				return 0, 0, fmt.Errorf("file %s: read %d bytes: %v", h.Name, copied, err)
			}
			if c.Sum32() != e.crc {
				return 0, 0, fmt.Errorf("file %s has CRC-32 %08x, the list says %08x", h.Name, c.Sum32(), e.crc)
			}
			seen[n] = true
			files++
			total += e.size
		default:
			return 0, 0, fmt.Errorf("%s: type %c is not allowed in the layer", h.Name, h.Typeflag)
		}
	}
	if _, err := io.Copy(io.Discard, un); err != nil { // the padding after the last entry
		return 0, 0, err
	}
	if _, err := io.Copy(io.Discard, comp); err != nil { // anything after the gzip stream
		return 0, 0, err
	}
	if got := "sha256:" + hex.EncodeToString(comp.h.Sum(nil)); got != s.Layer.Digest {
		return 0, 0, fmt.Errorf("the layer blob has SHA-256 %s, the spec pins %s", got, s.Layer.Digest)
	}
	if got := "sha256:" + hex.EncodeToString(un.h.Sum(nil)); got != s.Layer.DiffID {
		return 0, 0, fmt.Errorf("the layer tar has SHA-256 %s, the spec pins the diff ID %s", got, s.Layer.DiffID)
	}
	if files != len(entries) || total != s.Layer.Bytes {
		return 0, 0, fmt.Errorf("the layer holds %d files and %d bytes, the list has %d and %d", files, total, len(entries), s.Layer.Bytes)
	}
	return comp.n, un.n, nil
}

// knownDiffLayer is a remote layer whose diff ID is already known and pinned, so that nobody reads the blob to find it.
type knownDiffLayer struct {
	v1.Layer
	diff v1.Hash
}

func (k knownDiffLayer) DiffID() (v1.Hash, error) { return k.diff, nil }

// MediaType is the OCI layer type that the artefact manifest names; a layer taken by digest alone would say Docker.
func (k knownDiffLayer) MediaType() (types.MediaType, error) { return types.OCILayer, nil }

// buildAppended puts the artefact layer on top of the base. The layer stays a mountable remote layer: the registry mounts the blob
// from the artefact repository, and the runner does not upload it.
func buildAppended(base v1.Image, art name.Digest, s *appendSpec, opts ...remote.Option) (v1.Image, error) {
	ref, err := name.NewDigest(art.Context().Name()+"@"+s.Layer.Digest, nameOpts(art)...)
	if err != nil {
		return nil, err
	}
	layer, err := remote.Layer(ref, opts...)
	if err != nil {
		return nil, err
	}
	diff, err := v1.NewHash(s.Layer.DiffID)
	if err != nil {
		return nil, err
	}
	ml := &remote.MountableLayer{Layer: knownDiffLayer{Layer: layer, diff: diff}, Reference: ref}
	return mutate.Append(base, mutate.Addendum{Layer: ml, History: v1.History{CreatedBy: "data-images append " + s.Artefact.Repository}})
}

func nameOpts(d name.Digest) []name.Option {
	if d.Registry.Scheme() == "http" {
		return []name.Option{name.Insecure}
	}
	return nil
}

// parsedManifest reads the manifest the way a registry and a kubelet read it: from its raw bytes. It checks that the raw manifest is
// schema 2, that its config descriptor matches the raw config bytes, and that every layer has a digest and a size. (The library's own
// validate.Image compares the in-memory manifest with the raw one, and it fails on an empty annotations map that a mutated image carries.)
func parsedManifest(img v1.Image) (*v1.Manifest, error) {
	raw, err := img.RawManifest()
	if err != nil {
		return nil, err
	}
	m, err := v1.ParseManifest(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	if m.SchemaVersion != 2 {
		return nil, fmt.Errorf("manifest schema version %d, want 2", m.SchemaVersion)
	}
	rawCfg, err := img.RawConfigFile()
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(rawCfg)
	if m.Config.Digest.Hex != hex.EncodeToString(sum[:]) || m.Config.Size != int64(len(rawCfg)) {
		return nil, errors.New("the config descriptor does not match the config bytes")
	}
	for i, l := range m.Layers {
		if l.Digest.Hex == "" || l.Size <= 0 {
			return nil, fmt.Errorf("layer %d has no digest or no size", i)
		}
	}
	return m, nil
}

// checkResult proves that the result is a valid image volume that only adds the pinned layer to the base. It does not read the base
// layers, so a 32 GiB base costs one manifest and one config read.
func checkResult(base, result v1.Image, s *appendSpec) error {
	m, err := parsedManifest(result)
	if err != nil {
		return fmt.Errorf("the result is not a valid image: %w", err)
	}
	bm, err := parsedManifest(base)
	if err != nil {
		return fmt.Errorf("the base is not a valid image: %w", err)
	}
	if m.MediaType != types.OCIManifestSchema1 {
		return fmt.Errorf("the result has media type %s, an image volume needs %s", m.MediaType, types.OCIManifestSchema1)
	}
	if m.Config.MediaType != types.OCIConfigJSON {
		return fmt.Errorf("the config has media type %s, want %s", m.Config.MediaType, types.OCIConfigJSON)
	}
	if len(m.Layers) != len(bm.Layers)+1 {
		return fmt.Errorf("the result has %d layers, want the %d of the base plus one", len(m.Layers), len(bm.Layers))
	}
	for i, l := range bm.Layers {
		if m.Layers[i].Digest != l.Digest || m.Layers[i].MediaType != l.MediaType {
			return fmt.Errorf("layer %d of the result is not layer %d of the base", i, i)
		}
	}
	last := m.Layers[len(m.Layers)-1]
	if last.MediaType != types.OCILayer || last.Digest.String() != s.Layer.Digest {
		return fmt.Errorf("the new layer is %s %s, want %s %s", last.MediaType, last.Digest, types.OCILayer, s.Layer.Digest)
	}
	cfg, err := result.ConfigFile()
	if err != nil {
		return err
	}
	if cfg.OS != "linux" || cfg.Architecture != "amd64" {
		return fmt.Errorf("the config is %s/%s, want linux/amd64", cfg.OS, cfg.Architecture)
	}
	if n := len(cfg.RootFS.DiffIDs); n != len(bm.Layers)+1 || cfg.RootFS.DiffIDs[n-1].String() != s.Layer.DiffID {
		return errors.New("the diff IDs of the result do not end with the pinned diff ID")
	}
	return nil
}

func runAppend(args []string) error {
	return runAppendWithIO(args, os.Stdout, os.Stderr)
}

func runAppendWithIO(args []string, stdout, stderr io.Writer) error {
	fl := flag.NewFlagSet("append", flag.ContinueOnError)
	fl.SetOutput(stderr)
	specPath := fl.String("spec", "", "path of the append spec (YAML)")
	listPath := fl.String("list", "", "the committed list of the layer (default: <spec without .yaml>.files.tsv.xz)")
	registry := fl.String("registry", "", "registry host to use instead of the one in the spec (the in-cluster endpoint)")
	insecure := fl.Bool("insecure", false, "plain HTTP for the registry")
	dry := fl.Bool("dry-run", false, "check everything, print the digest, push nothing")
	jsonOut := fl.Bool("json", false, "write a deterministic JSON build summary to stdout and progress logs to stderr")
	if err := fl.Parse(args); err != nil {
		return err
	}
	logOut := stdout
	if *jsonOut {
		logOut = stderr
	}
	if *specPath == "" {
		return errors.New("append needs -spec")
	}
	text, err := os.ReadFile(*specPath)
	if err != nil {
		return err
	}
	s, err := parseAppendSpec(text)
	if err != nil {
		return fmt.Errorf("%s: %w", *specPath, err)
	}
	if *listPath == "" {
		*listPath = strings.TrimSuffix(*specPath, filepath.Ext(*specPath)) + ".files.tsv.xz"
	}
	entries, dirs, err := readList(*listPath, s)
	if err != nil {
		return fmt.Errorf("%s: %w", *listPath, err)
	}
	baseRef, artRef, target, err := s.refs(*registry, *insecure)
	if err != nil {
		return err
	}
	var ropts []remote.Option
	if u := os.Getenv("REGISTRY_USER"); u != "" {
		ropts = append(ropts, remote.WithAuth(authn.FromConfig(authn.AuthConfig{Username: u, Password: os.Getenv("REGISTRY_PASSWORD")})))
	}
	desc, err := artefactLayer(artRef, s, ropts...)
	if err != nil {
		return err
	}
	layerRef, err := name.NewDigest(artRef.Context().Name()+"@"+s.Layer.Digest, nameOpts(artRef)...)
	if err != nil {
		return err
	}
	layer, err := remote.Layer(layerRef, ropts...)
	if err != nil {
		return err
	}
	rc, err := layer.Compressed()
	if err != nil {
		return err
	}
	blobBytes, tarBytes, err := verifyLayer(rc, s, entries, dirs)
	rc.Close()
	if err != nil {
		return err
	}
	if blobBytes != desc.Size {
		return fmt.Errorf("the layer blob has %d bytes, the artefact manifest says %d", blobBytes, desc.Size)
	}
	base, err := remote.Image(baseRef, ropts...)
	if err != nil {
		return fmt.Errorf("read the base %s: %w", baseRef, err)
	}
	// remote.Image trusts the digest in the reference: confirm the manifest hashes to it.
	if d, err := base.Digest(); err != nil || d.String() != baseRef.DigestStr() {
		return fmt.Errorf("the base manifest has digest %v, not %s", d, baseRef.DigestStr())
	}
	result, err := buildAppended(base, artRef, s, ropts...)
	if err != nil {
		return err
	}
	if err := checkResult(base, result, s); err != nil {
		return err
	}
	manifest, err := parsedManifest(result)
	if err != nil {
		return err
	}
	var totalBytes int64
	for _, l := range manifest.Layers {
		totalBytes += l.Size
	}
	cfg, err := result.ConfigFile()
	if err != nil {
		return err
	}
	platform := cfg.OS + "/" + cfg.Architecture
	digest, err := result.Digest()
	if err != nil {
		return err
	}
	pinnedRef := fmt.Sprintf("%s@%s", target.Context().Name(), digest)
	emitJSON := func() error {
		return writeBuildSummary(stdout, buildSummary{
			Command:    "append",
			TargetRef:  target.String(),
			Digest:     digest.String(),
			PinnedRef:  pinnedRef,
			Platform:   platform,
			LayerCount: len(manifest.Layers),
			TotalBytes: totalBytes,
		})
	}
	push, err := checkNotPublished(target, digest, ropts...)
	if err != nil {
		return err
	}
	fmt.Fprintf(logOut, "append %s\nbase %s\nartefact %s\nlayer %s (%d bytes, %d bytes of tar, %d files)\ndigest %s\n",
		target, baseRef, artRef, s.Layer.Digest, blobBytes, tarBytes, len(entries), digest)
	if *dry {
		fmt.Fprintln(logOut, "dry run: the layer is verified, nothing is pushed")
		if *jsonOut {
			return emitJSON()
		}
		return nil
	}
	if !push {
		fmt.Fprintln(logOut, "already published with this digest: nothing to push")
		if *jsonOut {
			return emitJSON()
		}
		return nil
	}
	if err := remote.Write(target, result, ropts...); err != nil {
		return fmt.Errorf("push %s: %w", target, err)
	}
	fmt.Fprintf(logOut, "pushed %s@%s\n", target, digest)
	if *jsonOut {
		return emitJSON()
	}
	return nil
}
