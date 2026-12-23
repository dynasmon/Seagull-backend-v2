package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	registry = "ghcr.io/dynasmon/seagull-backend-v2"
	revision = "7d7db5969ad555287048c591dd2e991198184f46"
	record   = `Package: ca-certificates
Status: install ok installed
Priority: standard
Maintainer: Julien Cristau <jcristau@debian.org>
Architecture: all
Version: 20250419+deb13u1
Description: Common CA certificates
 Contains the certificate authorities shipped with Mozilla's browser to allow
 Version: of nothing, since this line describes the package
`
	distribution = `PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
VERSION_ID="13"
ID=debian
HOME_URL="https://www.debian.org/"
`
)

type file struct {
	name    string
	content []byte
	link    string
}

type archive struct {
	files        []file
	labels       map[string]string
	architecture string
	manifests    int
	altered      bool
}

func imageOf(component string, executable []byte) *archive {
	return &archive{
		files: []file{
			{name: "etc/ssl/certs/ca-certificates.crt", content: []byte("the trusted roots")},
			{name: "etc/os-release", content: []byte(distribution)},
			{name: "var/lib/dpkg/status.d/ca-certificates", content: []byte(record)},
			{name: "usr/local/bin/component", content: executable},
		},
		labels: map[string]string{
			"org.opencontainers.image.title":    component,
			"org.opencontainers.image.version":  "v0.1.0",
			"org.opencontainers.image.revision": revision,
		},
		architecture: "amd64",
		manifests:    1,
	}
}

func (a *archive) replace(name string, content []byte) {
	for index := range a.files {
		if a.files[index].name == name {
			a.files[index].content = content
		}
	}
}

func (a *archive) remove(name string) {
	a.files = slices.DeleteFunc(a.files, func(held file) bool { return held.name == name })
}

// written archives the image as BuildKit does, one layer for each file, and
// answers the digest of its manifest.
func (a *archive) written(t *testing.T, path string) string {
	t.Helper()
	blobs := map[string][]byte{}
	store := func(content []byte) map[string]any {
		digest := hashed(content)
		blobs["blobs/sha256/"+digest] = content
		return map[string]any{"digest": "sha256:" + digest, "size": len(content)}
	}
	var layers []map[string]any
	for _, held := range a.files {
		var compressed bytes.Buffer
		zipped := gzip.NewWriter(&compressed)
		headers := []*tar.Header{{Name: filepath.Dir(held.name) + "/", Typeflag: tar.TypeDir, Mode: 0o755}}
		if held.link != "" {
			headers = append(headers, &tar.Header{Name: held.name, Typeflag: tar.TypeSymlink, Linkname: held.link})
		} else {
			headers = append(headers, &tar.Header{Name: held.name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(held.content))})
		}
		tarred(t, zipped, headers, held.content)
		if err := zipped.Close(); err != nil {
			t.Fatal(err)
		}
		layers = append(layers, store(compressed.Bytes()))
	}
	encode := func(value any) []byte {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	manifest := store(encode(map[string]any{
		"schemaVersion": 2,
		"config": store(encode(map[string]any{
			"created":      "2026-12-22T23:40:19Z",
			"os":           "linux",
			"architecture": a.architecture,
			"config":       map[string]any{"Labels": a.labels},
		})),
		"layers": layers,
	}))
	if a.altered {
		altered := slices.Clone(blobs["blobs/sha256/"+strings.TrimPrefix(layers[0]["digest"].(string), "sha256:")])
		altered[len(altered)-1] ^= 1
		blobs["blobs/sha256/"+strings.TrimPrefix(layers[0]["digest"].(string), "sha256:")] = altered
	}
	blobs["oci-layout"] = []byte(`{"imageLayoutVersion":"1.0.0"}`)
	blobs["index.json"] = encode(map[string]any{"schemaVersion": 2, "manifests": slices.Repeat([]any{manifest}, a.manifests)})

	var archived bytes.Buffer
	for _, name := range slices.Sorted(maps.Keys(blobs)) {
		tarred(t, &archived, []*tar.Header{{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(blobs[name]))}}, blobs[name])
	}
	if err := os.WriteFile(path, archived.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return manifest["digest"].(string)
}

func tarred(t *testing.T, to interface{ Write([]byte) (int, error) }, headers []*tar.Header, content []byte) {
	t.Helper()
	writer := tar.NewWriter(to)
	for _, header := range headers {
		if err := writer.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
	}
	if headers[len(headers)-1].Typeflag == tar.TypeReg {
		if _, err := writer.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
}

// executableOf compiles a command of this module's name, since what an
// executable says of its own build is read from the executable itself.
func executableOf(t *testing.T, component string) []byte {
	t.Helper()
	source := t.TempDir()
	directory := filepath.Join(source, "cmd", component)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		filepath.Join(source, "go.mod"):     "module " + modulePath + "\n\ngo 1.26\n",
		filepath.Join(directory, "main.go"): "package main\n\nvar revision string\n\nfunc main() { println(revision) }\n",
	} {
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	built := filepath.Join(source, "component")
	command := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w -X main.revision="+revision, "-o", built, "./cmd/"+component)
	command.Dir = source
	command.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64", "GOFLAGS=", "GOWORK=off")
	if said, err := command.CombinedOutput(); err != nil {
		t.Fatalf("compile the component: %v\n%s", err, said)
	}
	content, err := os.ReadFile(built)
	if err != nil {
		t.Fatal(err)
	}
	return content
}

func TestEveryImageIsListedWithItsDigestAndWithItsBillOfMaterials(t *testing.T) {
	images := t.TempDir()
	digests := map[string]string{}
	for _, component := range []string{"ingest-gateway", "query-api"} {
		digests[component] = imageOf(component, executableOf(t, component)).written(t, filepath.Join(images, component+".tar"))
	}

	list := func() (string, []released) {
		t.Helper()
		if err := run(images, registry, []string{"ingest-gateway", "query-api"}); err != nil {
			t.Fatalf("list the images: %v", err)
		}
		content, err := os.ReadFile(filepath.Join(images, "images.json"))
		if err != nil {
			t.Fatal(err)
		}
		var listed []released
		if err := json.Unmarshal(content, &listed); err != nil {
			t.Fatalf("read the list: %v", err)
		}
		return string(content), listed
	}

	first, listed := list()
	if len(listed) != 2 || strings.Count(first, "\n") != 1 {
		t.Fatalf("the list is %q, want the two images on one line", first)
	}
	for index, component := range []string{"ingest-gateway", "query-api"} {
		materials, err := os.ReadFile(filepath.Join(images, component+".spdx.json"))
		if err != nil {
			t.Fatal(err)
		}
		want := released{Component: component, Image: registry + "/" + component, Digest: digests[component], Materials: "sha256:" + hashed(materials)}
		if listed[index] != want {
			t.Errorf("the list says %+v, want %+v", listed[index], want)
		}
		var read document
		if err := json.Unmarshal(materials, &read); err != nil {
			t.Fatalf("read the bill of materials: %v", err)
		}
		if len(read.Packages) < 3 || "sha256:"+read.Packages[0].Checksums[0].ChecksumValue != digests[component] || read.Packages[1].Name != modulePath+"/cmd/"+component {
			t.Errorf("the bill of materials of %s describes %+v", component, read.Packages)
		}
	}
	if again, _ := list(); again != first {
		t.Errorf("the same images are listed as %q and then as %q", first, again)
	}
}

func TestAnImageItsBillOfMaterialsCannotAccountForIsRefused(t *testing.T) {
	executable := executableOf(t, "ingest-gateway")
	for name, c := range map[string]struct {
		change func(*archive)
		says   string
	}{
		"a file nobody names": {
			change: func(a *archive) { a.files = append(a.files, file{name: "etc/passwd", content: []byte("root")}) },
			says:   "etc/passwd",
		},
		"a file taken out of a layer below": {
			change: func(a *archive) { a.files = append(a.files, file{name: "etc/ssl/certs/.wh.ca-certificates.crt"}) },
			says:   ".wh.ca-certificates.crt",
		},
		"a symbolic link": {
			change: func(a *archive) { a.files = append(a.files, file{name: "bin/sh", link: "/usr/local/bin/component"}) },
			says:   "bin/sh is neither a file nor a directory",
		},
		"no component": {
			change: func(a *archive) { a.remove("usr/local/bin/component") },
			says:   "usr/local/bin/component",
		},
		"no trusted roots": {
			change: func(a *archive) { a.remove("etc/ssl/certs/ca-certificates.crt") },
			says:   "etc/ssl/certs/ca-certificates.crt",
		},
		"roots of no recorded package": {
			change: func(a *archive) { a.remove("var/lib/dpkg/status.d/ca-certificates") },
			says:   "var/lib/dpkg/status.d/ca-certificates",
		},
		"the record of another package": {
			change: func(a *archive) {
				a.replace("var/lib/dpkg/status.d/ca-certificates", []byte("Package: openssl\nVersion: 3.5.4\nArchitecture: amd64\n"))
			},
			says: "openssl",
		},
		"a record without a version": {
			change: func(a *archive) {
				a.replace("var/lib/dpkg/status.d/ca-certificates", []byte("Package: ca-certificates\nArchitecture: all\n"))
			},
			says: "version",
		},
		"a distribution nobody named": {
			change: func(a *archive) { a.remove("etc/os-release") },
			says:   "etc/os-release",
		},
		"another distribution": {
			change: func(a *archive) { a.replace("etc/os-release", []byte("ID=alpine\nVERSION_ID=3.23.0\n")) },
			says:   "alpine",
		},
		"a distribution without a version": {
			change: func(a *archive) { a.replace("etc/os-release", []byte("ID=debian\n")) },
			says:   "etc/os-release",
		},
		"another component": {
			change: func(a *archive) { a.replace("usr/local/bin/component", executableOf(t, "query-api")) },
			says:   modulePath + "/cmd/query-api",
		},
		"a component that is no Go executable": {
			change: func(a *archive) { a.replace("usr/local/bin/component", []byte("#!/bin/sh\n")) },
			says:   "usr/local/bin/component",
		},
		"a revision the component was not built from": {
			change: func(a *archive) { a.labels["org.opencontainers.image.revision"] = strings.Repeat("0", 40) },
			says:   strings.Repeat("0", 40),
		},
		"no revision": {
			change: func(a *archive) { delete(a.labels, "org.opencontainers.image.revision") },
			says:   "revision",
		},
		"no version": {
			change: func(a *archive) { delete(a.labels, "org.opencontainers.image.version") },
			says:   "version",
		},
		"an image for another architecture": {
			change: func(a *archive) { a.architecture = "arm64" },
			says:   "linux/arm64",
		},
		"two images in one archive": {
			change: func(a *archive) { a.manifests = 2 },
			says:   "2 manifests",
		},
		"a layer whose bytes are not its digest's": {
			change: func(a *archive) { a.altered = true },
			says:   "other bytes",
		},
	} {
		t.Run(name, func(t *testing.T) {
			images := t.TempDir()
			image := imageOf("ingest-gateway", executable)
			c.change(image)
			image.written(t, filepath.Join(images, "ingest-gateway.tar"))
			err := run(images, registry, []string{"ingest-gateway"})
			if err == nil || !strings.Contains(err.Error(), c.says) {
				t.Errorf("the image is answered %v, which does not say %q", err, c.says)
			}
			if _, missing := os.Stat(filepath.Join(images, "images.json")); missing == nil {
				t.Error("an image was refused and the images are listed anyway")
			}
		})
	}
}

func TestAnArchiveLongerThanIsReadIsRefusedRatherThanCutShort(t *testing.T) {
	var archived bytes.Buffer
	for _, name := range []string{"usr/local/bin/component", "etc/passwd"} {
		tarred(t, &archived, []*tar.Header{{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: 512}}, make([]byte, 512))
	}
	firstFile := int64(archived.Len() / 2)
	for _, limit := range []int64{firstFile - 1, firstFile, firstFile + 1, int64(archived.Len())} {
		files := map[string][]byte{}
		if err := unpack(bytes.NewReader(archived.Bytes()), limit, files); err == nil {
			t.Errorf("an archive of %d bytes read up to %d is answered with %d files and no refusal", archived.Len(), limit, len(files))
		}
	}
	files := map[string][]byte{}
	if err := unpack(bytes.NewReader(archived.Bytes()), int64(archived.Len())+1, files); err != nil || len(files) != 2 {
		t.Errorf("an archive within the limit is answered with %d files and %v", len(files), err)
	}
}

func TestNothingIsListedWithoutKnowingWhatToList(t *testing.T) {
	for name, c := range map[string]struct {
		images, registry string
		components       []string
		says             string
	}{
		"no directory":       {registry: registry, components: []string{"query-api"}, says: "-images"},
		"no registry":        {images: t.TempDir(), components: []string{"query-api"}, says: "-registry"},
		"no component":       {images: t.TempDir(), registry: registry, says: "component"},
		"a component unmade": {images: t.TempDir(), registry: registry, components: []string{"query-api"}, says: "query-api.tar"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := run(c.images, c.registry, c.components); err == nil || !strings.Contains(err.Error(), c.says) {
				t.Errorf("it is answered %v, which does not say %q", err, c.says)
			}
		})
	}
}

func linked() *debug.BuildInfo {
	return &debug.BuildInfo{
		GoVersion: "go1.26.12",
		Path:      modulePath + "/cmd/ingest-gateway",
		Main:      debug.Module{Path: modulePath, Version: "(devel)"},
		Deps: []*debug.Module{
			{Path: "google.golang.org/protobuf", Version: "v1.36.12", Sum: "h1:fV6ZwhNocDyBLK0dj+fg8ektcVegBBuEolpbTQyBNVE="},
			{Path: "github.com/dynasmon/Seagull-contracts", Version: "v0.30.0", Sum: "h1:S8+R0z0y4Mnqc8rqIE2PEtaXwo9Las2Ld629SynmoIM="},
			{Path: "example.com/forked", Version: "v1.0.0", Sum: "h1:Zm9ya2Vk", Replace: &debug.Module{Path: "example.com/fork", Version: "v1.0.1+incompatible", Sum: "h1:Zm9yaw=="}},
		},
		Settings: []debug.BuildSetting{
			{Key: "-trimpath", Value: "true"},
			{Key: "CGO_ENABLED", Value: "0"},
			{Key: "GOARCH", Value: "amd64"},
			{Key: "GOOS", Value: "linux"},
			{Key: "GOAMD64", Value: "v1"},
		},
	}
}

func held() *image {
	return &image{
		digest:  "sha256:" + hashed([]byte("the manifest")),
		created: time.Date(2026, 12, 22, 23, 40, 19, 0, time.UTC),
		labels: map[string]string{
			"org.opencontainers.image.version":  "v0.1.0-rc.1",
			"org.opencontainers.image.revision": revision,
		},
		files: map[string][]byte{
			"etc/ssl/certs/ca-certificates.crt":     []byte("the trusted roots"),
			"etc/os-release":                        []byte(distribution),
			"var/lib/dpkg/status.d/ca-certificates": []byte(record),
			"usr/local/bin/component":               []byte("an executable built from " + revision),
		},
	}
}

func TestTheBillOfMaterialsNamesTheImageTheComponentAndEverythingTheyHold(t *testing.T) {
	image := held()
	encoded, err := image.materials("ingest-gateway", registry+"/ingest-gateway", linked())
	if err != nil {
		t.Fatalf("list what the image holds: %v", err)
	}
	var read map[string]any
	if err := json.Unmarshal(encoded, &read); err != nil {
		t.Fatalf("read the bill of materials: %v", err)
	}
	digest := strings.TrimPrefix(image.digest, "sha256:")
	for field, want := range map[string]string{
		"spdxVersion":       "SPDX-2.3",
		"dataLicense":       "CC0-1.0",
		"SPDXID":            "SPDXRef-DOCUMENT",
		"name":              registry + "/ingest-gateway:v0.1.0-rc.1",
		"documentNamespace": "https://github.com/dynasmon/Seagull-backend-v2/spdx/ingest-gateway-" + digest,
	} {
		if read[field] != want {
			t.Errorf("the document says %s is %v, want %q", field, read[field], want)
		}
	}
	creation, _ := read["creationInfo"].(map[string]any)
	if creators, _ := creation["creators"].([]any); creation["created"] != "2026-12-22T23:40:19Z" || len(creators) != 1 || !strings.HasPrefix(creators[0].(string), "Tool: ") {
		t.Errorf("the document was created as %v", creation)
	}

	named := regexp.MustCompile(`^SPDXRef-[A-Za-z0-9.-]+$`)
	components := map[string]map[string]any{}
	for _, listed := range read["packages"].([]any) {
		component := listed.(map[string]any)
		identifier, _ := component["SPDXID"].(string)
		if !named.MatchString(identifier) || components[identifier] != nil {
			t.Errorf("a package is identified as %q", identifier)
		}
		if analyzed, present := component["filesAnalyzed"]; !present || analyzed != false {
			t.Errorf("%s says its files were analyzed: %v", identifier, analyzed)
		}
		components[identifier] = component
	}
	contracts, protobuf, fork := "SPDXRef-GoModule-github.com-dynasmon-Seagull-contracts", "SPDXRef-GoModule-google.golang.org-protobuf", "SPDXRef-GoModule-example.com-fork"
	if want := []string{"SPDXRef-Component", fork, contracts, protobuf, "SPDXRef-GoStandardLibrary", "SPDXRef-Image", "SPDXRef-TrustedRoots"}; !slices.Equal(slices.Sorted(maps.Keys(components)), want) {
		t.Fatalf("the document lists the packages %v, want %v", slices.Sorted(maps.Keys(components)), want)
	}
	for _, c := range []struct{ identifier, field, want string }{
		{"SPDXRef-Image", "name", registry + "/ingest-gateway"},
		{"SPDXRef-Image", "versionInfo", "v0.1.0-rc.1"},
		{"SPDXRef-Image", "licenseDeclared", "NOASSERTION"},
		{"SPDXRef-Image", "primaryPackagePurpose", "CONTAINER"},
		{"SPDXRef-Image", "sha256", digest},
		{"SPDXRef-Image", "purl", "pkg:oci/ingest-gateway@sha256%3A" + digest + "?arch=amd64&repository_url=" + registry + "/ingest-gateway&tag=v0.1.0-rc.1"},
		{"SPDXRef-Component", "name", modulePath + "/cmd/ingest-gateway"},
		{"SPDXRef-Component", "versionInfo", "v0.1.0-rc.1"},
		{"SPDXRef-Component", "packageFileName", "usr/local/bin/component"},
		{"SPDXRef-Component", "licenseDeclared", "GPL-3.0-only"},
		{"SPDXRef-Component", "downloadLocation", "git+https://github.com/dynasmon/Seagull-backend-v2.git@" + revision},
		{"SPDXRef-Component", "primaryPackagePurpose", "APPLICATION"},
		{"SPDXRef-Component", "sha256", hashed(image.files["usr/local/bin/component"])},
		{"SPDXRef-Component", "purl", "pkg:golang/github.com/dynasmon/Seagull-backend-v2@v0.1.0-rc.1#cmd/ingest-gateway"},
		{"SPDXRef-TrustedRoots", "name", "ca-certificates"},
		{"SPDXRef-TrustedRoots", "versionInfo", "20250419+deb13u1"},
		{"SPDXRef-TrustedRoots", "packageFileName", "etc/ssl/certs/ca-certificates.crt"},
		{"SPDXRef-TrustedRoots", "sha256", hashed([]byte("the trusted roots"))},
		{"SPDXRef-TrustedRoots", "purl", "pkg:deb/debian/ca-certificates@20250419%2Bdeb13u1?arch=all&distro=debian-13"},
		{"SPDXRef-TrustedRoots", "comment", "recorded for scanners in etc/os-release and var/lib/dpkg/status.d/ca-certificates"},
		{"SPDXRef-GoStandardLibrary", "versionInfo", "go1.26.12"},
		{"SPDXRef-GoStandardLibrary", "purl", "pkg:golang/stdlib@1.26.12"},
		{contracts, "versionInfo", "v0.30.0"},
		{contracts, "purl", "pkg:golang/github.com/dynasmon/Seagull-contracts@v0.30.0"},
		{contracts, "comment", "go.sum h1:S8+R0z0y4Mnqc8rqIE2PEtaXwo9Las2Ld629SynmoIM="},
		{protobuf, "purl", "pkg:golang/google.golang.org/protobuf@v1.36.12"},
		{fork, "name", "example.com/fork"},
		{fork, "purl", "pkg:golang/example.com/fork@v1.0.1%2Bincompatible"},
		{fork, "comment", "replaces example.com/forked v1.0.0 go.sum h1:Zm9yaw=="},
		{fork, "licenseDeclared", "NOASSERTION"},
	} {
		if got := field(components[c.identifier], c.field); got != c.want {
			t.Errorf("%s says %s is %q, want %q", c.identifier, c.field, got, c.want)
		}
	}
	for _, want := range []string{"built by go1.26.12 with", "-trimpath=true", "CGO_ENABLED=0", "GOAMD64=v1"} {
		if said := field(components["SPDXRef-Component"], "comment"); !strings.Contains(said, want) {
			t.Errorf("the component's build is described as %q, which does not say %q", said, want)
		}
	}

	var related []string
	for _, listed := range read["relationships"].([]any) {
		relation := listed.(map[string]any)
		related = append(related, relation["spdxElementId"].(string)+" "+relation["relationshipType"].(string)+" "+relation["relatedSpdxElement"].(string))
	}
	want := []string{
		"SPDXRef-Component DEPENDS_ON " + fork,
		"SPDXRef-Component DEPENDS_ON " + contracts,
		"SPDXRef-Component DEPENDS_ON " + protobuf,
		"SPDXRef-Component DEPENDS_ON SPDXRef-GoStandardLibrary",
		"SPDXRef-DOCUMENT DESCRIBES SPDXRef-Image",
		"SPDXRef-Image CONTAINS SPDXRef-Component",
		"SPDXRef-Image CONTAINS SPDXRef-TrustedRoots",
	}
	if slices.Sort(related); !slices.Equal(related, want) {
		t.Errorf("the document relates %q, want %q", related, want)
	}
}

func TestAComponentNotBuiltAsAReleaseIsIsRefused(t *testing.T) {
	setting := func(key, value string) func(*debug.BuildInfo) {
		return func(built *debug.BuildInfo) {
			for index := range built.Settings {
				if built.Settings[index].Key == key {
					built.Settings[index].Value = value
				}
			}
		}
	}
	for name, c := range map[string]struct {
		change func(*debug.BuildInfo)
		says   string
	}{
		"with cgo":           {change: setting("CGO_ENABLED", "1"), says: "cgo"},
		"with local paths":   {change: setting("-trimpath", "false"), says: "-trimpath"},
		"for another system": {change: setting("GOOS", "darwin"), says: "darwin/amd64"},
		"from a directory": {
			change: func(built *debug.BuildInfo) {
				built.Deps[1].Replace = &debug.Module{Path: "../Seagull-contracts"}
			},
			says: "../Seagull-contracts",
		},
		"with two modules one identifier names": {
			change: func(built *debug.BuildInfo) {
				built.Deps = []*debug.Module{{Path: "example.com/a_b", Version: "v1.0.0"}, {Path: "example.com/a-b", Version: "v1.0.0"}}
			},
			says: "SPDXRef-GoModule-example.com-a-b",
		},
	} {
		t.Run(name, func(t *testing.T) {
			built := linked()
			c.change(built)
			if _, err := held().materials("ingest-gateway", registry+"/ingest-gateway", built); err == nil || !strings.Contains(err.Error(), c.says) {
				t.Errorf("the component is answered %v, which does not say %q", err, c.says)
			}
		})
	}
}

func hashed(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func field(component map[string]any, name string) string {
	switch name {
	case "sha256":
		checksums, _ := component["checksums"].([]any)
		for _, listed := range checksums {
			if held := listed.(map[string]any); held["algorithm"] == "SHA256" {
				return held["checksumValue"].(string)
			}
		}
		return ""
	case "purl":
		references, _ := component["externalRefs"].([]any)
		for _, listed := range references {
			if held := listed.(map[string]any); held["referenceCategory"] == "PACKAGE-MANAGER" && held["referenceType"] == "purl" {
				return held["referenceLocator"].(string)
			}
		}
		return ""
	}
	said, _ := component[name].(string)
	return said
}
