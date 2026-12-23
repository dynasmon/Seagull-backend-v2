package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"slices"
	"strings"
	"time"
)

const (
	componentFile = "usr/local/bin/component"
	rootsFile     = "etc/ssl/certs/ca-certificates.crt"
	rootsRecord   = "var/lib/dpkg/status.d/ca-certificates"
	rootsOrigin   = "etc/os-release"

	releasedPlatform = "linux/amd64"
	maxImageBytes    = 256 << 20
)

type image struct {
	digest  string
	created time.Time
	labels  map[string]string
	files   map[string][]byte
}

type descriptor struct {
	Digest string `json:"digest"`
}

type layout map[string][]byte

func open(name string) (*image, error) {
	file, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	archived := layout{}
	if err := unpack(file, maxImageBytes, archived); err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}

	var index struct {
		Manifests []descriptor `json:"manifests"`
	}
	if err := json.Unmarshal(archived["index.json"], &index); err != nil {
		return nil, fmt.Errorf("read its index: %w", err)
	}
	if len(index.Manifests) != 1 {
		return nil, fmt.Errorf("its archive holds %d manifests, and a component is one image", len(index.Manifests))
	}
	var manifest struct {
		Config descriptor   `json:"config"`
		Layers []descriptor `json:"layers"`
	}
	if err := archived.decode(index.Manifests[0], &manifest); err != nil {
		return nil, fmt.Errorf("read its manifest: %w", err)
	}
	var config struct {
		Created      time.Time `json:"created"`
		OS           string    `json:"os"`
		Architecture string    `json:"architecture"`
		Config       struct {
			Labels map[string]string `json:"Labels"`
		} `json:"config"`
	}
	if err := archived.decode(manifest.Config, &config); err != nil {
		return nil, fmt.Errorf("read its configuration: %w", err)
	}
	if platform := config.OS + "/" + config.Architecture; platform != releasedPlatform {
		return nil, fmt.Errorf("it is built for %s, and a release for %s", platform, releasedPlatform)
	}

	held := &image{digest: index.Manifests[0].Digest, created: config.Created, labels: config.Config.Labels, files: map[string][]byte{}}
	for _, layer := range manifest.Layers {
		compressed, err := archived.blob(layer)
		if err != nil {
			return nil, err
		}
		content, err := gzip.NewReader(bytes.NewReader(compressed))
		if err != nil {
			return nil, fmt.Errorf("read the layer %s: %w", layer.Digest, err)
		}
		if err := unpack(content, maxImageBytes, held.files); err != nil {
			return nil, fmt.Errorf("read the layer %s: %w", layer.Digest, err)
		}
	}
	return held, nil
}

func (l layout) blob(named descriptor) ([]byte, error) {
	content, found := l["blobs/"+strings.Replace(named.Digest, ":", "/", 1)]
	if !found {
		return nil, fmt.Errorf("its archive holds no %s", named.Digest)
	}
	if digested(content) != named.Digest {
		return nil, fmt.Errorf("its archive holds other bytes under %s", named.Digest)
	}
	return content, nil
}

func (l layout) decode(named descriptor, into any) error {
	content, err := l.blob(named)
	if err != nil {
		return err
	}
	return json.Unmarshal(content, into)
}

// accounted refuses an image holding a file its bill of materials would leave
// out, so what the bill lists is all there is.
func (i *image) accounted() error {
	named := []string{componentFile, rootsFile, rootsRecord, rootsOrigin}
	for _, name := range slices.Sorted(maps.Keys(i.files)) {
		if !slices.Contains(named, name) {
			return fmt.Errorf("it holds %s, which its bill of materials would not name", name)
		}
	}
	for _, name := range named {
		if len(i.files[name]) == 0 {
			return fmt.Errorf("it holds no %s", name)
		}
	}
	return nil
}

func unpack(stream io.Reader, limit int64, into map[string][]byte) error {
	limited := &io.LimitedReader{R: stream, N: limit}
	reader := tar.NewReader(limited)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) && limited.N > 0 {
			return nil
		}
		if limited.N <= 0 {
			return fmt.Errorf("it is longer than the %d bytes that are read of it", limit)
		}
		if err != nil {
			return err
		}
		name := strings.TrimPrefix(path.Clean("/"+header.Name), "/")
		switch header.Typeflag {
		case tar.TypeDir:
		case tar.TypeReg:
			content, err := io.ReadAll(reader)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			into[name] = content
		default:
			return fmt.Errorf("%s is neither a file nor a directory", name)
		}
	}
}

func digested(content []byte) string {
	sum := sha256.Sum256(content)
	return "sha256:" + hex.EncodeToString(sum[:])
}
