//go:build images

package images_test

import (
	"archive/tar"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const manifestType = "application/vnd.oci.image.manifest.v1+json"

type image struct {
	Component string `json:"component"`
	Digest    string `json:"digest"`
	reference string
	declares  configuration
}

type configuration struct {
	User       string            `json:"User"`
	Entrypoint []string          `json:"Entrypoint"`
	Labels     map[string]string `json:"Labels"`
}

type descriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
}

// The archives are pulled as a release's images are, by digest from a registry,
// so Docker itself checks every byte it runs against the digest listed. The
// registry answers on the loopback, where Docker asks for no certificate, and
// holds nothing but what the archives do.
type registry struct {
	server   *http.Server
	images   []image
	archives []*os.File
	blobs    map[string]*io.SectionReader
}

func serve(directory string) (*registry, error) {
	listed, err := os.ReadFile(filepath.Join(directory, "images.json"))
	if err != nil {
		return nil, err
	}
	served := &registry{blobs: map[string]*io.SectionReader{}}
	if err := json.Unmarshal(listed, &served.images); err != nil {
		return nil, fmt.Errorf("read images.json: %w", err)
	}
	if len(served.images) == 0 {
		return nil, errors.New("images.json lists no image, so there is nothing to check")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	for index := range served.images {
		if err := served.open(directory, &served.images[index]); err != nil {
			_ = listener.Close()
			return nil, errors.Join(fmt.Errorf("%s: %w", served.images[index].Component, err), served.close())
		}
		served.images[index].reference = fmt.Sprintf("%s/%s@%s", listener.Addr(), served.images[index].Component, served.images[index].Digest)
	}
	served.server = &http.Server{Handler: served, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = served.server.Serve(listener) }()
	return served, nil
}

func (r *registry) open(directory string, listed *image) error {
	archive, err := os.Open(filepath.Join(directory, listed.Component+".tar"))
	if err != nil {
		return err
	}
	r.archives = append(r.archives, archive)
	var index struct {
		Manifests []descriptor `json:"manifests"`
	}
	entries := tar.NewReader(archive)
	for {
		entry, err := entries.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if entry.Name == "index.json" {
			if err := json.NewDecoder(entries).Decode(&index); err != nil {
				return fmt.Errorf("read index.json: %w", err)
			}
			continue
		}
		digest, blob := strings.CutPrefix(entry.Name, "blobs/sha256/")
		if !blob || entry.Typeflag != tar.TypeReg {
			continue
		}
		at, err := archive.Seek(0, io.SeekCurrent)
		if err != nil {
			return err
		}
		r.blobs["sha256:"+digest] = io.NewSectionReader(archive, at, entry.Size)
	}
	if len(index.Manifests) != 1 || index.Manifests[0].Digest != listed.Digest {
		return fmt.Errorf("the archive holds %v, and images.json lists %s", index.Manifests, listed.Digest)
	}
	var manifest struct {
		Config descriptor `json:"config"`
	}
	if err := r.decode(listed.Digest, &manifest); err != nil {
		return err
	}
	var declared struct {
		Config configuration `json:"config"`
	}
	if err := r.decode(manifest.Config.Digest, &declared); err != nil {
		return err
	}
	listed.declares = declared.Config
	return nil
}

func (r *registry) decode(digest string, into any) error {
	held, ok := r.blobs[digest]
	if !ok {
		return fmt.Errorf("the archive holds no %s", digest)
	}
	return json.NewDecoder(io.NewSectionReader(held, 0, held.Size())).Decode(into)
}

func (r *registry) ServeHTTP(answer http.ResponseWriter, asked *http.Request) {
	if asked.Method != http.MethodGet && asked.Method != http.MethodHead {
		answer.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if asked.URL.Path == "/v2/" {
		answer.WriteHeader(http.StatusOK)
		return
	}
	segments := strings.Split(strings.TrimPrefix(asked.URL.Path, "/v2/"), "/")
	if len(segments) != 3 || r.blobs[segments[2]] == nil {
		http.NotFound(answer, asked)
		return
	}
	held := r.blobs[segments[2]]
	answer.Header().Set("Content-Type", "application/octet-stream")
	if segments[1] == "manifests" {
		answer.Header().Set("Content-Type", manifestType)
	}
	answer.Header().Set("Docker-Content-Digest", segments[2])
	http.ServeContent(answer, asked, "", time.Time{}, io.NewSectionReader(held, 0, held.Size()))
}

func (r *registry) close() error {
	var failures []error
	if r.server != nil {
		failures = append(failures, r.server.Close())
	}
	for _, archive := range r.archives {
		failures = append(failures, archive.Close())
	}
	return errors.Join(failures...)
}
