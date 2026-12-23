package main

import (
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

type released struct {
	Component string `json:"component"`
	Image     string `json:"image"`
	Digest    string `json:"digest"`
	Materials string `json:"materials"`
}

func main() {
	images := flag.String("images", "", "the directory that holds the image of each component as <component>.tar, an OCI archive, and is given <component>.spdx.json and images.json")
	registry := flag.String("registry", "", "where the images are published, such as ghcr.io/owner/repository")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "usage: imagesbom -images <directory> -registry <path> <component>...")
		flag.PrintDefaults()
	}
	flag.Parse()

	if err := run(*images, *registry, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "imagesbom:", err)
		os.Exit(1)
	}
}

func run(images, registry string, components []string) error {
	switch {
	case images == "":
		return errors.New("-images names the directory that holds the images")
	case registry == "":
		return errors.New("-registry names where the images are published")
	case len(components) == 0:
		return errors.New("name every component whose image is listed")
	}

	listed := make([]released, 0, len(components))
	for _, component := range components {
		entry, err := list(images, registry, component)
		if err != nil {
			return fmt.Errorf("the image of %s: %w", component, err)
		}
		listed = append(listed, entry)
	}
	encoded, err := json.Marshal(listed)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(images, "images.json"), append(encoded, '\n'), 0o600)
}

func list(images, registry, component string) (released, error) {
	held, err := open(filepath.Join(images, component+".tar"))
	if err != nil {
		return released{}, err
	}
	if err := held.accounted(); err != nil {
		return released{}, err
	}
	built, err := buildinfo.Read(bytes.NewReader(held.files[componentFile]))
	if err != nil {
		return released{}, fmt.Errorf("%s says nothing of how it was built: %w", componentFile, err)
	}
	repository := registry + "/" + component
	materials, err := held.materials(component, repository, built)
	if err != nil {
		return released{}, err
	}
	if err := os.WriteFile(filepath.Join(images, component+".spdx.json"), materials, 0o600); err != nil {
		return released{}, err
	}
	return released{Component: component, Image: repository, Digest: held.digest, Materials: digested(materials)}, nil
}
