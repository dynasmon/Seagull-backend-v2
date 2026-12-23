package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"runtime/debug"
	"slices"
	"strings"
	"time"
)

const (
	modulePath = "github.com/dynasmon/Seagull-backend-v2"
	homepage   = "https://" + modulePath
	supplier   = "Organization: Seagull"
	license    = "GPL-3.0-only"
	unasserted = "NOASSERTION"

	versionLabel  = "org.opencontainers.image.version"
	revisionLabel = "org.opencontainers.image.revision"
	rootsPackage  = "ca-certificates"
	rootsDistro   = "debian"
)

type document struct {
	SPDXVersion       string         `json:"spdxVersion"`
	DataLicense       string         `json:"dataLicense"`
	SPDXID            string         `json:"SPDXID"`
	Name              string         `json:"name"`
	DocumentNamespace string         `json:"documentNamespace"`
	CreationInfo      creation       `json:"creationInfo"`
	Packages          []material     `json:"packages"`
	Relationships     []relationship `json:"relationships"`
}

type creation struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
}

type material struct {
	SPDXID                string      `json:"SPDXID"`
	Name                  string      `json:"name"`
	VersionInfo           string      `json:"versionInfo"`
	PackageFileName       string      `json:"packageFileName,omitempty"`
	Supplier              string      `json:"supplier,omitempty"`
	DownloadLocation      string      `json:"downloadLocation"`
	FilesAnalyzed         bool        `json:"filesAnalyzed"`
	Checksums             []checksum  `json:"checksums,omitempty"`
	LicenseConcluded      string      `json:"licenseConcluded"`
	LicenseDeclared       string      `json:"licenseDeclared"`
	CopyrightText         string      `json:"copyrightText"`
	PrimaryPackagePurpose string      `json:"primaryPackagePurpose"`
	ExternalRefs          []reference `json:"externalRefs"`
	Comment               string      `json:"comment,omitempty"`
}

type checksum struct {
	Algorithm     string `json:"algorithm"`
	ChecksumValue string `json:"checksumValue"`
}

type reference struct {
	ReferenceCategory string `json:"referenceCategory"`
	ReferenceType     string `json:"referenceType"`
	ReferenceLocator  string `json:"referenceLocator"`
}

type relationship struct {
	SPDXElementID      string `json:"spdxElementId"`
	RelationshipType   string `json:"relationshipType"`
	RelatedSPDXElement string `json:"relatedSpdxElement"`
}

func (i *image) materials(component, repository string, built *debug.BuildInfo) ([]byte, error) {
	version, revision := i.labels[versionLabel], i.labels[revisionLabel]
	switch {
	case version == "":
		return nil, errors.New("no label of it names the version it was built as")
	case revision == "":
		return nil, errors.New("no label of it names the revision it was built from")
	case !bytes.Contains(i.files[componentFile], []byte(revision)):
		return nil, fmt.Errorf("it is labelled as built from %s, which its component does not report", revision)
	}
	toolchain, settings, err := compiled(component, built)
	if err != nil {
		return nil, err
	}
	roots, err := installed(i.files[rootsRecord], i.files[rootsOrigin])
	if err != nil {
		return nil, err
	}

	source := "git+" + homepage + ".git@" + revision
	packages := []material{
		{
			SPDXID:                "SPDXRef-Image",
			Name:                  repository,
			VersionInfo:           version,
			Supplier:              supplier,
			DownloadLocation:      unasserted,
			Checksums:             summed(i.digest),
			LicenseConcluded:      unasserted,
			LicenseDeclared:       unasserted,
			CopyrightText:         unasserted,
			PrimaryPackagePurpose: "CONTAINER",
			ExternalRefs:          located("oci/"+component, i.digest, "?arch=amd64&repository_url="+repository+"&tag="+url.QueryEscape(version)),
		},
		{
			SPDXID:                "SPDXRef-Component",
			Name:                  modulePath + "/cmd/" + component,
			VersionInfo:           version,
			PackageFileName:       componentFile,
			Supplier:              supplier,
			DownloadLocation:      source,
			Checksums:             summed(digested(i.files[componentFile])),
			LicenseConcluded:      license,
			LicenseDeclared:       license,
			CopyrightText:         unasserted,
			PrimaryPackagePurpose: "APPLICATION",
			ExternalRefs:          located("golang/"+modulePath, version, "#cmd/"+component),
			Comment:               fmt.Sprintf("built by %s with %s", toolchain, settings),
		},
		{
			SPDXID:                "SPDXRef-TrustedRoots",
			Name:                  rootsPackage,
			VersionInfo:           roots.version,
			PackageFileName:       rootsFile,
			Supplier:              "Organization: Debian",
			DownloadLocation:      unasserted,
			Checksums:             summed(digested(i.files[rootsFile])),
			LicenseConcluded:      unasserted,
			LicenseDeclared:       unasserted,
			CopyrightText:         unasserted,
			PrimaryPackagePurpose: "FILE",
			ExternalRefs:          located("deb/"+rootsDistro+"/"+rootsPackage, roots.version, "?arch="+roots.architecture+"&distro="+rootsDistro+"-"+roots.release),
			Comment:               "recorded for scanners in " + rootsOrigin + " and " + rootsRecord,
		},
		library("SPDXRef-GoStandardLibrary", "stdlib", toolchain, strings.TrimPrefix(toolchain, "go"), ""),
	}
	relationships := []relationship{
		{SPDXElementID: "SPDXRef-DOCUMENT", RelationshipType: "DESCRIBES", RelatedSPDXElement: "SPDXRef-Image"},
		{SPDXElementID: "SPDXRef-Image", RelationshipType: "CONTAINS", RelatedSPDXElement: "SPDXRef-Component"},
		{SPDXElementID: "SPDXRef-Image", RelationshipType: "CONTAINS", RelatedSPDXElement: "SPDXRef-TrustedRoots"},
		{SPDXElementID: "SPDXRef-Component", RelationshipType: "DEPENDS_ON", RelatedSPDXElement: "SPDXRef-GoStandardLibrary"},
	}
	modules, err := linkedModules(built.Deps)
	if err != nil {
		return nil, err
	}
	for _, module := range modules {
		packages = append(packages, module)
		relationships = append(relationships, relationship{SPDXElementID: "SPDXRef-Component", RelationshipType: "DEPENDS_ON", RelatedSPDXElement: module.SPDXID})
	}

	encoded, err := json.MarshalIndent(document{
		SPDXVersion:       "SPDX-2.3",
		DataLicense:       "CC0-1.0",
		SPDXID:            "SPDXRef-DOCUMENT",
		Name:              repository + ":" + version,
		DocumentNamespace: homepage + "/spdx/" + component + "-" + strings.TrimPrefix(i.digest, "sha256:"),
		CreationInfo: creation{
			Created:  i.created.UTC().Format(time.RFC3339),
			Creators: []string{"Tool: " + modulePath + "/tools/imagesbom-" + version},
		},
		Packages:      packages,
		Relationships: relationships,
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

func compiled(component string, built *debug.BuildInfo) (toolchain, described string, err error) {
	settings := map[string]string{}
	var recorded []string
	for _, setting := range built.Settings {
		settings[setting.Key] = setting.Value
		recorded = append(recorded, setting.Key+"="+setting.Value)
	}
	fields := strings.Fields(built.GoVersion)
	platform := settings["GOOS"] + "/" + settings["GOARCH"]
	switch {
	case built.Path != modulePath+"/cmd/"+component:
		return "", "", fmt.Errorf("its component is %s, and the image is named %s", built.Path, component)
	case platform != releasedPlatform:
		return "", "", fmt.Errorf("its component is built for %s, and a release for %s", platform, releasedPlatform)
	case settings["CGO_ENABLED"] != "0":
		return "", "", errors.New("its component is built with cgo, and the image holds no C library")
	case settings["-trimpath"] != "true":
		return "", "", errors.New("its component is built without -trimpath, so it holds paths of the machine that built it")
	case len(fields) == 0:
		return "", "", errors.New("its component names no toolchain it was built with")
	}
	return fields[0], strings.Join(recorded, " "), nil
}

type installation struct {
	version, architecture, release string
}

func installed(record, origin []byte) (installation, error) {
	described, distribution := keyed(record, ": "), keyed(origin, "=")
	switch {
	case described["Package"] != rootsPackage:
		return installation{}, fmt.Errorf("%s records the package %q, and the trusted roots are of %s", rootsRecord, described["Package"], rootsPackage)
	case described["Version"] == "" || described["Architecture"] == "":
		return installation{}, fmt.Errorf("%s records no version or no architecture", rootsRecord)
	case distribution["ID"] != rootsDistro:
		return installation{}, fmt.Errorf("%s names the distribution %q, and the trusted roots are of %s", rootsOrigin, distribution["ID"], rootsDistro)
	case distribution["VERSION_ID"] == "":
		return installation{}, fmt.Errorf("%s names no release of %s", rootsOrigin, rootsDistro)
	}
	return installation{version: described["Version"], architecture: described["Architecture"], release: distribution["VERSION_ID"]}, nil
}

func keyed(record []byte, separator string) map[string]string {
	found := map[string]string{}
	for line := range strings.Lines(string(record)) {
		if name, value, separated := strings.Cut(line, separator); separated && !strings.HasPrefix(line, " ") {
			found[name] = strings.Trim(strings.TrimSpace(value), `"`)
		}
	}
	return found
}

func linkedModules(modules []*debug.Module) ([]material, error) {
	identified := map[string]bool{}
	var listed []material
	for _, module := range slices.SortedFunc(slices.Values(modules), func(a, b *debug.Module) int { return strings.Compare(a.Path, b.Path) }) {
		used, said := module, ""
		if module.Replace != nil {
			used, said = module.Replace, "replaces "+module.Path+" "+module.Version
		}
		if used.Version == "" {
			return nil, fmt.Errorf("its component is built with %s replaced by %s, which no module version names", module.Path, used.Path)
		}
		if used.Sum != "" {
			said = strings.TrimSpace(said + " go.sum " + used.Sum)
		}
		identifier := "SPDXRef-GoModule-" + strings.Map(func(character rune) rune {
			if character == '.' || character >= '0' && character <= '9' || character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z' {
				return character
			}
			return '-'
		}, used.Path)
		if identified[identifier] {
			return nil, fmt.Errorf("two modules its component links are both identified as %s", identifier)
		}
		identified[identifier] = true
		listed = append(listed, library(identifier, used.Path, used.Version, used.Version, said))
	}
	return listed, nil
}

func library(identifier, name, version, locatedAt, said string) material {
	return material{
		SPDXID:                identifier,
		Name:                  name,
		VersionInfo:           version,
		DownloadLocation:      unasserted,
		LicenseConcluded:      unasserted,
		LicenseDeclared:       unasserted,
		CopyrightText:         unasserted,
		PrimaryPackagePurpose: "LIBRARY",
		ExternalRefs:          located("golang/"+name, locatedAt, ""),
		Comment:               said,
	}
}

func summed(digest string) []checksum {
	return []checksum{{Algorithm: "SHA256", ChecksumValue: strings.TrimPrefix(digest, "sha256:")}}
}

func located(named, version, qualified string) []reference {
	return []reference{{
		ReferenceCategory: "PACKAGE-MANAGER",
		ReferenceType:     "purl",
		ReferenceLocator:  "pkg:" + named + "@" + url.QueryEscape(version) + qualified,
	}}
}
