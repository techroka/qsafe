// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package collectors

import (
	"bytes"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"qsafe/agent/guard"
	"qsafe/job"
)

// TypeJavaKeystore is emitted for keystore containers.
const TypeJavaKeystore = "java-keystore"

var keystoreExts = map[string]bool{".jks": true, ".jceks": true, ".p12": true, ".pfx": true, ".keystore": true, ".truststore": true}

// Keystore detects Java/PKCS#12 keystores by magic bytes. It reads only the
// first 16 bytes; entries are never parsed and no password is ever used.
type Keystore struct{}

func (Keystore) Name() string { return "keystore" }

func (Keystore) Match(path string, info fs.FileInfo) bool {
	return keystoreExts[strings.ToLower(filepath.Ext(path))]
}

func (Keystore) Collect(path string, info fs.FileInfo) ([]job.Finding, []string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	head := make([]byte, 16)
	n, _ := io.ReadFull(f, head)
	head = head[:n]
	typ := DetectKeystoreType(head)
	ext := strings.ToLower(filepath.Ext(path))
	if typ == "" {
		return nil, []string{path + ": keystore extension " + ext + " but unknown magic; ignored"}, nil
	}
	return []job.Finding{{
		Type: TypeJavaKeystore,
		Path: path,
		Params: map[string]string{
			"keystore_type": typ,
			"size_bytes":    strconv.FormatInt(info.Size(), 10),
			"extension":     ext,
			"entries":       "not parsed",
		},
		Evidence: typ + " keystore detected by magic bytes (entries not parsed, no password used)",
	}}, nil, nil
}

// DetectKeystoreType identifies JKS, JCEKS and PKCS#12 from header bytes.
func DetectKeystoreType(head []byte) string {
	switch {
	case bytes.HasPrefix(head, []byte{0xFE, 0xED, 0xFE, 0xED}):
		return "JKS"
	case bytes.HasPrefix(head, []byte{0xCE, 0xCE, 0xCE, 0xCE}):
		return "JCEKS"
	case guard.LooksLikePKCS12Header(head):
		return "PKCS12"
	}
	return ""
}
