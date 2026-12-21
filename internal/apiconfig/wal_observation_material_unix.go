//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"

	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

// Kubelet replaces the entire projected volume when the ServiceAccount token
// rotates. Only a change in the PostgreSQL trust material should reopen its
// read-only pools. The rotating observer serializes generation checks. Its
// cache contains a digest of public certificates and no key material.
func walTLSGeneration(directory string) func() ([sha256.Size]byte, error) {
	var last string
	var cached [sha256.Size]byte
	return func() ([sha256.Size]byte, error) {
		var empty [sha256.Size]byte
		mount, err := openProjectedMount(directory)
		if err != nil {
			return empty, err
		}
		defer mount.close()
		generation := readLink(mount.fd, "..data")
		if !projectedGeneration.MatchString(generation) {
			return empty, trustedfile.ErrUnsafe
		}
		if generation == last {
			return cached, nil
		}
		names := []string{"postgres-ca.crt", "postgres-server.crt", "postgres-replication.crt", "observer.crt", "observer.key", "primary.dsn", "standby.dsn"}
		var digest [sha256.Size]byte
		err = mount.withGeneration(names, 1, func(fd int) error {
			hash := sha256.New()
			for _, name := range names[:4] {
				body, err := readProjectedFile(fd, name, maxCertificateSize, false, nil)
				if err != nil || len(body) == 0 {
					return trustedfile.ErrUnsafe
				}
				if name == "observer.crt" {
					key, err := readProjectedFile(fd, "observer.key", maxPrivateKeySize, true, nil)
					if err != nil {
						return err
					}
					_, err = parseKeyPair(body, key)
					clear(key)
					if err != nil {
						return err
					}
				}
				sum := sha256.Sum256(body)
				hash.Write(sum[:])
			}
			// A new projection cannot redirect a long-lived observer to the
			// genesis consumer, another database or an unreviewed credential.
			for _, target := range []struct{ file, service string }{{"primary.dsn", "rw"}, {"standby.dsn", "ro"}} {
				dsn, err := readProjectedFile(fd, target.file, maxDSNSize, true, nil)
				if err != nil {
					return err
				}
				expected := "postgresql://iori_wal_observer@iori-postgres-" + target.service + ".prt-iori.svc:5432/iori?sslmode=verify-full&sslcert=" + directory + "/observer.crt&sslkey=" + directory + "/observer.key"
				exact := string(dsn) == expected
				clear(dsn)
				if !exact {
					return trustedfile.ErrUnsafe
				}
			}
			copy(digest[:], hash.Sum(nil))
			return nil
		})
		if err != nil || readLink(mount.fd, "..data") != generation {
			return empty, trustedfile.ErrUnsafe
		}
		last, cached = generation, digest
		return digest, nil
	}
}
