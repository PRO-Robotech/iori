// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	signingConfig = `{"mediaType":"application/vnd.dev.sigstore.signingconfig.v0.2+json","rekorTlogConfig":{},"tsaConfig":{}}`
	trustedRoot   = `{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}`
	maxManifest   = 4 << 20
	maxBundle     = 32 << 10
)

var cosignVersion = regexp.MustCompile(`(?m)^GitVersion:[[:blank:]]+v3\.1\.6[[:blank:]]*$`)

type tooling struct {
	dir, cosign, skopeo string
	publicKey           []byte
	env                 []string
}

func openTooling(verify certificateVerifier, validateToken func([]byte) error) (result tooling, release func(), err error) {
	cosign, err := installedExecutable("cosign")
	if err != nil {
		return result, nil, err
	}
	skopeo, err := installedExecutable("skopeo")
	if err != nil {
		return result, nil, err
	}
	key, err := readLocal(privateKeyPath, 16<<10)
	if err != nil {
		return result, nil, errors.New("could not read the cert-manager publisher private key")
	}
	defer clear(key)
	certificate, err := readLocal(certificatePath, 32<<10)
	if err != nil {
		return result, nil, errors.New("could not read the cert-manager publisher certificate")
	}
	issuer, err := readLocal(signerIssuerPath, 16<<10)
	if err != nil {
		return result, nil, errors.New("could not read the OpenBao image-signing intermediate")
	}
	root, err := readLocal(signerRootPath, 16<<10)
	if err != nil {
		return result, nil, errors.New("could not read the OpenBao publisher root")
	}
	publicKey, err := publicSigner(key, certificate, issuer, root, time.Now(), verify)
	if err != nil {
		return result, nil, err
	}

	dir, err := os.MkdirTemp(workMount, "publisher-")
	if err != nil {
		return result, nil, errors.New("could not allocate private publisher memory")
	}
	closeWork := func() { _ = os.RemoveAll(dir) }
	defer func() {
		if err != nil {
			closeWork()
		}
	}()
	for _, name := range []string{"docker", "tuf", "cache", "config"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0700); err != nil {
			return result, nil, errors.New("could not initialize private publisher memory")
		}
	}
	for name, content := range map[string][]byte{
		"publisher.pub": publicKey, "signing.json": []byte(signingConfig),
		"trusted.json": []byte(trustedRoot),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0600); err != nil {
			return result, nil, errors.New("could not stage the public verification profile")
		}
	}
	// Cosign reads the same key bytes verified against the certificate, even
	// if cert-manager updates the projected volume during publication.
	if err := os.WriteFile(filepath.Join(dir, "publisher.key"), key, 0600); err != nil {
		return result, nil, errors.New("could not stage the signing key in private publisher memory")
	}
	token, err := readLocal(zotTokenPath, 16<<10)
	if err != nil {
		return result, nil, errors.New("could not read the projected Zot publisher identity")
	}
	defer clear(token)
	if validateToken != nil {
		if err := validateToken(token); err != nil {
			return result, nil, err
		}
	}
	if err := writeDockerCredential(dir, token); err != nil {
		return result, nil, err
	}
	return tooling{dir: dir, cosign: cosign, skopeo: skopeo, publicKey: publicKey, env: []string{
		"PATH=/usr/bin:/usr/local/bin", "HOME=" + dir, "TMPDIR=" + dir, "DOCKER_CONFIG=" + filepath.Join(dir, "docker"),
		"SSL_CERT_FILE=" + zotCA, "SSL_CERT_DIR=/inputs/zot", "TUF_ROOT=" + filepath.Join(dir, "tuf"),
		"XDG_CACHE_HOME=" + filepath.Join(dir, "cache"), "XDG_CONFIG_HOME=" + filepath.Join(dir, "config"),
	}}, closeWork, nil
}

func installedExecutable(name string) (string, error) {
	for _, bin := range []string{"/usr/bin", "/usr/local/bin", "/ko-app"} {
		path := filepath.Join(bin, name)
		info, err := os.Stat(path)
		if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			return path, nil
		}
	}
	return "", errors.New("the pinned tooling image is missing " + name)
}

func readLocal(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > limit {
		return nil, errors.New("invalid bounded publisher input")
	}
	return raw, nil
}

func (t tooling) copyAndSign(ctx context.Context, expected subject) (map[string]string, error) {
	if err := verifyCarrierInput(ctx, expected.digest); err != nil {
		return nil, err
	}
	if err := t.verifyVersion(ctx); err != nil {
		return nil, err
	}
	if err := t.copyCarrier(ctx, expected); err != nil {
		return nil, err
	}
	if err := t.verifyZotManifest(ctx, expected.image, expected.digest); err != nil {
		return nil, err
	}
	bundle, err := t.signAndVerify(ctx, expected)
	if err != nil {
		return nil, err
	}
	return map[string]string{imageField: expected.image, publicKeyField: string(t.publicKey),
		keyDigestField: hashBytes(t.publicKey), bundleField: string(bundle)}, nil
}

func (t tooling) copyCarrier(ctx context.Context, expected subject) error {
	if err := t.inspectManifest(ctx, expected.digest, "carrier OCI", carrierReference); err != nil {
		return err
	}
	// Skopeo применяет политику OCI по полному пути. Имя образа и дайджест закреплены проверкой layout.
	return t.copyWithPolicy(ctx, "oci", carrierDir, carrierReference, expected.destinationTag, "--preserve-digests")
}

func (t tooling) copyImage(ctx context.Context, source, destination string, options ...string) error {
	// Приложения импортируются из разрешённого реестра по TLS и закреплённому дайджесту.
	options = append(options, "--preserve-digests", "--src-tls-verify=true", "--src-cert-dir", filepath.Dir(sourceCA))
	return t.copyWithPolicy(ctx, "docker", source, "docker://"+source, destination, options...)
}

func (t tooling) copyWithPolicy(ctx context.Context, transport, scope, source, destination string, options ...string) error {
	policy, err := json.Marshal(map[string]any{
		"default": []map[string]string{{"type": "reject"}},
		"transports": map[string]any{transport: map[string]any{
			scope: []map[string]string{{"type": "insecureAcceptAnything"}},
		}},
	})
	if err != nil || os.WriteFile(t.path("copy-policy.json"), policy, 0600) != nil {
		return errors.New("could not pin the copy policy to the authenticated source")
	}
	auth := t.path("docker/config.json")
	args := []string{"--tmpdir", t.dir, "--policy", t.path("copy-policy.json"), "copy"}
	args = append(args, options...)
	args = append(args, "--dest-tls-verify=true",
		"--dest-cert-dir", filepath.Dir(zotCA), "--dest-authfile", auth,
		source, "docker://"+destination)
	_, err = t.command(ctx, "copy the exact image to Zot", t.skopeo, 0, args...)
	return err
}

// Cosign 3 loads only its encrypted key format from --key. Import the
// certified key without generating a second keypair. The temporary wrapper
// and its passphrase never leave this single Pod's private workspace.
func (t tooling) importSigningKey(ctx context.Context) (tooling, error) {
	signer := t
	signer.env = append(append([]string(nil), t.env...), "COSIGN_PASSWORD="+rand.Text())
	if _, err := signer.command(ctx, "import the certified key for Cosign", t.cosign, 0, "import-key-pair",
		"--key", t.path("publisher.key"), "--output-key-prefix", t.path("cosign")); err != nil {
		return tooling{}, err
	}
	imported, err := readLocal(t.path("cosign.pub"), 4096)
	if err != nil || !bytes.Equal(imported, t.publicKey) {
		return tooling{}, errors.New("Cosign imported a different signing identity")
	}
	return signer, nil
}

func (t tooling) signAndVerify(ctx context.Context, expected subject) ([]byte, error) {
	signer, err := t.importSigningKey(ctx)
	if err != nil {
		return nil, err
	}
	bundlePath := t.path("signature.json")
	args := []string{"sign", "--yes", "--key", t.path("cosign.key"),
		"--signing-config", t.path("signing.json"), "--trusted-root", t.path("trusted.json"), "--bundle", bundlePath}
	if expected.referenceAnnotation != "" {
		args = append(args, "--annotations", expected.referenceAnnotation+"="+expected.image)
	}
	if _, err := signer.command(ctx, "sign the Zot image", t.cosign, 0, append(args, expected.image)...); err != nil {
		return nil, err
	}
	bundle, err := readLocal(bundlePath, maxBundle)
	if err != nil || !matchesBundle(bundle, expected) {
		return nil, errors.New("Cosign did not emit a key-only v0.3 bundle for the exact image")
	}
	if err := t.verifySignatures(ctx, expected); err != nil {
		return nil, err
	}
	return bundle, nil
}

func (t tooling) matchesReceipt(expected subject, data map[string]string) bool {
	return len(data) == 4 && data[imageField] == expected.image && data[publicKeyField] == string(t.publicKey) &&
		data[keyDigestField] == hashBytes(t.publicKey) && matchesBundle([]byte(data[bundleField]), expected)
}

func (t tooling) verifyPublished(ctx context.Context, expected subject, bundle []byte) error {
	if err := t.verifyVersion(ctx); err != nil {
		return err
	}
	if err := t.verifyZotManifest(ctx, expected.image, expected.digest); err != nil {
		return err
	}
	if err := os.WriteFile(t.path("signature.json"), bundle, 0600); err != nil {
		return errors.New("could not stage the sealed carrier signature")
	}
	return t.verifySignatures(ctx, expected)
}

func (t tooling) verifyVersion(ctx context.Context) error {
	version, err := t.command(ctx, "read the pinned Cosign version", t.cosign, 16<<10, "version")
	if err != nil || !cosignVersion.Match(version) {
		return errors.New("the publisher tooling must provide Cosign v3.1.6")
	}
	return nil
}

func (t tooling) verifyZotManifest(ctx context.Context, image, digest string) error {
	return t.inspectManifest(ctx, digest, "Zot", "--tls-verify=true", "--authfile", t.path("docker/config.json"),
		"--cert-dir", filepath.Dir(zotCA), "docker://"+image)
}

func (t tooling) inspectManifest(ctx context.Context, digest, label string, args ...string) error {
	options := append([]string{"inspect", "--raw"}, args...)
	raw, err := t.command(ctx, "read the "+label+" image manifest", t.skopeo, maxManifest, options...)
	if err != nil {
		return err
	}
	if "sha256:"+hashBytes(raw) != digest {
		return errors.New("the " + label + " image manifest differs from the pinned digest")
	}
	return nil
}

func (t tooling) verifySignatures(ctx context.Context, expected subject) error {
	verify := []string{"--key", t.path("publisher.pub"), "--trusted-root", t.path("trusted.json"),
		"--check-claims=true", "--insecure-ignore-tlog=true", "--insecure-ignore-sct=true"}
	registry := append([]string{"verify"}, verify...)
	registry = append(registry, "--output", "json", expected.image)
	result, err := t.command(ctx, "verify the Zot image signature", t.cosign, maxBundle, registry...)
	if err != nil {
		return err
	}
	if !matchesRegistrySignature(result, expected) {
		return errors.New("Zot returned no trusted signature for the exact destination reference")
	}
	bundle := append([]string{"verify-blob-attestation"}, verify...)
	bundle = append(bundle, "--bundle", t.path("signature.json"), "--digest", strings.TrimPrefix(expected.digest, "sha256:"),
		"--digestAlg", "sha256", "--type", signatureType)
	_, err = t.command(ctx, "verify the offline image bundle", t.cosign, 0, bundle...)
	return err
}

func (t tooling) path(name string) string { return filepath.Join(t.dir, name) }

func (t tooling) command(ctx context.Context, stage, program string, limit int, arguments ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, program, arguments...)
	cmd.Dir = t.dir
	cmd.Env = t.env
	var output boundedOutput
	if limit != 0 {
		output.limit = limit
		cmd.Stdout = &output
	}
	if err := cmd.Run(); err != nil || ctx.Err() != nil {
		return nil, errors.New("could not " + stage)
	}
	return output.Bytes(), nil
}

type boundedOutput struct {
	bytes.Buffer
	limit int
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.Len() {
		return 0, errors.New("publisher tool response exceeded its size limit")
	}
	return b.Buffer.Write(p)
}

func matchesRegistrySignature(raw []byte, expected subject) bool {
	var result []struct {
		Critical struct {
			Type     string `json:"type"`
			Identity struct {
				Reference string `json:"docker-reference"`
			} `json:"identity"`
			Image struct {
				Digest string `json:"docker-manifest-digest"`
			} `json:"image"`
		} `json:"critical"`
		Optional map[string]json.RawMessage `json:"optional"`
	}
	if json.Unmarshal(raw, &result) != nil {
		return false
	}
	for _, signature := range result {
		if signature.Critical.Type == signatureType && signature.Critical.Identity.Reference == expected.image &&
			signature.Critical.Image.Digest == expected.digest && matchesReferenceAnnotation(signature.Optional, expected) {
			return true
		}
	}
	return false
}

func matchesReferenceAnnotation(fields map[string]json.RawMessage, expected subject) bool {
	if expected.referenceAnnotation == "" {
		return true
	}
	var reference string
	return json.Unmarshal(fields[expected.referenceAnnotation], &reference) == nil && reference == expected.image
}

func matchesBundle(raw []byte, expected subject) bool {
	var bundle struct {
		MediaType    string                     `json:"mediaType"`
		Verification map[string]json.RawMessage `json:"verificationMaterial"`
		Envelope     struct {
			PayloadType string `json:"payloadType"`
			Payload     string `json:"payload"`
			Signatures  []struct {
				Signature string `json:"sig"`
			} `json:"signatures"`
		} `json:"dsseEnvelope"`
	}
	if len(raw) == 0 || len(raw) > maxBundle || json.Unmarshal(raw, &bundle) != nil || bundle.MediaType != bundleMedia ||
		bundle.Envelope.PayloadType != "application/vnd.in-toto+json" || len(bundle.Envelope.Signatures) != 1 ||
		bundle.Envelope.Signatures[0].Signature == "" {
		return false
	}
	for key := range bundle.Verification {
		if key != "publicKey" && key != "tlogEntries" {
			return false
		}
	}
	var key struct {
		Hint string `json:"hint"`
	}
	if json.Unmarshal(bundle.Verification["publicKey"], &key) != nil || key.Hint == "" {
		return false
	}
	if entries, exists := bundle.Verification["tlogEntries"]; exists {
		var logEntries []json.RawMessage
		if json.Unmarshal(entries, &logEntries) != nil || len(logEntries) != 0 {
			return false
		}
	}
	statement, err := base64.StdEncoding.Strict().DecodeString(bundle.Envelope.Payload)
	var evidence struct {
		Type          string `json:"_type"`
		PredicateType string `json:"predicateType"`
		Subject       []struct {
			Digest      map[string]string          `json:"digest"`
			Annotations map[string]json.RawMessage `json:"annotations"`
		} `json:"subject"`
	}
	return err == nil && json.Unmarshal(statement, &evidence) == nil && evidence.Type == "https://in-toto.io/Statement/v1" &&
		evidence.PredicateType == signatureType && len(evidence.Subject) == 1 && len(evidence.Subject[0].Digest) == 1 &&
		evidence.Subject[0].Digest["sha256"] == strings.TrimPrefix(expected.digest, "sha256:") &&
		matchesReferenceAnnotation(evidence.Subject[0].Annotations, expected)
}
