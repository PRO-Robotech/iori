// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func publicPinFixture(discriminator byte) map[string]string {
	values := make(map[string]string, len(installedPublicPinNames))
	for index, name := range installedPublicPinNames {
		value := [32]byte{discriminator, byte(index + 1)}
		encoded := hex.EncodeToString(value[:])
		if strings.HasSuffix(name, ".ed25519") {
			encoded = base64.RawURLEncoding.EncodeToString(value[:])
		}
		values[name] = encoded
	}
	return values
}

func TestInstalledPublicPinsRequireExactCanonicalSet(t *testing.T) {
	valid := publicPinFixture(11)
	if !validInstalledPublicPins(valid, installedPublicPinNames[:]) {
		t.Fatal("canonical fixture did not validate")
	}
	for _, tc := range []struct {
		name   string
		change func(map[string]string)
	}{
		{"omitted unrelated role", func(values map[string]string) { delete(values, publicPinAPICaller) }},
		{"extra role", func(values map[string]string) { values["extra"] = values[publicPinAPICaller] }},
		{"role substituted", func(values map[string]string) {
			values["elsewhere"] = values[publicPinAPICaller]
			delete(values, publicPinAPICaller)
		}},
		{"zero SPKI", func(values map[string]string) { values[publicPinAPICaller] = strings.Repeat("0", 64) }},
		{"zero Ed25519", func(values map[string]string) { values[publicPinDeliveryProof] = strings.Repeat("A", 43) }},
		{"uppercase SPKI", func(values map[string]string) {
			values[publicPinAPICaller] = strings.ToUpper(values[publicPinAPICaller])
		}},
		{"whitespace", func(values map[string]string) { values[publicPinAPICaller] += "\n" }},
		{"invalid base64 tail", func(values map[string]string) {
			values[publicPinDeliveryProof] = values[publicPinDeliveryProof][:42] + "B"
		}},
		{"reused Ed25519", func(values map[string]string) { values[publicPinDeliveryProof] = values[publicPinWorkloadOwner] }},
		{"reused across encodings", func(values map[string]string) {
			value, _ := hex.DecodeString(values[publicPinAPICaller])
			values[publicPinDeliveryProof] = base64.RawURLEncoding.EncodeToString(value)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := publicPinFixture(11)
			tc.change(values)
			if validInstalledPublicPins(values, installedPublicPinNames[:]) {
				t.Fatal("accepted an invalid public pin set")
			}
		})
	}
}

func TestInstalledDatabaseStatusPublicPinsAreScoped(t *testing.T) {
	const apiSource = `{"installationId":"iori-mvp","platform":{"references":{"databases":{"owner":{
		"origin":"https://iori-vault-workload-route.prt-iori.svc.cluster.local:19443",
		"peerUri":"spiffe://iori-kind.local/owners/iori-proxy"}}}},
		"runtime":{"databaseOrderStatus":{
		"origin":"https://iori-controller-native-create.prt-iori.svc.cluster.local:20443",
		"peerUri":"spiffe://iori-kind.local/owners/iori-database-provider",
		"peerSpkiSha256":"@iori-public:iori-controller-database-provider-server.spki.sha256",
		"caFile":"/var/run/iori/api/backend-servers-ca.crt","timeout":"2s"}}}`
	const controllerSource = `{"installationId":"iori-mvp","accountTemplate":{"installationWorkload":{
		"clusterId":"iori-kind","databaseOrderRegistry":{},"nativeAdmission":{}}},"databaseOrderDirectory":{
		"listen":{"address":":20443","certificateFile":"/var/run/iori/controller/database-provider.crt",
		"keyFile":"/var/run/iori/controller/database-provider.key",
		"clientCAFile":"/var/run/iori/controller/database-provider-client-ca.crt"},"publicationPeer":{},
		"statusPeer":{"peerUri":"spiffe://iori-kind.local/ns/prt-iori/sa/iori-api-to-proxy",
		"peerSpkiSha256":"@iori-public:iori-api-to-proxy-client.spki.sha256"}}}`
	base := publicPinFixture(11)
	status := publicPinFixture(11)
	status[publicPinDatabaseProvider] = strings.Repeat("d", 64)
	var api Config
	decode := func(raw string) publicPinReferences {
		t.Helper()
		if err := decodeStrictJSON([]byte(raw), &api, "API configuration"); err != nil {
			t.Fatal(err)
		}
		return api.installedPublicReferences()
	}
	r := decode(apiSource)
	if err := r.resolveWithLoader([]byte(apiSource), func() (map[string]string, error) { return base, nil }); !errors.Is(err, errInstalledPublicPins) {
		t.Fatalf("API must require the provider pin: %v", err)
	}
	status[publicPinDatabaseProvider] = status[publicPinAPICaller]
	if err := r.resolveWithLoader([]byte(apiSource), func() (map[string]string, error) { return status, nil }); !errors.Is(err, errInstalledPublicPins) {
		t.Fatalf("API must reject a reused provider pin: %v", err)
	}
	status[publicPinDatabaseProvider] = strings.Repeat("d", 64)
	if err := r.resolveWithLoader([]byte(apiSource), func() (map[string]string, error) { return status, nil }); err != nil ||
		api.Runtime.DatabaseOrderStatus.PeerSPKISHA256 != status[publicPinDatabaseProvider] {
		t.Fatalf("API status provider pin did not resolve: %v", err)
	}
	noLoad := func() (map[string]string, error) {
		t.Fatal("invalid database status reference opened the installed pins")
		return nil, nil
	}
	for _, raw := range []string{
		strings.Replace(apiSource, "20443", "20444", 1),
		strings.Replace(apiSource, "19443", "19444", 1),
		strings.Replace(apiSource, `"timeout":"2s"`, `"timeout":"3s"`, 1),
		strings.Replace(apiSource, publicPinDatabaseProvider, publicPinAPICaller, 1),
	} {
		if err := decode(raw).resolveWithLoader([]byte(raw), noLoad); !errors.Is(err, errInstalledPublicPins) {
			t.Fatalf("accepted an API status pin for a different endpoint or field: %v", err)
		}
	}
	var controller assignmentControllerConfig
	readPublicReferenceFixture(t, controllerSource, &controller, controller.installedPublicReferences)
	withProxy := strings.Replace(controllerSource, `"publicationPeer":{},`, `"publicationPeer":{},
		"peerUri":"spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-internal",
		"peerSpkiSha256":"@iori-public:iori-proxy-internal-client.spki.sha256",`, 1)
	var database assignmentControllerConfig
	readPublicReferenceFixture(t, withProxy, &database, database.installedPublicReferences)
	if database.DatabaseOrderDirectory.PeerSPKISHA256 != base[publicPinProxyCaller] {
		t.Fatal("directory did not use the metadata caller's key")
	}
	if controller.DatabaseOrderDirectory.StatusPeer.PeerSPKISHA256 != base[publicPinAPICaller] {
		t.Fatal("controller status did not resolve its existing API caller pin")
	}
	for _, raw := range []string{
		strings.Replace(withProxy, installationProxyInternalURI, installationControllerProxyURI, 1),
		strings.Replace(withProxy, publicPinProxyCaller, publicPinDatabaseProvider, 1),
		strings.Replace(controllerSource, `"publicationPeer":{},`, "", 1),
		strings.Replace(controllerSource, "iori-api-to-proxy\"", "other-peer\"", 1),
		strings.Replace(controllerSource, publicPinAPICaller, publicPinDatabaseProvider, 1),
	} {
		var invalid assignmentControllerConfig
		if err := decodeStrictJSON([]byte(raw), &invalid, "controller configuration"); err != nil {
			t.Fatal(err)
		}
		if err := invalid.installedPublicReferences().resolveWithLoader([]byte(raw), noLoad); !errors.Is(err, errInstalledPublicPins) {
			t.Fatalf("accepted an uninstalled controller status peer: %v", err)
		}
	}
}

func TestInstalledDatabaseEnrollmentWriterPinIsScoped(t *testing.T) {
	const source = `{"installationId":"iori-mvp","vaultProjectionAuthority":{
		"listen":{"address":":11443","clientCAFile":"/var/run/iori/api/candidate-client-ca.crt"},"nativeWorkloads":{}},
		"databaseEnrollmentDirectory":{"clientCaFile":"/var/run/iori/api/database-enrollment-client-ca.crt",
		"writerSpkiSha256":"@iori-public:iori-controller-to-proxy-client.spki.sha256"}}`
	var api Config
	readPublicReferenceFixture(t, source, &api, api.installedPublicReferences)
	if api.DatabaseEnrollmentDirectory.WriterSPKISHA256 != publicPinFixture(11)[publicPinControllerCaller] {
		t.Fatal("database enrollment did not resolve the installed assignment writer pin")
	}
	for _, tc := range []struct{ name, from, to string }{
		{"different installation", "iori-mvp", "other"},
		{"different listener", ":11443", ":11444"},
		{"missing native workloads", `,"nativeWorkloads":{}`, ""},
		{"different client trust", "database-enrollment-client-ca.crt", "different-ca.crt"},
		{"shared projection client trust", "candidate-client-ca.crt", "database-enrollment-client-ca.crt"},
		{"different caller", publicPinControllerCaller, publicPinAPICaller},
		{"platform client field", "writerSpkiSha256", "clientSpkiSha256"},
		{"OpenBao server field", "writerSpkiSha256", "openBaoSpkiSha256"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(strings.Replace(source, tc.from, tc.to, 1))
			var invalid Config
			if err := decodeStrictJSON(raw, &invalid, "API configuration"); err != nil {
				t.Fatal(err)
			}
			if err := invalid.installedPublicReferences().resolveWithLoader(raw, func() (map[string]string, error) {
				t.Fatal("invalid database enrollment reference opened the installed pins")
				return nil, nil
			}); !errors.Is(err, errInstalledPublicPins) {
				t.Fatalf("accepted an uninstalled database enrollment writer: %v", err)
			}
		})
	}
}

func TestInstalledPublicPinReferencesAreScopedAndRedacted(t *testing.T) {
	const source = `{"callerUri":"spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-internal",
		"installationId":"iori-mvp","profile":"kind-single-node","localController":true,
		"allowedCallers":{"proxy":{"uri":"spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-internal",
		"spkiSha256":"@iori-public:iori-proxy-internal-client.spki.sha256"}}}`
	for _, tc := range []struct {
		name, raw string
		loads     int
		ok        bool
	}{
		{"legacy config", strings.Replace(source, publicPinMarker+publicPinProxyCaller, strings.Repeat("a", 64), 1), 0, true},
		{"typed local WAL role", source, 1, true},
		{"typed assignment WAL role", strings.Replace(source, "localController", "controllerObservations", 1), 1, true},
		{"direct WAL reader", strings.Replace(source, `"localController":true`, `"kubernetes":{"namespace":"prt-iori"}`, 1), 0, false},
		{"ambiguous WAL reader", strings.Replace(source, `"localController":true`, `"localController":true,"controllerObservations":true`, 1), 0, false},
		{"escaped marker", strings.Replace(source, "@iori-public:", `\u0040iori-public:`, 1), 1, true},
		{"role swapped", strings.Replace(source, publicPinProxyCaller, publicPinControllerCaller, 1), 0, false},
		{"field swapped", strings.Replace(source, `"callerUri":"spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-internal"`,
			`"callerUri":"@iori-public:iori-proxy-internal-client.spki.sha256"`, 1), 0, false},
		{"path", strings.Replace(source, publicPinProxyCaller, "../../secret-must-not-appear", 1), 0, false},
		{"partial interpolation", strings.Replace(source, "@iori-public:", "prefix-@iori-public:", 1), 0, false},
		{"map key", strings.Replace(source, `"proxy":`, `"@iori-public:`+publicPinProxyCaller+`":`, 1), 0, false},
		{"duplicates", strings.Replace(source, `"spkiSha256":`, `"spkiSha256":"legacy","spkiSha256":`, 1), 0, false},
		{"installation mismatch", strings.Replace(source, "iori-mvp", "different", 1), 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg walOwnerConfiguration
			loads := 0
			err := decodeStrictJSON([]byte(tc.raw), &cfg, "WAL owner configuration")
			if err == nil {
				err = cfg.installedPublicReferences().resolveWithLoader([]byte(tc.raw), func() (map[string]string, error) {
					loads++
					return publicPinFixture(11), nil
				})
			}
			if tc.ok != (err == nil) || loads != tc.loads {
				t.Fatalf("resolve: %v, loads=%d; expected success %v, loads %d", err, loads, tc.ok, tc.loads)
			}
			if tc.loads == 1 && cfg.AllowedCallers["proxy"].SPKISHA256 != publicPinFixture(11)[publicPinProxyCaller] {
				t.Fatal("did not bind the configured WAL role")
			}
			if err != nil && strings.Contains(err.Error(), "secret-must-not-appear") {
				t.Fatal("error exposes configuration content")
			}
		})
	}
}

func fixtureDeliveryProfile(t *testing.T) (string, []string) {
	t.Helper()
	arguments := []string{
		kindDeliveryDomain, kindDeliveryInstallation, kindDeliveryCluster, kindDeliveryProfile, kindDeliveryAudience,
		kindDeliveryCarrierPrefix + "sha256:" + strings.Repeat("a", 64),
		"sha256:" + strings.Repeat("b", 64), "sha256:" + strings.Repeat("c", 64),
	}
	raw, err := json.Marshal(arguments)
	if err != nil {
		t.Fatal(err)
	}
	return deliveryProfileMarker + base64.StdEncoding.EncodeToString(raw), arguments
}

func TestInstalledDeliveryProfileUsesRealSigningPin(t *testing.T) {
	marker, arguments := fixtureDeliveryProfile(t)
	snapshot := publicPinFixture(11)
	address := marker
	r := publicPinReferences{installation: kindDeliveryInstallation}
	r.deliveryProfile(&address, deliveryProfileInputs{carrierImage: arguments[5], ownerCADigest: arguments[7]})
	jsonMarker, _ := json.Marshal(marker)
	if err := r.resolveWithLoader(jsonMarker, func() (map[string]string, error) { return snapshot, nil }); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(append(arguments, snapshot[publicPinDeliveryProof]))
	hash := sha256.Sum256(payload)
	if address != "sha256:"+hex.EncodeToString(hash[:]) {
		t.Fatal("profile digest does not bind the snapshot's delivery key")
	}

	input, _ := json.Marshal(arguments)
	for _, tc := range []struct{ name, encoded string }{
		{"wrong types", base64.StdEncoding.EncodeToString([]byte(`[1,2,{}]`))},
		{"wrong domain", base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(input), kindDeliveryDomain, "other", 1)))},
		{"noncanonical whitespace", base64.StdEncoding.EncodeToString([]byte(" " + string(input)))},
		{"malformed base64", "===bad==="},
		{"wrong carrier", base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(input), kindDeliveryCarrierPrefix, "other.test/app@", 1)))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := deliveryProfileArguments(tc.encoded, kindDeliveryInstallation, deliveryProfileInputs{}); ok {
				t.Fatal("accepted invalid profile input")
			}
		})
	}
	if _, ok := deliveryProfileArguments(strings.TrimPrefix(marker, deliveryProfileMarker), kindDeliveryInstallation,
		deliveryProfileInputs{ownerCADigest: "sha256:" + strings.Repeat("d", 64)}); ok {
		t.Fatal("accepted substituted delivery CA")
	}

	address = marker
	r = publicPinReferences{installation: kindDeliveryInstallation}
	r.deliveryProfile(&address, deliveryProfileInputs{})
	delete(snapshot, publicPinAPICaller)
	err := r.resolveWithLoader(jsonMarker, func() (map[string]string, error) { return snapshot, nil })
	if !errors.Is(err, errInstalledPublicPins) || address != marker {
		t.Fatal("opened a profile without the full pin set")
	}
}

func readPublicReferenceFixture[T any](t *testing.T, raw string, cfg *T, references func() publicPinReferences) {
	t.Helper()
	if err := decodeStrictJSON([]byte(raw), cfg, "startup configuration"); err != nil {
		t.Fatal(err)
	}
	if err := references().resolveWithLoader([]byte(raw), func() (map[string]string, error) {
		return publicPinFixture(11), nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestInstalledPublicPinsResolveOnlyConfiguredProofRoles(t *testing.T) {
	profile, arguments := fixtureDeliveryProfile(t)
	const workloadKey = `{"issuer":"iori-workload-owner","keyId":"v1","publicKey":"@iori-public:workload-owner.ed25519",
		"scopes":[{"kind":"workloads","targetId":"initial-workload","mechanism":"fenced_at_owner"}]}`
	values := publicPinFixture(11)

	apiSource := fmt.Sprintf(`{"installationId":"iori-mvp","platform":{"vault":{"protected":{},
		"roleKey":{"issuer":"iori-kind-vault-projection-proof-signing","keyId":"installation-v1",
		"publicKey":"@iori-public:vault-projection-proof-signing.ed25519"}}},
		"runtime":{"assignmentProof":{"audience":"iori-assignment","keys":[%s]}},
		"vaultProjectionAuthority":{"nativeWorkloads":{"targetId":"initial-workload","profileId":"protected",
		"componentId":"app","profileDigest":%q}}}`, workloadKey, profile)
	var api Config
	readPublicReferenceFixture(t, apiSource, &api, api.installedPublicReferences)
	digest := api.VaultProjectionAuthority.NativeWorkloads.ProfileDigest
	if !validPublicProfileDigest(digest) || api.Platform.Vault.RoleKey.PublicKey != values[publicPinVaultProjectionProof] ||
		api.Runtime.AssignmentProof.Keys[0].PublicKey != values[publicPinWorkloadOwner] {
		t.Fatal("API did not resolve its installed proof roles and workload profile")
	}

	controllerSource := fmt.Sprintf(`{"installationId":"iori-mvp","proofs":{"audience":"iori-assignment","keys":[%s]},
		"accountTemplate":{"installationWorkload":{"clusterId":"iori-kind"},"owners":[
		{"kind":"workloads","targetId":"initial-workload","workloadComponentId":"app","embeddedWorkload":{
		"render":{"carrierImage":%q},"localPlan":{"profileId":"protected","material":{"clusterId":"iori-kind",
		"protectedOwnerCaDigest":%q},"preparation":{"profileDigest":%q,"subjectTokenAudience":"urn:iori:workload"}}}}]}}`,
		workloadKey, arguments[5], arguments[7], profile)
	var controller assignmentControllerConfig
	readPublicReferenceFixture(t, controllerSource, &controller, controller.installedPublicReferences)
	plan := controller.AccountTemplate.Owners[0].EmbeddedWorkload.LocalPlan
	if plan.Preparation.ProfileDigest != digest || controller.Proofs.Keys[0].PublicKey != values[publicPinWorkloadOwner] {
		t.Fatal("controller's installed proof roles do not match the API")
	}

	routeSource := `{"installationId":"iori-mvp","vault":{"openBao":{}},"proof":{"key":{"issuer":"iori-kind-api-route-proof",
		"keyId":"installation-v1","publicKey":"@iori-public:api-route-proof.ed25519"}},
		"projection":{"key":{"issuer":"iori-kind-vault-projection-proof-signing","keyId":"installation-v1",
		"publicKey":"@iori-public:vault-projection-proof-signing.ed25519"}}}`
	var route vaultRouteConfiguration
	readPublicReferenceFixture(t, routeSource, &route, route.installedPublicReferences)
	if route.Proof.Key.PublicKey != values[publicPinAPIRouteProof] || route.Projection.Key.PublicKey != api.Platform.Vault.RoleKey.PublicKey {
		t.Fatal("Vault route's APIRoute and projection proof roles did not resolve")
	}

	for _, invalid := range []string{
		strings.Replace(apiSource, `"kind":"workloads"`, `"kind":"builds"`, 1),
		strings.Replace(apiSource, `"keyId":"installation-v1"`, `"keyId":"elsewhere"`, 1),
		strings.Replace(apiSource, `"profileId":"protected"`, `"profileId":"elsewhere"`, 1),
	} {
		if err := decodeStrictJSON([]byte(invalid), &api, "API configuration"); err != nil {
			t.Fatal(err)
		}
		err := api.installedPublicReferences().resolveWithLoader([]byte(invalid), func() (map[string]string, error) {
			t.Fatal("invalid placement opened the installed public pin volume")
			return nil, nil
		})
		if !errors.Is(err, errInstalledPublicPins) {
			t.Fatal("accepted a marker outside the installed proof's exact role or scope")
		}
	}
}
