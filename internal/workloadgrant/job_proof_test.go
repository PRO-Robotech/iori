// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadgrant

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestJobProofRequiresMatchingInstalledTarget(t *testing.T) {
	now, deploymentConfig, signingKey, roleKey, deploymentRequest := fixture()
	deploymentSigner, deploymentVerifier := newPair(t, deploymentConfig, signingKey, roleKey)
	jobRequest := jobProofRequest(deploymentRequest)
	jobConfig := deploymentConfig
	jobConfig.JobTargetID = jobRequest.Approval.Job.TargetID
	jobSigner, jobVerifier := newPair(t, jobConfig, signingKey, roleKey)
	jobProof, err := jobSigner.Sign(now, jobRequest)
	if err != nil {
		t.Fatal(err)
	}
	got, err := jobVerifier.Verify(now, jobProof, jobRequest.Token)
	if err != nil || !reflect.DeepEqual(got, jobRequest) {
		t.Fatalf("verified Job request = %#v, error = %v", got, err)
	}
	if _, err := deploymentSigner.Sign(now, jobRequest); err != ErrProof {
		t.Fatalf("Deployment signer accepted a Job request: %v", err)
	}
	if _, err := deploymentVerifier.Verify(now, jobProof, jobRequest.Token); err != ErrProof {
		t.Fatalf("Deployment verifier accepted a Job proof: %v", err)
	}
	if _, err := jobSigner.Sign(now, deploymentRequest); err != ErrProof {
		t.Fatalf("Job signer accepted a request without Job provenance: %v", err)
	}
	deploymentProof, err := deploymentSigner.Sign(now, deploymentRequest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jobVerifier.Verify(now, deploymentProof, deploymentRequest.Token); err != ErrProof {
		t.Fatalf("Job verifier accepted a proof without Job provenance: %v", err)
	}
	otherConfig := jobConfig
	otherConfig.JobTargetID = "different-job-target"
	_, otherVerifier := newPair(t, otherConfig, signingKey, roleKey)
	if _, err := otherVerifier.Verify(now, jobProof, jobRequest.Token); err != ErrProof {
		t.Fatalf("other Job target accepted a proof: %v", err)
	}
}

func TestJobProofRejectsInconsistentProvenance(t *testing.T) {
	now, config, signingKey, roleKey, request := fixture()
	request = jobProofRequest(request)
	config.JobTargetID = request.Approval.Job.TargetID
	signer, verifier := newPair(t, config, signingKey, roleKey)
	for _, test := range []struct {
		name string
		edit func(*Approval)
	}{
		{"wrong target", func(a *Approval) { a.Job.TargetID = "other-target" }},
		{"missing owner", func(a *Approval) { a.Job.OwnerID = "" }},
		{"missing controller", func(a *Approval) { a.Job.ControllerID = "" }},
		{"wrong physical name", func(a *Approval) { a.Job.Name = "other-job" }},
		{"run key for another Job", func(a *Approval) { a.Job.RunKey = "other-run" }},
		{"component for another Job", func(a *Approval) { a.Scope.ComponentID = "other-component" }},
		{"project for another Job", func(a *Approval) { a.Scope.ProjectID = "other-project" }},
		{"missing definition digest", func(a *Approval) { a.Job.DefinitionDigest = "" }},
		{"missing change digest", func(a *Approval) { a.Job.ChangeDigest = "" }},
		{"wrong Job UID", func(a *Approval) { a.Job.UID = uid("9") }},
		{"wrong direct owner", func(a *Approval) { a.PodOwnerUID = uid("9") }},
		{"wrong root owner", func(a *Approval) { a.RootControllerUID = uid("9") }},
		{"Pod UID as Job UID", func(a *Approval) {
			a.Job.UID, a.PodOwnerUID, a.RootControllerUID = a.Query.PodUID, a.Query.PodUID, a.Query.PodUID
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := request
			test.edit(&changed.Approval)
			if _, err := signer.Sign(now, changed); err != ErrProof {
				t.Fatalf("signer accepted inconsistent Job provenance: %v", err)
			}
			proof, err := signProof(signingKey, makeClaims(config, signingKey.Issuer, changed, now))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := verifier.Verify(now, proof, changed.Token); err != ErrProof {
				t.Fatalf("verifier accepted inconsistent Job provenance: %v", err)
			}
		})
	}
}

func TestJobProofSignatureBindsEveryProvenanceField(t *testing.T) {
	now, config, signingKey, roleKey, request := fixture()
	request = jobProofRequest(request)
	config.JobTargetID = request.Approval.Job.TargetID
	signer, verifier := newPair(t, config, signingKey, roleKey)
	proof, err := signer.Sign(now, request)
	if err != nil {
		t.Fatal(err)
	}
	header, body, signature := proofSegments(t, proof)
	job := body["approval"].(map[string]any)["job"].(map[string]any)
	for name, value := range job {
		t.Run(name, func(t *testing.T) {
			job[name] = "changed"
			segment, err := canonicalSegment(body)
			job[name] = value
			if err != nil {
				t.Fatal(err)
			}
			if _, err := verifier.Verify(now, header+"."+segment+"."+signature, request.Token); err != ErrProof {
				t.Fatalf("verifier accepted changed Job claim: %v", err)
			}
		})
	}
}

func TestDeploymentProofRejectsExplicitEmptyJob(t *testing.T) {
	now, config, signingKey, roleKey, request := fixture()
	signer, verifier := newPair(t, config, signingKey, roleKey)
	proof, err := signer.Sign(now, request)
	if err != nil {
		t.Fatal(err)
	}
	header, body, _ := proofSegments(t, proof)
	for _, encoding := range []struct {
		name  string
		value any
	}{
		{"null", nil},
		{"empty object", map[string]any{}},
		{"empty fields", JobProvenance{}},
	} {
		t.Run(encoding.name, func(t *testing.T) {
			body["approval"].(map[string]any)["job"] = encoding.value
			segment, err := canonicalSegment(body)
			if err != nil {
				t.Fatal(err)
			}
			input := header + "." + segment
			forged := input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(signingKey.Key, []byte(input)))
			if _, err := verifier.Verify(now, forged, request.Token); err != ErrProof {
				t.Fatalf("verifier accepted explicit empty Job provenance: %v", err)
			}
		})
	}
}

func jobProofRequest(request Request) Request {
	approval := &request.Approval
	approval.Scope.ComponentID = "migrate"
	approval.Job = JobProvenance{OwnerID: "job-owner", TargetID: "job-target", ControllerID: "controller-a",
		RunKey: "migrate.v2", DefinitionDigest: digest('1'), ChangeDigest: digest('2'), UID: uid("8")}
	scope := approval.Scope
	approval.Job.Name = jobledger.JobName(jobledger.Key{InstallationID: scope.InstallationID, ComponentID: scope.ComponentID,
		RunKey: approval.Job.RunKey, Address: store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID,
			ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID}})
	approval.PodOwnerUID, approval.RootControllerUID = approval.Job.UID, approval.Job.UID
	return request
}

func proofSegments(t *testing.T, proof string) (string, map[string]any, string) {
	t.Helper()
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		t.Fatal("malformed compact proof")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	return parts[0], body, parts[2]
}
