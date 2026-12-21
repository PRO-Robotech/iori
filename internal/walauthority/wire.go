// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	wireVersion            = 1
	openPhase              = "open"
	confirmPhase           = "confirm"
	readinessPhase         = "readiness"
	contractOpenPhase      = "contract-open"
	contractConfirmPhase   = "contract-confirm"
	contractReadinessPhase = "contract-readiness"

	maxStandbySettingBytes = 1024
)

const (
	primaryUnavailable    = "primary_unavailable"
	durabilityUnavailable = "durability_unavailable"
	readinessReady        = "ready"
)

var (
	wireID        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	physicalSlot  = regexp.MustCompile(`^[a-z0-9_]{1,63}$`)
	walTimeline   = regexp.MustCompile(`^[0-9A-F]{8}$`)
	standbyGroup  = regexp.MustCompile(`^(?:(?i:FIRST|ANY)[[:space:]\x0b]+)?0*1[[:space:]\x0b]*\(([\s\S]*)\)$`)
	bareStandby   = regexp.MustCompile(`^(?:[A-Za-z_][A-Za-z0-9_$]*|[0-9]+)$`)
	quotedStandby = regexp.MustCompile(`^"((?:[^"]|"")*)"$`)
)

type wirePrimary struct {
	NodeName                string `json:"nodeName"`
	SystemIdentifier        string `json:"systemIdentifier"`
	Timeline                string `json:"timeline"`
	ServerAddress           string `json:"serverAddress"`
	Recovery                bool   `json:"recovery"`
	SynchronousStandbyNames string `json:"synchronousStandbyNames"`
	FSYNC                   bool   `json:"fsync"`
	FullPageWrites          bool   `json:"fullPageWrites"`
}

// A health or grant read names only the PostgreSQL session. Replication
// settings belong to the controller's publication. Transaction requests and
// approvals still use the complete wirePrimary, with all eight fields required.
type wireSessionIdentity struct {
	NodeName         string `json:"nodeName"`
	SystemIdentifier string `json:"systemIdentifier"`
	Timeline         string `json:"timeline"`
	ServerAddress    string `json:"serverAddress"`
}

func (p wirePrimary) identity() wireSessionIdentity {
	return wireSessionIdentity{NodeName: p.NodeName, SystemIdentifier: p.SystemIdentifier,
		Timeline: p.Timeline, ServerAddress: p.ServerAddress}
}

type wireStandby struct {
	ApplicationName string `json:"applicationName"`
	Channel         string `json:"channel"`
	Remote          bool   `json:"remote"`
}

type wireApproval struct {
	Generation string      `json:"generation"`
	Primary    wirePrimary `json:"primary"`
	Standby    wireStandby `json:"standby"`
}

type wireFlush struct {
	Channel          string `json:"channel"`
	SystemIdentifier string `json:"systemIdentifier"`
	Timeline         string `json:"timeline"`
	FlushLSN         string `json:"flushLsn"`
	Authenticated    bool   `json:"authenticated"`
}

func contractPhase(phase string) bool {
	return phase == contractOpenPhase || phase == contractConfirmPhase || phase == contractReadinessPhase
}
func confirmsWAL(phase string) bool { return phase == confirmPhase || phase == contractConfirmPhase }
func readsWALReadiness(phase string) bool {
	return phase == readinessPhase || phase == contractReadinessPhase
}

func apiDatabaseContract(contract store.DatabaseContract) bool {
	return contract == store.ContractAPIRuntime || contract == store.ContractAPIReport
}

type wireContract struct {
	Contract    store.DatabaseContract `json:"contract,omitempty"`
	DatabaseOID string                 `json:"databaseOid,omitempty"`
	LoginOID    string                 `json:"loginOid,omitempty"`
}

func (b wireContract) walScope() store.WALScope {
	return store.WALScope{Contract: b.Contract, DatabaseOID: uint32(decimalID(b.DatabaseOID)), LoginOID: uint32(decimalID(b.LoginOID))}
}

func (b wireContract) valid() bool {
	database, login := decimalID(b.DatabaseOID), decimalID(b.LoginOID)
	return b.Contract.Valid() && database > 0 && database <= 1<<32-1 && login > 0 && login <= 1<<32-1
}

type wireRequest struct {
	wireContract
	Version        int         `json:"version"`
	RequestID      string      `json:"requestId"`
	InstallationID string      `json:"installationId"`
	Phase          string      `json:"phase"`
	Primary        wirePrimary `json:"primary"`
	Generation     string      `json:"generation,omitempty"`
	StandbyChannel string      `json:"standbyChannel,omitempty"`
	InsertLSN      string      `json:"insertLsn,omitempty"`
	WaitMillis     *int        `json:"waitMillis,omitempty"`
}

func (r wireRequest) MarshalJSON() ([]byte, error) {
	type fields wireRequest
	if !readsWALReadiness(r.Phase) {
		return json.Marshal(fields(r))
	}
	return json.Marshal(struct {
		fields
		Primary wireSessionIdentity `json:"primary"`
	}{fields(r), r.Primary.identity()})
}

func (r *wireRequest) UnmarshalJSON(raw []byte) error {
	type fields wireRequest
	var envelope struct {
		fields
		Primary json.RawMessage `json:"primary"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return err
	}
	packet := wireRequest(envelope.fields)
	if readsWALReadiness(packet.Phase) {
		type primaryFields wirePrimary
		if err := decodeObject(envelope.Primary, (*primaryFields)(&packet.Primary),
			"nodeName", "systemIdentifier", "timeline", "serverAddress"); err != nil {
			return err
		}
	} else if err := json.Unmarshal(envelope.Primary, &packet.Primary); err != nil {
		return err
	}
	*r = packet
	return nil
}

func (r wireRequest) validServingPrimary() bool {
	if readsWALReadiness(r.Phase) {
		return r.Primary.validServingIdentity()
	}
	return r.Primary.standbyName() != ""
}

type wireResponse struct {
	wireContract
	ContractObservedAt string       `json:"contractObservedAt,omitempty"`
	Version            int          `json:"version"`
	RequestID          string       `json:"requestId"`
	InstallationID     string       `json:"installationId"`
	Phase              string       `json:"phase"`
	ObservedAt         string       `json:"observedAt"`
	Approval           wireApproval `json:"approval"`
	ServingAddress     *string      `json:"servingAddress,omitempty"`
	Flush              *wireFlush   `json:"flush,omitempty"`
}

type wireReadinessResponse struct {
	wireContract
	ContractObservedAt *string `json:"contractObservedAt,omitempty"`
	Version            int     `json:"version"`
	RequestID          string  `json:"requestId"`
	InstallationID     string  `json:"installationId"`
	Phase              string  `json:"phase"`
	Profile            Profile `json:"profile"`
	Status             string  `json:"status"`
	ObservedAt         string  `json:"observedAt"`
}

func decodeReadinessResponse(raw []byte, packet wireRequest, profile Profile) (wireReadinessResponse, error) {
	var reply wireReadinessResponse
	keys := []string{"version", "requestId", "installationId", "phase", "profile", "status", "observedAt"}
	if packet.Phase == contractReadinessPhase {
		if !packet.wireContract.valid() || !apiDatabaseContract(packet.Contract) {
			return wireReadinessResponse{}, errInvalidResponse
		}
		keys = append(keys, "contract", "databaseOid", "loginOid", "contractObservedAt")
	}
	if !readsWALReadiness(packet.Phase) || !utf8.Valid(raw) || decodeObject(raw, &reply, keys...) != nil ||
		reply.Version != packet.Version || reply.RequestID != packet.RequestID || reply.InstallationID != packet.InstallationID ||
		reply.Phase != packet.Phase || reply.Profile == "" || !profile.Matches(reply.Profile) || reply.wireContract != packet.wireContract {
		return wireReadinessResponse{}, errInvalidResponse
	}
	return reply, nil
}

func decodeResponse(raw []byte, phase string, profile Profile) (wireResponse, error) {
	var response wireResponse
	if readsWALReadiness(phase) {
		return response, errInvalidResponse
	}
	keys := []string{"version", "requestId", "installationId", "phase", "observedAt", "approval"}
	if contractPhase(phase) {
		keys = append(keys, "contract", "databaseOid", "loginOid", "contractObservedAt")
	}
	if confirmsWAL(phase) {
		keys = append(keys, "flush")
	}
	optionalKey := ""
	if profile == ProfileKindSingleNode {
		optionalKey = "servingAddress"
	}
	if !utf8.Valid(raw) || decodeObjectWithOptionalKey(raw, &response, optionalKey, keys...) != nil {
		return wireResponse{}, errInvalidResponse
	}
	return response, nil
}

func (p *wirePrimary) UnmarshalJSON(raw []byte) error {
	type fields wirePrimary
	return decodeObject(raw, (*fields)(p), "nodeName", "systemIdentifier", "timeline",
		"serverAddress", "recovery", "synchronousStandbyNames", "fsync", "fullPageWrites")
}

func (s *wireStandby) UnmarshalJSON(raw []byte) error {
	type fields wireStandby
	return decodeObject(raw, (*fields)(s), "applicationName", "channel", "remote")
}

func (a *wireApproval) UnmarshalJSON(raw []byte) error {
	type fields wireApproval
	return decodeObject(raw, (*fields)(a), "generation", "primary", "standby")
}

func (f *wireFlush) UnmarshalJSON(raw []byte) error {
	type fields wireFlush
	return decodeObject(raw, (*fields)(f), "channel", "systemIdentifier", "timeline", "flushLsn", "authenticated")
}

func decodeObject(raw []byte, dst any, keys ...string) error {
	return decodeObjectWithOptionalKey(raw, dst, "", keys...)
}

// Require each listed key once, including booleans with value false.
func decodeObjectWithOptionalKey(raw []byte, dst any, optionalKey string, keys ...string) error {
	reader := json.NewDecoder(bytes.NewReader(raw))
	if token, err := reader.Token(); err != nil || token != json.Delim('{') {
		return errInvalidResponse
	}
	seen := make(map[string]bool, len(keys))
	for reader.More() {
		token, err := reader.Token()
		key, ok := token.(string)
		optional := optionalKey != "" && key == optionalKey
		if err != nil || !ok || seen[key] || (!optional && !slices.Contains(keys, key)) {
			return errInvalidResponse
		}
		seen[key] = true
		var value json.RawMessage
		if err := reader.Decode(&value); err != nil || bytes.Equal(value, []byte("null")) {
			return errInvalidResponse
		}
	}
	if optionalKey != "" {
		delete(seen, optionalKey)
	}
	if token, err := reader.Token(); err != nil || token != json.Delim('}') || len(seen) != len(keys) {
		return errInvalidResponse
	}
	if _, err := reader.Token(); err != io.EOF {
		return errInvalidResponse
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return errInvalidResponse
	}
	return nil
}

func validKindAddressChange(previous, serving string) bool {
	return previous != serving && canonicalPodAddress(previous) && canonicalPodAddress(serving)
}

func canonicalPodAddress(raw string) bool {
	ip, err := netip.ParseAddr(raw)
	return err == nil && ip.Zone() == "" && !ip.Is4In6() && ip.IsGlobalUnicast() && ip.String() == raw
}

func (p wirePrimary) validServingIdentity() bool {
	address, err := netip.ParseAddr(p.ServerAddress)
	return err == nil && address.Zone() == "" && !address.IsUnspecified() && !address.IsMulticast() &&
		pgName(p.NodeName) && decimalID(p.SystemIdentifier) != 0 && walTimeline.MatchString(p.Timeline) &&
		p.Timeline != "00000000" && !p.Recovery
}

func (p wirePrimary) standbyName() string {
	if !p.validServingIdentity() || !p.FSYNC || !p.FullPageWrites {
		return ""
	}
	return singleStandbyName(p.SynchronousStandbyNames)
}

func (a wireApproval) generation(profile Profile) uint64 {
	name := a.Primary.standbyName()
	if name == "" || !pgName(a.Standby.ApplicationName) || !strings.EqualFold(name, a.Standby.ApplicationName) ||
		!validWALChannel(a.Standby.Channel) || !profile.allowsStandby(a.Standby.Remote) {
		return 0
	}
	return decimalID(a.Generation)
}

func validWALChannel(channel string) bool {
	return wireID.MatchString(channel) || physicalSlot.MatchString(channel)
}

func (f *wireFlush) proves(a wireApproval, boundary uint64) bool {
	return f != nil && f.Authenticated && f.Channel == a.Standby.Channel &&
		f.SystemIdentifier == a.Primary.SystemIdentifier && f.Timeline == a.Primary.Timeline &&
		parseLSN(f.FlushLSN) >= boundary
}

func pgName(name string) bool {
	if len(name) == 0 || len(name) > 63 || name == "*" || strings.TrimSpace(name) == "" {
		return false
	}
	for _, char := range name {
		if char < ' ' || char > '~' {
			return false
		}
	}
	return true
}

// PostgreSQL admits a bare or double-quoted name and a one-member FIRST/ANY
// group. The special wildcard and any set with alternatives are insufficient.
func singleStandbyName(setting string) string {
	if len(setting) > maxStandbySettingBytes {
		return ""
	}
	const pgSpace = " \t\n\r\f\v"
	name := strings.Trim(setting, pgSpace)
	if group := standbyGroup.FindStringSubmatch(name); group != nil {
		name = strings.Trim(group[1], pgSpace)
	}
	switch {
	case bareStandby.MatchString(name) && !strings.EqualFold(name, "FIRST") && !strings.EqualFold(name, "ANY"):
	case strings.HasPrefix(name, `"`):
		parts := quotedStandby.FindStringSubmatch(name)
		if parts == nil {
			return ""
		}
		name = strings.ReplaceAll(parts[1], `""`, `"`)
	default:
		return ""
	}
	if !pgName(name) {
		return ""
	}
	return name
}

func decimalID(raw string) uint64 {
	value, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || strconv.FormatUint(value, 10) != raw {
		return 0
	}
	return value
}

func parseLSN(raw string) uint64 {
	high, low, ok := strings.Cut(raw, "/")
	if !ok || len(high) > 8 || len(low) > 8 {
		return 0
	}
	a, highErr := strconv.ParseUint(high, 16, 32)
	b, lowErr := strconv.ParseUint(low, 16, 32)
	if highErr != nil || lowErr != nil {
		return 0
	}
	return a<<32 | b
}
