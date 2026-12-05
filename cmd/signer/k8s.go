package main

import (
	"errors"
	"fmt"
	"log"
	"net/http"

	"github.com/luisgf/infrabroker/internal/audit"
	"github.com/luisgf/infrabroker/internal/auth"
	"github.com/luisgf/infrabroker/internal/signer"
)

// handleSignK8s is the Kubernetes branch of /v1/sign. The generic gates
// (rate limit, body decode, identity token-char checks, caller resolution,
// forwarder/approved) already ran in handleSign; here we do the k8s-specific
// group authorization, build the k8s intent, sign (mint a bound token), and
// audit with the canonical action.
func (s *server) handleSignK8s(w http.ResponseWriter, r *http.Request, caller string, req signer.WireRequest, isForwarder, selfApproves, effectiveApproved bool, local localSigner, callers signer.CallerTable) {
	// The SSH-only wire knobs are meaningless for a stateless API call and
	// MUST NOT silently no-op (#597): the Intent below is built with a fixed
	// role/purpose and never copies them, so without this gate a request
	// carrying sudo/pty/file_transfer/session_mode or role=bastion /
	// purpose=session would be signed as if they were absent — and a
	// forwarder's approve-and-learn waiver would be bound to a sudo elevation
	// (maybeLearnWaiver copies req.Sudo/SudoUser) that no k8s intent can ever
	// match. Mirror resolveK8s's rejection at the HTTP boundary: 400, audited
	// as denied from the raw (token-char-checked) fields.
	if err := k8sWireShapeError(req); err != nil {
		if aerr := s.auditK8s(caller, req, nil, 0, "denied", nil, err); aerr != nil {
			writeAuditUnavailable(w)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	clusters := local.Clusters()
	// Per-caller group RBAC over the cluster table (mirrors HostSetForCaller).
	// It runs BEFORE the unknown-cluster answer (#672), as the SSH handler
	// applies HostSetForCaller first: a group-restricted caller gets the same
	// 403 "cluster not authorised" for an unknown cluster and for one outside
	// its groups, so the answer is no cluster-name existence oracle. Only an
	// unrestricted caller reaches "unknown cluster".
	if set, restricted := signer.ClusterSetForCaller(caller, clusters, callers); restricted {
		if _, ok := set[req.Host]; !ok {
			if aerr := s.auditK8s(caller, req, nil, 0, "denied", nil, fmt.Errorf("cluster %q outside group for %q", req.Host, caller)); aerr != nil {
				writeAuditUnavailable(w)
				return
			}
			http.Error(w, "cluster not authorised", http.StatusForbidden)
			return
		}
	}
	if _, ok := clusters[req.Host]; !ok {
		if aerr := s.auditK8s(caller, req, nil, 0, "denied", nil, fmt.Errorf("no policy for cluster %q", req.Host)); aerr != nil {
			writeAuditUnavailable(w)
			return
		}
		http.Error(w, "unknown cluster", http.StatusForbidden)
		return
	}

	action := signer.K8sAction{
		Verb:      req.K8sVerb,
		Resource:  req.K8sResource,
		Group:     req.K8sGroup,
		Namespace: req.K8sNamespace,
		Name:      req.K8sName,
	}
	in := signer.Intent{
		Caller:         caller,
		Host:           req.Host,
		TargetType:     signer.TargetTypeK8s,
		K8s:            &action,
		Role:           signer.RoleTarget,
		Purpose:        signer.PurposeOneshot,
		Command:        req.Command,
		DryRun:         req.DryRun,
		Preflight:      req.Preflight,
		Approved:       effectiveApproved,
		EndUser:        req.EndUser,
		EndUserGroups:  req.EndUserGroups,
		EndUserContext: req.EndUserContext,
	}
	issued, err := local.SignIntent(r.Context(), in)
	if err != nil {
		// A mint failure is an infrastructure error, not a policy decision
		// (#455): audit it as "error" with the minter's detail (operator-side),
		// log it, and answer 502 with the generic message so the SA binding and
		// TokenRequest path never reach the broker or the model. The broker maps
		// 5xx to ErrSignerUnavailable and audits "error" too.
		var me *signer.K8sMintError
		if errors.As(err, &me) {
			log.Printf("signer: k8s token mint failed for caller %q on cluster %q: %v", caller, req.Host, me.Detail)
			if aerr := s.auditK8s(caller, req, nil, 0, "error", nil, me.Detail); aerr != nil {
				writeAuditUnavailable(w)
				return
			}
			http.Error(w, me.Error(), http.StatusBadGateway)
			return
		}
		// No token minter / no sa_binding for the end user's groups (#670): a
		// deployment/configuration condition, not a policy decision on the
		// action — the same class as a mint failure, so it is audited "error"
		// and answered 502 (the broker maps 5xx to ErrSignerUnavailable), NOT
		// "denied"/403. signK8s now detects both before the dry-run and
		// approval returns, so this is reached before any approval is asked.
		// The text names no binding; the full error stays in the signer log.
		if errors.Is(err, signer.ErrK8sNoBinding) || errors.Is(err, signer.ErrK8sNoMinter) {
			log.Printf("signer: k8s sign cannot mint for caller %q on cluster %q: %v", caller, req.Host, err)
			if aerr := s.auditK8s(caller, req, nil, 0, "error", nil, err); aerr != nil {
				writeAuditUnavailable(w)
				return
			}
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		// A live policy denial comes back with the projected decision and the
		// NORMALIZED action alongside the error (#598): audit the canonical
		// the policy decided on (resolved group, namespace dropped for a
		// cluster-scoped resource) — like the dry-run denial record — not the
		// raw request fields. Pre-policy failures return no Issued (or a nil
		// action) and fall back to the raw, token-char-checked fields.
		var action *signer.K8sAction
		var dec *signer.DecisionInfo
		if issued != nil {
			action, dec = issued.K8sAction, issued.Decision
		}
		if aerr := s.auditK8s(caller, req, action, 0, "denied", dec, err); aerr != nil {
			writeAuditUnavailable(w)
			return
		}
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	// Persist the token result FIRST; mint the approve-and-learn waiver only after
	// respondSignK8s confirms the bound token was issued AND its "issued" record
	// committed, so a fail-closed audit denial cannot leave a durable, restart-
	// surviving waiver behind (#222, k8s sibling of the SSH path).
	if !s.respondSignK8s(w, caller, req, issued) {
		return
	}
	// #802: record a self-approval distinctly, as the SSH branch does (#118) —
	// four-eyes was deliberately waived for this opted-in caller. Best-effort
	// supplementary marker, ordered after the committed "issued" record and
	// before the waiver mint. Built only from token-safe fields (caller CN and
	// the resolved cluster host), never the free-form req.Command.
	if selfApproves && !isForwarder && req.Approved && issued.Decision != nil && issued.Decision.RequireApproval {
		_ = s.appendAudit(audit.Entry{Caller: caller, Host: s.k8sAuditHost(req.Host), Outcome: "self_approved", TargetType: signer.TargetTypeK8s})
	}
	if isForwarder && req.LearnTTLSeconds > 0 {
		s.maybeLearnWaiver(caller, req, issued)
	}
}

// k8sWireShapeError reports the first SSH-only wire knob set on a k8s sign
// request, or a role/purpose other than target/oneshot — the same conditions
// (and messages) resolveK8s rejects on the Intent, checked here because
// handleSignK8s never copies these fields into the Intent (#597).
func k8sWireShapeError(req signer.WireRequest) error {
	switch {
	case req.Sudo || req.SudoUser != "":
		return fmt.Errorf("k8s intents do not support sudo")
	case req.PTY:
		return fmt.Errorf("k8s intents do not support pty")
	case req.FileTransfer:
		return fmt.Errorf("k8s intents do not support file transfer")
	case req.Purpose != signer.PurposeOneshot || req.SessionMode != "":
		return fmt.Errorf("k8s intents are one-shot only (no sessions)")
	case req.Role != signer.RoleTarget:
		return fmt.Errorf("k8s intents must have role %q", signer.RoleTarget)
	}
	return nil
}

// respondSignK8s audits and writes the response for the three k8s cases:
// dry-run, approval-required, and token issued. It returns true only in the last
// case AND only once the "issued" record has committed, so the caller can gate
// the approve-and-learn waiver on an issuance that actually happened.
func (s *server) respondSignK8s(w http.ResponseWriter, caller string, req signer.WireRequest, issued *signer.Issued) bool {
	if req.DryRun {
		outcome := "dry_run_allowed"
		if issued.Decision != nil && !issued.Decision.Allowed {
			outcome = "dry_run_denied"
		}
		if aerr := s.auditK8s(caller, req, issued.K8sAction, 0, outcome, issued.Decision, nil); aerr != nil {
			writeAuditUnavailable(w)
			return false
		}
		writeJSON(w, http.StatusOK, signer.WireResponse{Decision: issued.Decision})
		return false
	}
	if issued.K8sToken == "" {
		if aerr := s.auditK8s(caller, req, issued.K8sAction, 0, "approval-required", issued.Decision, nil); aerr != nil {
			writeAuditUnavailable(w)
			return false
		}
		writeJSON(w, http.StatusOK, signer.WireResponse{Decision: issued.Decision})
		return false
	}
	// Issuance gate: no durable "issued" record, no bound token in the response.
	// The record carries the key exchange of the TokenRequest call (#877).
	rec := s.k8sAuditEntry(caller, req, issued.K8sAction, issued.Serial, "issued", issued.Decision, nil)
	rec.TLSKex = issued.K8sMintTLSKex
	if aerr := s.appendK8sAudit(rec); aerr != nil {
		writeAuditUnavailable(w)
		return false
	}
	writeJSON(w, http.StatusOK, signer.WireResponse{
		K8sToken:       issued.K8sToken,
		K8sTokenExpiry: issued.K8sTokenExpiry,
		Serial:         issued.Serial,
		Decision:       issued.Decision,
	})
	return true
}

// auditK8s records a k8s issuance decision. The api_server is the audited
// Host. The action is written from STRUCTURED, token-safe fields, never the
// free-form req.Command, so a crafted command cannot splice forged key=value
// tokens into the signed, space-separated token stream on the denial paths
// (where req.Command has not yet been checked against the canonical). Which
// structured fields depends on how far the request got:
//
//   - action != nil (issued, approval-required, dry-run, and a policy denial
//     whether dry-run or live — signK8s hands the normalized action back
//     alongside the denial error, #598): the NORMALIZED action the policy
//     decided on — group filled in from the cluster's resource table,
//     namespace dropped for cluster-scoped resources — so the signed record
//     names exactly the canonical that was matched and will run, like the
//     broker's own record (#456). Its fields passed K8sAction.Validate (no
//     whitespace).
//   - action == nil (pre-policy denials: unknown cluster, group RBAC, SSH-only
//     wire knobs, grammar or normalization failure, mint error): the raw
//     req.K8s* fields, which the token-char gate in handleSign has already
//     checked.
//
// A k8s_apply manifest is never logged verbatim (it can carry a Secret) — its
// sha256 rides in body_sha256, added by the broker's execution entry, not here.
// auditK8s is the single audit funnel for the /v1/sign Kubernetes branch. Like
// auditEmission it returns an error in fail-closed mode so the caller denies the
// request (no bound token leaves the signer) when the log cannot be written.
func (s *server) auditK8s(caller string, req signer.WireRequest, action *signer.K8sAction, serial uint64, outcome string, dec *signer.DecisionInfo, err error) error {
	return s.appendK8sAudit(s.k8sAuditEntry(caller, req, action, serial, outcome, dec, err))
}

// appendK8sAudit counts and appends a record built by k8sAuditEntry. Split from
// auditK8s so the "issued" path can add the mint's tls_kex first (#877).
func (s *server) appendK8sAudit(e audit.Entry) error {
	signRequestsTotal.With(e.Outcome).Inc()
	return s.appendAudit(e)
}

// k8sAuditEntry builds the record auditK8s appends; see auditK8s.
func (s *server) k8sAuditEntry(caller string, req signer.WireRequest, action *signer.K8sAction, serial uint64, outcome string, dec *signer.DecisionInfo, err error) audit.Entry {
	host := s.k8sAuditHost(req.Host)
	if action == nil {
		action = &signer.K8sAction{
			Verb:      req.K8sVerb,
			Resource:  req.K8sResource,
			Group:     req.K8sGroup,
			Namespace: req.K8sNamespace,
			Name:      req.K8sName,
		}
	}
	resource := action.Resource
	if action.Group != "" {
		resource += "." + action.Group
	}
	ns, name := action.Namespace, action.Name
	if ns == "" {
		ns = "-"
	}
	if name == "" {
		name = "-"
	}
	cmd := "target=k8s verb=" + action.Verb + " resource=" + resource + " ns=" + ns + " name=" + name
	if req.EndUser != "" {
		cmd += " user=" + req.EndUser
	}
	if req.EndUserContext != "" {
		cmd += " ctx=" + req.EndUserContext
	}
	e := audit.Entry{
		Caller:         caller,
		EndUserContext: req.EndUserContext,
		Host:           host,
		Command:        cmd,
		Serial:         serial,
		Outcome:        outcome,
		TargetType:     signer.TargetTypeK8s,
	}
	if dec != nil {
		e.PolicyRule = dec.MatchedRule
		e.Warning = dec.Warning
	}
	if err != nil {
		e.Err = err.Error()
	}
	return e
}

// k8sAuditHost is the audited Host for a cluster: its api_server when known,
// otherwise the sanitized requested name.
func (s *server) k8sAuditHost(cluster string) string {
	if cp, ok := s.currentClusters()[cluster]; ok {
		return cp.APIServer
	}
	return safeAuditHost(cluster)
}

// currentClusters returns the compiled cluster table under RLock.
func (s *server) currentClusters() signer.ClusterTable {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.local.Clusters()
}

// handleClusters serves GET /v1/clusters: the connectivity data for the
// clusters accessible to the caller (group-filtered like /v1/hosts, and
// gated by per-cluster allowed_callers). Internal policy — token_file, SA
// bindings, rules — is never exposed.
func (s *server) handleClusters(w http.ResponseWriter, r *http.Request) {
	caller, err := auth.CallerCN(r)
	if err != nil {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return
	}
	s.mu.RLock()
	clusters := s.local.Clusters()
	callers := s.callers
	forwarders := s.forwarders
	s.mu.RUnlock()

	peerCN := caller
	caller, ok := resolveCaller(caller, r.Header.Get(signer.HeaderOnBehalfOf), forwarders)
	if !ok {
		http.Error(w, "on_behalf_of not allowed for this caller", http.StatusForbidden)
		return
	}

	// Kill switch (#203): a frozen caller learns no cluster connectivity, even
	// though /v1/clusters mints no token (info-disclosure only — api_server,
	// inlined CA PEM, groups). Tests the raw peer CN too, since a forwarder's
	// traffic is always on_behalf_of.
	if subj, frozen := s.frozenSubject(peerCN, caller, ""); frozen {
		// Same per-frozen-subject audit budget as /v1/hosts (#828): always
		// 403; the budget only decides whether this denial is audited.
		if s.admitFrozenDenialAudit(subj) {
			// Best-effort, like /v1/hosts: a broken log must not turn
			// discovery into a 500.
			_ = s.appendAudit(audit.Entry{
				Caller:  caller,
				Outcome: "frozen_denied",
				Err:     fmt.Sprintf("frozen: %s=%s", subj.Kind, subj.Value),
			})
		}
		http.Error(w, "subject is frozen", http.StatusForbidden)
		return
	}

	result := make(map[string]signer.WireClusterInfo, len(clusters))
	for name, cp := range clusters {
		if !cp.AllowsCaller(caller) {
			continue
		}
		wire := signer.WireClusterInfo{
			APIServer: cp.APIServer,
			CACertPEM: string(cp.CAPEM),
			Groups:    cp.Groups,
			// The broker enforces it on every action call; dropping it here
			// would let the broker silently fall back to a classical key
			// exchange with the API server (#877).
			RequirePQKex: cp.RequirePQKex,
		}
		for _, rd := range cp.ExtraResources {
			wire.ExtraResources = append(wire.ExtraResources, signer.ResourceDef{
				Resource: rd.Resource, Group: rd.Group, Version: rd.Version,
				Kind: rd.Kind, Namespaced: rd.Namespaced,
			})
		}
		result[name] = wire
	}
	if set, restricted := signer.ClusterSetForCaller(caller, clusters, callers); restricted {
		for name := range result {
			if _, ok := set[name]; !ok {
				delete(result, name)
			}
		}
	}
	writeJSON(w, http.StatusOK, result)
}
