/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package main

import (
	"crypto/tls"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/yaml"
)

const (
	annTLSMinVersion     = "arkhe.dev/tls-min-version"
	annTLSPQCGroups      = "arkhe.dev/tls-pqc-hybrid-groups"
	annPQCCutoff         = "arkhe.dev/pqc-transition-cutoff"
	annPQCPhase          = "arkhe.dev/pqc-transition-phase"
	annPQCTargetSigAlg   = "arkhe.dev/pqc-target-signature-algorithm"
	annCBOMAsset         = "arkhe.dev/cbom-asset"
	annCBOMKeyPolicy     = "arkhe.dev/cbom-classical-key-policy"
	annCBOMQuantumKEX    = "arkhe.dev/cbom-quantum-safe-kex"
	annCBOMRotation      = "arkhe.dev/cbom-rotation-policy"
	requiredTLSVersion   = "1.3"
	requiredPQCGroup     = "X25519MLKEM768"
	requiredPQCCutoff    = "2028-01-01"
	requiredRotationPol  = "Always"
	maxShortRotation     = 720 * time.Hour
	minECDSAKeySize      = 384
	certManagerAPIVer    = "cert-manager.io/v1"
	expectedIssuerName   = "selfsigned-issuer"
	algorithmECDSA       = "ECDSA"
	algorithmEd25519     = "Ed25519"
	algorithmRSA         = "RSA"
	issuerManifestRel    = "../config/certmanager/issuer.yaml"
	certManifestRel      = "../config/certmanager/certificate.yaml"
	webhookPatchRel      = "../config/webhook/mutating_webhook_selectors_patch.yaml"
	expectedTargetSigAlg = "ML-DSA-65"
)

type manifestMetadata struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace"`
	Annotations map[string]string `json:"annotations"`
}

type issuerManifest struct {
	APIVersion string           `json:"apiVersion"`
	Kind       string           `json:"kind"`
	Metadata   manifestMetadata `json:"metadata"`
	Spec       struct {
		SelfSigned map[string]any `json:"selfSigned"`
	} `json:"spec"`
}

type certificatePrivateKey struct {
	Algorithm      string `json:"algorithm"`
	Size           int    `json:"size"`
	Encoding       string `json:"encoding"`
	RotationPolicy string `json:"rotationPolicy"`
}

type certificateManifest struct {
	APIVersion string           `json:"apiVersion"`
	Kind       string           `json:"kind"`
	Metadata   manifestMetadata `json:"metadata"`
	Spec       struct {
		Duration    string                 `json:"duration"`
		RenewBefore string                 `json:"renewBefore"`
		PrivateKey  *certificatePrivateKey `json:"privateKey"`
		Usages      []string               `json:"usages"`
		IssuerRef   struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"issuerRef"`
		SecretName string `json:"secretName"`
	} `json:"spec"`
}

type webhookPatchManifest struct {
	APIVersion string           `json:"apiVersion"`
	Kind       string           `json:"kind"`
	Metadata   manifestMetadata `json:"metadata"`
}

func validateTLSAndPQCAnnotations(annotations map[string]string, requireCBOM bool, requireRotationCBOM bool) error {
	if len(annotations) == 0 {
		return fmt.Errorf("missing required TLS/PQC policy annotations")
	}
	if got := strings.TrimSpace(annotations[annTLSMinVersion]); got != requiredTLSVersion {
		return fmt.Errorf("invalid %s: got %q, want %q", annTLSMinVersion, got, requiredTLSVersion)
	}
	groups := strings.Split(annotations[annTLSPQCGroups], ",")
	hasHybridGroup := false
	for _, g := range groups {
		if strings.TrimSpace(g) == requiredPQCGroup {
			hasHybridGroup = true
			break
		}
	}
	if !hasHybridGroup {
		return fmt.Errorf("missing %q in %s (%q)", requiredPQCGroup, annTLSPQCGroups, annotations[annTLSPQCGroups])
	}
	if got := strings.TrimSpace(annotations[annPQCCutoff]); got != requiredPQCCutoff {
		return fmt.Errorf("invalid %s: got %q, want %q", annPQCCutoff, got, requiredPQCCutoff)
	}
	if !requireCBOM {
		return nil
	}
	for _, key := range []string{annPQCPhase, annCBOMAsset, annCBOMKeyPolicy} {
		if strings.TrimSpace(annotations[key]) == "" {
			return fmt.Errorf("missing required CBOM/PQC annotation %q", key)
		}
	}
	if got := strings.TrimSpace(annotations[annPQCTargetSigAlg]); got != expectedTargetSigAlg {
		return fmt.Errorf("invalid %s: got %q, want %q", annPQCTargetSigAlg, got, expectedTargetSigAlg)
	}
	if got := strings.TrimSpace(annotations[annCBOMQuantumKEX]); got != requiredPQCGroup {
		return fmt.Errorf("invalid %s: got %q, want %q", annCBOMQuantumKEX, got, requiredPQCGroup)
	}
	if requireRotationCBOM && strings.TrimSpace(annotations[annCBOMRotation]) == "" {
		return fmt.Errorf("missing required CBOM rotation annotation %q", annCBOMRotation)
	}
	return nil
}

func validateIssuerYAML(raw []byte) error {
	var issuer issuerManifest
	if err := yaml.Unmarshal(raw, &issuer); err != nil {
		return fmt.Errorf("parse issuer YAML: %w", err)
	}
	if issuer.APIVersion != certManagerAPIVer || issuer.Kind != "Issuer" {
		return fmt.Errorf("unexpected issuer GVK: %s/%s", issuer.APIVersion, issuer.Kind)
	}
	if issuer.Metadata.Name != expectedIssuerName {
		return fmt.Errorf("unexpected issuer name: %q", issuer.Metadata.Name)
	}
	if issuer.Spec.SelfSigned == nil {
		return fmt.Errorf("issuer spec.selfSigned must be configured")
	}
	return validateTLSAndPQCAnnotations(issuer.Metadata.Annotations, true, true)
}

func validateCertificateYAML(raw []byte) error {
	var cert certificateManifest
	if err := yaml.Unmarshal(raw, &cert); err != nil {
		return fmt.Errorf("parse certificate YAML: %w", err)
	}
	if cert.APIVersion != certManagerAPIVer || cert.Kind != "Certificate" {
		return fmt.Errorf("unexpected certificate GVK: %s/%s", cert.APIVersion, cert.Kind)
	}
	if err := validateTLSAndPQCAnnotations(cert.Metadata.Annotations, true, false); err != nil {
		return err
	}
	if cert.Spec.IssuerRef.Name != expectedIssuerName {
		return fmt.Errorf("unexpected issuerRef.name: %q", cert.Spec.IssuerRef.Name)
	}

	dur, err := time.ParseDuration(strings.TrimSpace(cert.Spec.Duration))
	if err != nil || dur <= 0 {
		return fmt.Errorf("certificate spec.duration must be a valid positive duration, got %q", cert.Spec.Duration)
	}
	if dur > maxShortRotation {
		return fmt.Errorf("certificate spec.duration %s exceeds short-rotation limit %s", dur, maxShortRotation)
	}

	renewBefore, err := time.ParseDuration(strings.TrimSpace(cert.Spec.RenewBefore))
	if err != nil || renewBefore <= 0 {
		return fmt.Errorf(
			"certificate spec.renewBefore must be a valid positive duration, got %q",
			cert.Spec.RenewBefore,
		)
	}
	if renewBefore >= dur {
		return fmt.Errorf("certificate spec.renewBefore (%s) must be less than spec.duration (%s)", renewBefore, dur)
	}

	if cert.Spec.PrivateKey == nil {
		return fmt.Errorf("certificate spec.privateKey must be explicitly configured (no implicit RSA-2048 default)")
	}
	alg := strings.TrimSpace(cert.Spec.PrivateKey.Algorithm)
	if strings.EqualFold(alg, algorithmRSA) {
		return fmt.Errorf("RSA keys (including RSA-2048) are forbidden by post-2027 PQC policy")
	}
	switch alg {
	case algorithmECDSA:
		if cert.Spec.PrivateKey.Size < minECDSAKeySize {
			return fmt.Errorf(
				"ECDSA key size %d is below minimum %d",
				cert.Spec.PrivateKey.Size,
				minECDSAKeySize,
			)
		}
	case algorithmEd25519:
		// Ed25519 has fixed key size and is allowed in the transitional profile.
	default:
		return fmt.Errorf("unsupported privateKey.algorithm %q (want %s or %s)", alg, algorithmECDSA, algorithmEd25519)
	}
	if strings.TrimSpace(cert.Spec.PrivateKey.RotationPolicy) != requiredRotationPol {
		return fmt.Errorf(
			"privateKey.rotationPolicy must be %q, got %q",
			requiredRotationPol,
			cert.Spec.PrivateKey.RotationPolicy,
		)
	}
	return nil
}

func validateWebhookPatchYAML(raw []byte) error {
	var patch webhookPatchManifest
	if err := yaml.Unmarshal(raw, &patch); err != nil {
		return fmt.Errorf("parse webhook patch YAML: %w", err)
	}
	if patch.Kind != "MutatingWebhookConfiguration" {
		return fmt.Errorf("unexpected webhook patch kind: %q", patch.Kind)
	}
	return validateTLSAndPQCAnnotations(patch.Metadata.Annotations, false, false)
}

func TestOperatorCertManagerManifestsEnforcePQCPolicy(t *testing.T) {
	issuerRaw, err := os.ReadFile(filepath.Clean(issuerManifestRel))
	if err != nil {
		t.Fatalf("read %s: %v", issuerManifestRel, err)
	}
	if err := validateIssuerYAML(issuerRaw); err != nil {
		t.Fatalf("issuer manifest failed fail-closed PQC policy: %v", err)
	}

	certRaw, err := os.ReadFile(filepath.Clean(certManifestRel))
	if err != nil {
		t.Fatalf("read %s: %v", certManifestRel, err)
	}
	if err := validateCertificateYAML(certRaw); err != nil {
		t.Fatalf("certificate manifest failed fail-closed PQC policy: %v", err)
	}

	webhookRaw, err := os.ReadFile(filepath.Clean(webhookPatchRel))
	if err != nil {
		t.Fatalf("read %s: %v", webhookPatchRel, err)
	}
	if err := validateWebhookPatchYAML(webhookRaw); err != nil {
		t.Fatalf("webhook patch manifest failed fail-closed PQC policy: %v", err)
	}
}

func TestHardenTLSConfigEnforcesTLS13AndX25519MLKEM768(t *testing.T) {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	hardenTLSConfig(cfg)

	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion = %#x, want TLS 1.3 (%#x)", cfg.MinVersion, tls.VersionTLS13)
	}
	if len(cfg.CurvePreferences) == 0 || cfg.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatalf("CurvePreferences = %v, want first entry X25519MLKEM768 (%v)", cfg.CurvePreferences, tls.X25519MLKEM768)
	}
	if !slices.Contains(cfg.CurvePreferences, tls.CurveP384) {
		t.Fatalf("CurvePreferences = %v, expected CurveP384 transitional fallback", cfg.CurvePreferences)
	}
}

func TestValidateIssuerManifestRejectsWeakenedConfig(t *testing.T) {
	baseRaw, err := os.ReadFile(filepath.Clean(issuerManifestRel))
	if err != nil {
		t.Fatalf("read %s: %v", issuerManifestRel, err)
	}
	baseStr := string(baseRaw)

	cases := []struct {
		name    string
		mutated string
	}{
		{
			name:    "downgrade TLS 1.2",
			mutated: strings.Replace(baseStr, `arkhe.dev/tls-min-version: "1.3"`, `arkhe.dev/tls-min-version: "1.2"`, 1),
		},
		{
			name: "missing X25519MLKEM768 hybrid group",
			mutated: strings.Replace(
				baseStr,
				`arkhe.dev/tls-pqc-hybrid-groups: "X25519MLKEM768"`,
				`arkhe.dev/tls-pqc-hybrid-groups: "X25519"`,
				1,
			),
		},
		{
			name: "missing 2028-01-01 cutoff",
			mutated: strings.Replace(
				baseStr,
				`arkhe.dev/pqc-transition-cutoff: "2028-01-01"`,
				`arkhe.dev/pqc-transition-cutoff: "2030-01-01"`,
				1,
			),
		},
		{
			name:    "missing CBOM rotation metadata",
			mutated: strings.Replace(baseStr, `arkhe.dev/cbom-rotation-policy: "short-lived-720h-renew-240h"`, "", 1),
		},
		{
			name: "unhardened issuer without annotations",
			mutated: `apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: selfsigned-issuer
  namespace: system
spec:
  selfSigned: {}
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateIssuerYAML([]byte(tc.mutated)); err == nil {
				t.Fatalf("expected fail-closed rejection for %q, got nil error", tc.name)
			}
		})
	}
}

func TestValidateCertificateManifestRejectsWeakenedConfig(t *testing.T) {
	baseRaw, err := os.ReadFile(filepath.Clean(certManifestRel))
	if err != nil {
		t.Fatalf("read %s: %v", certManifestRel, err)
	}
	baseStr := string(baseRaw)

	cases := []struct {
		name    string
		mutated string
	}{
		{
			name: "RSA-2048 forbidden",
			mutated: strings.Replace(
				strings.Replace(baseStr, "algorithm: ECDSA", "algorithm: RSA", 1),
				"size: 384",
				"size: 2048",
				1,
			),
		},
		{
			name:    "weak ECDSA P-256 rejected",
			mutated: strings.Replace(baseStr, "size: 384", "size: 256", 1),
		},
		{
			name:    "rotationPolicy Never rejected",
			mutated: strings.Replace(baseStr, "rotationPolicy: Always", "rotationPolicy: Never", 1),
		},
		{
			name:    "long duration 2160h rejected",
			mutated: strings.Replace(baseStr, "duration: 720h", "duration: 2160h", 1),
		},
		{
			name:    "missing duration rejected",
			mutated: strings.Replace(baseStr, "duration: 720h", "", 1),
		},
		{
			name:    "renewBefore equal to duration rejected",
			mutated: strings.Replace(baseStr, "renewBefore: 240h", "renewBefore: 720h", 1),
		},
		{
			name:    "TLS 1.2 downgrade rejected",
			mutated: strings.Replace(baseStr, `arkhe.dev/tls-min-version: "1.3"`, `arkhe.dev/tls-min-version: "1.2"`, 1),
		},
		{
			name: "implicit privateKey default (RSA-2048) rejected",
			mutated: `apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: serving-cert
  namespace: system
  annotations:
    arkhe.dev/tls-min-version: "1.3"
    arkhe.dev/tls-pqc-hybrid-groups: "X25519MLKEM768"
    arkhe.dev/pqc-transition-cutoff: "2028-01-01"
    arkhe.dev/pqc-transition-phase: "hybrid-pqc-prep"
    arkhe.dev/pqc-target-signature-algorithm: "ML-DSA-65"
    arkhe.dev/cbom-asset: "lmcache-operator-webhook-serving-cert"
    arkhe.dev/cbom-classical-key-policy: "ECDSA-P384-transitional-no-RSA-2048"
    arkhe.dev/cbom-quantum-safe-kex: "X25519MLKEM768"
spec:
  duration: 720h
  renewBefore: 240h
  issuerRef:
    kind: Issuer
    name: selfsigned-issuer
  secretName: webhook-server-cert
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateCertificateYAML([]byte(tc.mutated)); err == nil {
				t.Fatalf("expected fail-closed rejection for %q, got nil error", tc.name)
			}
		})
	}
}
