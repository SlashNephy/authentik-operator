/*
Copyright 2026 SlashNephy.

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

package v1alpha1_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	authentikv1alpha1 "github.com/SlashNephy/authentik-operator/api/v1alpha1"
)

// newKeyPair returns a valid AuthentikCertificateKeyPair.
func newKeyPair(name string) *authentikv1alpha1.AuthentikCertificateKeyPair {
	return &authentikv1alpha1.AuthentikCertificateKeyPair{
		Name:      name,
		Namespace: testNamespace,
		Spec: authentikv1alpha1.AuthentikCertificateKeyPairSpec{
			Name:      name,
			Algorithm: authentikv1alpha1.KeyAlgorithmECDSA,
		},
	}
}

func TestAuthentikCertificateKeyPairCreateValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(keyPair *authentikv1alpha1.AuthentikCertificateKeyPair)
		// wantErr is a substring of the expected validation error; empty means the object is accepted.
		wantErr string
	}{
		{
			name:   "minimal spec",
			mutate: func(*authentikv1alpha1.AuthentikCertificateKeyPair) {},
		},
		{
			name: "every field",
			mutate: func(keyPair *authentikv1alpha1.AuthentikCertificateKeyPair) {
				keyPair.Spec.Algorithm = authentikv1alpha1.KeyAlgorithmMLDSA65
				keyPair.Spec.ValidityDays = new(int32(1))
				keyPair.Spec.SubjectAltNames = []string{"wiki.example.com"}
				keyPair.Spec.DeletionPolicy = new(authentikv1alpha1.DeletionPolicyDelete)
				keyPair.Spec.Adopt = new(authentikv1alpha1.AdoptionPolicyIfMatch)
			},
		},
		{
			name: "empty name",
			mutate: func(keyPair *authentikv1alpha1.AuthentikCertificateKeyPair) {
				keyPair.Spec.Name = ""
			},
			wantErr: "spec.name",
		},
		{
			name: "unknown algorithm",
			mutate: func(keyPair *authentikv1alpha1.AuthentikCertificateKeyPair) {
				keyPair.Spec.Algorithm = "DSA"
			},
			wantErr: "spec.algorithm",
		},
		{
			name: "zero validity days",
			mutate: func(keyPair *authentikv1alpha1.AuthentikCertificateKeyPair) {
				keyPair.Spec.ValidityDays = new(int32(0))
			},
			wantErr: "spec.validityDays",
		},
		{
			name: "forced adoption",
			mutate: func(keyPair *authentikv1alpha1.AuthentikCertificateKeyPair) {
				keyPair.Spec.Adopt = new(authentikv1alpha1.AdoptionPolicyForce)
			},
			wantErr: "adopt must be Never or IfMatch",
		},
	}

	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			keyPair := newKeyPair(objectName("keypair-create", i))
			tt.mutate(keyPair)

			err := k8sClient.Create(t.Context(), keyPair)
			if err == nil {
				t.Cleanup(func() {
					_ = k8sClient.Delete(t.Context(), keyPair)
				})
			}

			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.True(t, apierrors.IsInvalid(err), "expected an Invalid error, got %v", err)
			assert.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestAuthentikCertificateKeyPairDefaults(t *testing.T) {
	t.Parallel()

	keyPair := newKeyPair("keypair-defaults")
	require.NoError(t, k8sClient.Create(t.Context(), keyPair))
	t.Cleanup(func() {
		_ = k8sClient.Delete(t.Context(), keyPair)
	})

	assert.Equal(t, new(authentikv1alpha1.DeletionPolicyRetain), keyPair.Spec.DeletionPolicy)
	assert.Equal(t, new(authentikv1alpha1.AdoptionPolicyNever), keyPair.Spec.Adopt)
	assert.Nil(t, keyPair.Spec.ValidityDays, "the default validity is applied by the operator on creation")
}

func TestAuthentikCertificateKeyPairUpdateValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		update func(keyPair *authentikv1alpha1.AuthentikCertificateKeyPair)
		// wantErr is a substring of the expected validation error; empty means the update is accepted.
		wantErr string
	}{
		{
			name: "change the deletion policy",
			update: func(keyPair *authentikv1alpha1.AuthentikCertificateKeyPair) {
				keyPair.Spec.DeletionPolicy = new(authentikv1alpha1.DeletionPolicyDelete)
			},
		},
		{
			name: "change the name",
			update: func(keyPair *authentikv1alpha1.AuthentikCertificateKeyPair) {
				keyPair.Spec.Name = "renamed"
			},
			wantErr: "name is immutable",
		},
		{
			name: "change the algorithm",
			update: func(keyPair *authentikv1alpha1.AuthentikCertificateKeyPair) {
				keyPair.Spec.Algorithm = authentikv1alpha1.KeyAlgorithmRSA
			},
			wantErr: "algorithm is immutable",
		},
	}

	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			keyPair := newKeyPair(objectName("keypair-update", i))
			require.NoError(t, k8sClient.Create(t.Context(), keyPair))
			t.Cleanup(func() {
				_ = k8sClient.Delete(t.Context(), keyPair)
			})

			tt.update(keyPair)
			err := k8sClient.Update(t.Context(), keyPair)

			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.True(t, apierrors.IsInvalid(err), "expected an Invalid error, got %v", err)
			assert.ErrorContains(t, err, tt.wantErr)
		})
	}
}
