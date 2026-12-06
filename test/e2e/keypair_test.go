//go:build e2e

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

package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/SlashNephy/authentik-operator/api/v1alpha1"
	"github.com/SlashNephy/authentik-operator/internal/authentik"
)

// createKeyPair creates the resource and deletes it after the test, waiting for its finalizer.
func createKeyPair(t *testing.T, keyPair *v1alpha1.AuthentikCertificateKeyPair) {
	t.Helper()
	require.NoError(t, k8s.Create(t.Context(), keyPair))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), waitTimeout)
		defer cancel()
		_ = k8s.Delete(ctx, keyPair)
		for ctx.Err() == nil {
			if apierrors.IsNotFound(k8s.Get(ctx, client.ObjectKeyFromObject(keyPair), &v1alpha1.AuthentikCertificateKeyPair{})) {
				return
			}
			time.Sleep(pollInterval)
		}
	})
}

// waitForKeyPairReady waits until the Ready condition has the reason and returns the resource.
func waitForKeyPairReady(
	t *testing.T, keyPair *v1alpha1.AuthentikCertificateKeyPair, reason string,
) *v1alpha1.AuthentikCertificateKeyPair {
	t.Helper()
	got := &v1alpha1.AuthentikCertificateKeyPair{}
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		require.NoError(c, k8s.Get(t.Context(), client.ObjectKeyFromObject(keyPair), got))
		condition := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionTypeReady)
		require.NotNil(c, condition)
		assert.Equal(c, reason, condition.Reason, condition.Message)
	}, waitTimeout, pollInterval)
	return got
}

// jwks returns the keys that the JWKS endpoint of the Application publishes.
func jwks(t *testing.T, slug string) []map[string]any {
	t.Helper()
	url := authentikURL + "/application/o/" + slug + "/jwks/"
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	require.NoError(t, err)
	response, err := http.DefaultClient.Do(request)
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	require.Equal(t, http.StatusOK, response.StatusCode)
	var body struct {
		Keys []map[string]any `json:"keys"`
	}
	require.NoError(t, json.NewDecoder(response.Body).Decode(&body))
	return body.Keys
}

func TestCertificateKeyPairLifecycle(t *testing.T) {
	t.Parallel()
	namespace := newNamespace(t)
	ctx := t.Context()

	keyPair := &v1alpha1.AuthentikCertificateKeyPair{
		Namespace: namespace, Name: "signing",
		Spec: v1alpha1.AuthentikCertificateKeyPairSpec{
			Name:           namespace + "-signing",
			Algorithm:      v1alpha1.KeyAlgorithmMLDSA65,
			DeletionPolicy: new(v1alpha1.DeletionPolicyDelete),
		},
	}
	// The Application is created first: it waits with ReferenceNotFound until the key is generated.
	app := &v1alpha1.AuthentikApplication{
		Namespace: namespace, Name: appName,
		Spec: v1alpha1.AuthentikApplicationSpec{
			Slug: namespace, Name: "E2E " + namespace,
			DeletionPolicy: new(v1alpha1.DeletionPolicyDelete),
			Provider: &v1alpha1.ProviderSpec{
				Flows: providerFlows(),
				OAuth2: &v1alpha1.OAuth2ProviderSpec{
					RedirectURIs: []v1alpha1.RedirectURI{{URL: "https://" + namespace + ".example.com/callback"}},
					SigningKey: &v1alpha1.CertificateKeyPairReference{
						CertificateKeyPairRef: &v1alpha1.LocalObjectReference{Name: keyPair.Name},
					},
				},
			},
			Access: v1alpha1.AccessSpec{Public: new(true)},
		},
	}
	create(t, app)
	createKeyPair(t, keyPair)

	generated := waitForKeyPairReady(t, keyPair, v1alpha1.ReasonReconciled)
	uuid := generated.Status.UUID
	assert.Equal(t, "mldsa65", generated.Status.KeyType)
	require.NotNil(t, generated.Status.CertExpiry)
	assert.WithinDuration(t, time.Now().AddDate(1, 0, 0), generated.Status.CertExpiry.Time, 24*time.Hour)

	got := waitForReady(t, app, v1alpha1.ReasonReconciled)
	provider, err := ak.GetOAuth2Provider(ctx, int32(*got.Status.ProviderPK))
	require.NoError(t, err)
	assert.Equal(t, &uuid, provider.SigningKey.Get())
	keys := jwks(t, namespace)
	require.Len(t, keys, 1)
	assert.Equal(t, "AKP", keys[0]["kty"])
	assert.Equal(t, "ML-DSA-65", keys[0]["alg"])

	t.Run("deletion waits while the key is in use", func(t *testing.T) {
		require.NoError(t, k8s.Delete(ctx, generated))
		waitForKeyPairReady(t, keyPair, v1alpha1.ReasonKeyPairInUse)
		_, err := ak.GetCertificateKeyPair(ctx, uuid)
		require.NoError(t, err, "the key in use is kept")
	})

	t.Run("deletion completes once the Provider is gone", func(t *testing.T) {
		require.NoError(t, k8s.Delete(ctx, got))
		// The marker on the key is not a user, so used_by becomes empty with the Provider.
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			err := k8s.Get(ctx, client.ObjectKeyFromObject(keyPair), &v1alpha1.AuthentikCertificateKeyPair{})
			assert.True(c, apierrors.IsNotFound(err), "the AuthentikCertificateKeyPair is gone: %v", err)
		}, waitTimeout, pollInterval)
		_, err := ak.GetCertificateKeyPair(ctx, uuid)
		assert.True(t, errors.Is(err, authentik.ErrNotFound), "the key is deleted: %v", err)
	})
}
