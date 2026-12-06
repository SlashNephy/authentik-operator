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

package controller

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	api "goauthentik.io/api/v3"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/SlashNephy/authentik-operator/api/v1alpha1"
	"github.com/SlashNephy/authentik-operator/internal/authentik/fake"
	"github.com/SlashNephy/authentik-operator/internal/ownership"
)

const (
	opGenerateCertificateKeyPair = "GenerateCertificateKeyPair"
	opPatchCertificateKeyPair    = "PatchCertificateKeyPair"
	opDeleteCertificateKeyPair   = "DeleteCertificateKeyPair"
)

func (c *recordingClient) GenerateCertificateKeyPair(ctx context.Context, request *api.CertificateGenerationRequest) (*api.CertificateKeyPair, error) {
	c.record(opGenerateCertificateKeyPair)
	return c.Client.GenerateCertificateKeyPair(ctx, request)
}

func (c *recordingClient) PatchCertificateKeyPair(ctx context.Context, uuid string, request *api.PatchedCertificateKeyPairRequest) (*api.CertificateKeyPair, error) {
	c.record(opPatchCertificateKeyPair)
	return c.Client.PatchCertificateKeyPair(ctx, uuid, request)
}

func (c *recordingClient) DeleteCertificateKeyPair(ctx context.Context, uuid string) error {
	c.record(opDeleteCertificateKeyPair)
	return c.Client.DeleteCertificateKeyPair(ctx, uuid)
}

// keyPairFixture is an authentik fake and a reconciler of AuthentikCertificateKeyPairs that uses it.
type keyPairFixture struct {
	authentik  *recordingClient
	reconciler *AuthentikCertificateKeyPairReconciler
	recorder   *events.FakeRecorder
	namespace  string
	// name is unique to the fixture, because the name index is cluster-wide and tests run in parallel.
	name string
}

func newKeyPairFixture(t *testing.T) *keyPairFixture {
	t.Helper()
	c := &recordingClient{Client: fake.New()}
	namespace := &corev1.Namespace{GenerateName: "test-"}
	require.NoError(t, k8sClient.Create(t.Context(), namespace))
	recorder := events.NewFakeRecorder(100)
	return &keyPairFixture{
		authentik: c,
		reconciler: &AuthentikCertificateKeyPairReconciler{
			Client:         indexedClient,
			Scheme:         scheme,
			Authentik:      c,
			Markers:        NewMarkerCache(ownership.NewMarker(c, testRole), resyncInterval),
			Recorder:       recorder,
			ResyncInterval: resyncInterval,
		},
		recorder:  recorder,
		namespace: namespace.Name,
		name:      namespace.Name,
	}
}

func (f *keyPairFixture) create(t *testing.T, spec v1alpha1.AuthentikCertificateKeyPairSpec) *v1alpha1.AuthentikCertificateKeyPair {
	t.Helper()
	keyPair := &v1alpha1.AuthentikCertificateKeyPair{
		Namespace:    f.namespace,
		GenerateName: "keypair-",
		Spec:         spec,
	}
	require.NoError(t, k8sClient.Create(t.Context(), keyPair))
	return keyPair
}

func (f *keyPairFixture) spec(algorithm v1alpha1.KeyAlgorithm) v1alpha1.AuthentikCertificateKeyPairSpec {
	return v1alpha1.AuthentikCertificateKeyPairSpec{Name: f.name, Algorithm: algorithm}
}

// reconcile runs one reconcile and returns the resource read back from envtest, or nil when it is gone.
func (f *keyPairFixture) reconcile(t *testing.T, keyPair *v1alpha1.AuthentikCertificateKeyPair) (*v1alpha1.AuthentikCertificateKeyPair, error) {
	t.Helper()
	key := client.ObjectKeyFromObject(keyPair)
	_, err := f.reconciler.Reconcile(t.Context(), ctrl.Request{NamespacedName: key})
	got := &v1alpha1.AuthentikCertificateKeyPair{}
	if getErr := k8sClient.Get(t.Context(), key, got); apierrors.IsNotFound(getErr) {
		return nil, err
	} else {
		require.NoError(t, getErr)
	}
	return got, err
}

func (f *keyPairFixture) managed(t *testing.T) []ownership.Object {
	t.Helper()
	set, err := ownership.NewMarker(f.authentik.Client, testRole).ListManaged(t.Context())
	require.NoError(t, err)
	return set.Objects()
}

func assertKeyPairReady(t *testing.T, keyPair *v1alpha1.AuthentikCertificateKeyPair, status metav1.ConditionStatus, reason string) {
	t.Helper()
	condition := meta.FindStatusCondition(keyPair.Status.Conditions, v1alpha1.ConditionTypeReady)
	require.NotNil(t, condition)
	assert.Equal(t, status, condition.Status, condition.Message)
	assert.Equal(t, reason, condition.Reason, condition.Message)
	assert.Equal(t, keyPair.Generation, keyPair.Status.ObservedGeneration)
}

func TestKeyPairGeneratesKey(t *testing.T) {
	t.Parallel()

	tests := []struct {
		algorithm    v1alpha1.KeyAlgorithm
		validityDays *int32
		wantKeyType  string
		wantDays     int
	}{
		{algorithm: v1alpha1.KeyAlgorithmRSA, wantKeyType: "rsa", wantDays: defaultValidityDays},
		{algorithm: v1alpha1.KeyAlgorithmECDSA, validityDays: new(int32(30)), wantKeyType: "ec", wantDays: 30},
		{algorithm: v1alpha1.KeyAlgorithmEd25519, wantKeyType: "ed25519", wantDays: defaultValidityDays},
		{algorithm: v1alpha1.KeyAlgorithmEd448, wantKeyType: "ed448", wantDays: defaultValidityDays},
		{algorithm: v1alpha1.KeyAlgorithmMLDSA44, wantKeyType: "mldsa44", wantDays: defaultValidityDays},
		{algorithm: v1alpha1.KeyAlgorithmMLDSA65, wantKeyType: "mldsa65", wantDays: defaultValidityDays},
		{algorithm: v1alpha1.KeyAlgorithmMLDSA87, wantKeyType: "mldsa87", wantDays: defaultValidityDays},
	}

	for _, tt := range tests {
		t.Run(string(tt.algorithm), func(t *testing.T) {
			t.Parallel()
			f := newKeyPairFixture(t)
			spec := f.spec(tt.algorithm)
			spec.ValidityDays = tt.validityDays

			got, err := f.reconcile(t, f.create(t, spec))
			require.NoError(t, err)
			assertKeyPairReady(t, got, metav1.ConditionTrue, v1alpha1.ReasonReconciled)
			assert.Contains(t, got.Finalizers, finalizer)
			assert.Equal(t, tt.wantKeyType, got.Status.KeyType)
			require.NotNil(t, got.Status.CertExpiry)
			assert.WithinDuration(t, time.Now().AddDate(0, 0, tt.wantDays), got.Status.CertExpiry.Time, time.Minute)

			observed, err := f.authentik.GetCertificateKeyPair(t.Context(), got.Status.UUID)
			require.NoError(t, err)
			assert.Equal(t, f.name, observed.Name)
			assert.Equal(t, []ownership.Object{keyPairObject(got.Status.UUID)}, f.managed(t))

			f.authentik.takeWrites()
			got, err = f.reconcile(t, got)
			require.NoError(t, err)
			assertKeyPairReady(t, got, metav1.ConditionTrue, v1alpha1.ReasonReconciled)
			assert.Empty(t, f.authentik.takeWrites(), "a second reconcile writes nothing")
		})
	}
}

func TestKeyPairAdoption(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		adopt      *v1alpha1.AdoptionPolicy
		existing   api.AlgEnum
		wantReason string
	}{
		{name: "Never leaves an unmanaged key untouched", existing: api.ALGENUM_ECDSA, wantReason: v1alpha1.ReasonUnmanaged},
		{name: "IfMatch adopts a key of the same type", adopt: new(v1alpha1.AdoptionPolicyIfMatch), existing: api.ALGENUM_ECDSA, wantReason: v1alpha1.ReasonReconciled},
		{name: "IfMatch refuses a key of another type", adopt: new(v1alpha1.AdoptionPolicyIfMatch), existing: api.ALGENUM_RSA, wantReason: v1alpha1.ReasonAdoptionDiff},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newKeyPairFixture(t)
			existing, err := f.authentik.Client.GenerateCertificateKeyPair(t.Context(), &api.CertificateGenerationRequest{
				CommonName: f.name, ValidityDays: 1, Alg: new(tt.existing),
			})
			require.NoError(t, err)
			spec := f.spec(v1alpha1.KeyAlgorithmECDSA)
			spec.Adopt = tt.adopt

			got, err := f.reconcile(t, f.create(t, spec))
			require.NoError(t, err)
			wantStatus := metav1.ConditionFalse
			if tt.wantReason == v1alpha1.ReasonReconciled {
				wantStatus = metav1.ConditionTrue
			}
			assertKeyPairReady(t, got, wantStatus, tt.wantReason)
			assert.NotContains(t, f.authentik.takeWrites(), opGenerateCertificateKeyPair, "no second key is generated")
			if wantStatus == metav1.ConditionTrue {
				assert.Equal(t, existing.Pk, got.Status.UUID)
				assert.Equal(t, []ownership.Object{keyPairObject(existing.Pk)}, f.managed(t))
			} else {
				assert.Empty(t, got.Status.UUID)
				assert.Empty(t, f.managed(t))
			}
		})
	}
}

func TestKeyPairRepairsName(t *testing.T) {
	t.Parallel()
	f := newKeyPairFixture(t)
	got, err := f.reconcile(t, f.create(t, f.spec(v1alpha1.KeyAlgorithmECDSA)))
	require.NoError(t, err)
	_, err = f.authentik.Client.PatchCertificateKeyPair(t.Context(), got.Status.UUID, &api.PatchedCertificateKeyPairRequest{Name: new("renamed")})
	require.NoError(t, err)

	got, err = f.reconcile(t, got)
	require.NoError(t, err)
	assertKeyPairReady(t, got, metav1.ConditionTrue, v1alpha1.ReasonReconciled)
	observed, err := f.authentik.GetCertificateKeyPair(t.Context(), got.Status.UUID)
	require.NoError(t, err)
	assert.Equal(t, f.name, observed.Name)
}

func TestKeyPairReportsAlgorithmMismatch(t *testing.T) {
	t.Parallel()
	f := newKeyPairFixture(t)
	got, err := f.reconcile(t, f.create(t, f.spec(v1alpha1.KeyAlgorithmECDSA)))
	require.NoError(t, err)
	uuid := got.Status.UUID
	f.authentik.SetCertificateKeyPairKeyType(uuid, api.CERTIFICATEKEYPAIRKEYTYPEENUM_RSA)
	f.authentik.takeWrites()

	got, err = f.reconcile(t, got)
	require.NoError(t, err)
	assertKeyPairReady(t, got, metav1.ConditionFalse, v1alpha1.ReasonAlgorithmMismatch)
	assert.Equal(t, uuid, got.Status.UUID)
	assert.Equal(t, "rsa", got.Status.KeyType)
	assert.Empty(t, f.authentik.takeWrites(), "the key is not regenerated")
}

func TestKeyPairRegeneratesDeletedKey(t *testing.T) {
	t.Parallel()
	f := newKeyPairFixture(t)
	got, err := f.reconcile(t, f.create(t, f.spec(v1alpha1.KeyAlgorithmECDSA)))
	require.NoError(t, err)
	deleted := got.Status.UUID
	require.NoError(t, f.authentik.Client.DeleteCertificateKeyPair(t.Context(), deleted))
	for len(f.recorder.Events) > 0 {
		<-f.recorder.Events
	}

	got, err = f.reconcile(t, got)
	require.NoError(t, err)
	assertKeyPairReady(t, got, metav1.ConditionTrue, v1alpha1.ReasonReconciled)
	assert.NotEqual(t, deleted, got.Status.UUID)
	require.NotEmpty(t, f.recorder.Events)
	assert.Contains(t, <-f.recorder.Events, "Warning Recreated")
}

func TestKeyPairDeletionPolicy(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		policy      v1alpha1.DeletionPolicy
		wantDeleted bool
	}{
		{name: "Retain keeps the key", policy: v1alpha1.DeletionPolicyRetain},
		{name: "Delete deletes an unused key", policy: v1alpha1.DeletionPolicyDelete, wantDeleted: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newKeyPairFixture(t)
			spec := f.spec(v1alpha1.KeyAlgorithmECDSA)
			spec.DeletionPolicy = new(tt.policy)
			keyPair, err := f.reconcile(t, f.create(t, spec))
			require.NoError(t, err)
			uuid := keyPair.Status.UUID

			require.NoError(t, k8sClient.Delete(t.Context(), keyPair))
			gone, err := f.reconcile(t, keyPair)
			require.NoError(t, err)
			assert.Nil(t, gone, "the finalizer is removed and the resource is gone")
			assert.Empty(t, f.managed(t))
			_, err = f.authentik.GetCertificateKeyPair(t.Context(), uuid)
			if tt.wantDeleted {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestKeyPairDeletionWaitsWhileInUse(t *testing.T) {
	t.Parallel()
	f := newKeyPairFixture(t)
	spec := f.spec(v1alpha1.KeyAlgorithmECDSA)
	spec.DeletionPolicy = new(v1alpha1.DeletionPolicyDelete)
	keyPair, err := f.reconcile(t, f.create(t, spec))
	require.NoError(t, err)
	uuid := keyPair.Status.UUID

	// A Provider created in the UI uses the key, which no resource in the cluster shows.
	flow := f.authentik.AddFlow(authorizationSlug)
	provider, err := f.authentik.CreateOAuth2Provider(t.Context(), &api.OAuth2ProviderRequest{
		Name: "manual-" + f.name, AuthorizationFlow: flow.Pk, InvalidationFlow: flow.Pk,
		SigningKey: *api.NewNullableString(&uuid), RedirectUris: []api.RedirectURIRequest{},
	})
	require.NoError(t, err)

	require.NoError(t, k8sClient.Delete(t.Context(), keyPair))
	got, err := f.reconcile(t, keyPair)
	require.NoError(t, err)
	require.NotNil(t, got, "the finalizer is kept while the key is in use")
	assertKeyPairReady(t, got, metav1.ConditionFalse, v1alpha1.ReasonKeyPairInUse)
	assert.Contains(t, meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionTypeReady).Message, provider.Name)
	_, err = f.authentik.GetCertificateKeyPair(t.Context(), uuid)
	require.NoError(t, err, "the key in use is not deleted")

	require.NoError(t, f.authentik.DeleteOAuth2Provider(t.Context(), provider.Pk))
	gone, err := f.reconcile(t, got)
	require.NoError(t, err)
	assert.Nil(t, gone)
	_, err = f.authentik.GetCertificateKeyPair(t.Context(), uuid)
	assert.Error(t, err)
}

func TestKeyPairConflict(t *testing.T) {
	t.Parallel()
	f := newKeyPairFixture(t)
	winner, err := f.reconcile(t, f.create(t, f.spec(v1alpha1.KeyAlgorithmECDSA)))
	require.NoError(t, err)
	loser := f.create(t, f.spec(v1alpha1.KeyAlgorithmECDSA))
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		var list v1alpha1.AuthentikCertificateKeyPairList
		require.NoError(c, indexedClient.List(t.Context(), &list, client.MatchingFields{keyPairNameIndexField: f.name}))
		assert.Len(c, list.Items, 2)
	}, 10*time.Second, 50*time.Millisecond)
	f.authentik.takeWrites()

	got, err := f.reconcile(t, loser)
	require.NoError(t, err)
	assertKeyPairReady(t, got, metav1.ConditionFalse, v1alpha1.ReasonConflict)
	assert.Contains(t, meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionTypeReady).Message, winner.Name)
	assert.Empty(t, got.Status.UUID)
	assert.Empty(t, f.authentik.takeWrites())
}
