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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlevent "sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/SlashNephy/authentik-operator/api/v1alpha1"
)

// keyPairReconciler returns a reconciler of AuthentikCertificateKeyPairs that shares the fake and the markers of
// the fixture.
func (f *fixture) keyPairReconciler() *AuthentikCertificateKeyPairReconciler {
	return &AuthentikCertificateKeyPairReconciler{
		Client:         indexedClient,
		Scheme:         scheme,
		Authentik:      f.authentik,
		Markers:        f.reconciler.Markers,
		Recorder:       events.NewFakeRecorder(100),
		ResyncInterval: resyncInterval,
	}
}

func TestReconcileWaitsForReferencedKeyPair(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ref := &v1alpha1.CertificateKeyPairReference{CertificateKeyPairRef: &v1alpha1.LocalObjectReference{Name: "signing"}}
	spec := f.oauth2Spec(nil)
	spec.Provider.OAuth2.SigningKey = ref
	app := f.create(t, spec)

	_, got, err := f.reconcile(t, app)
	require.Error(t, err, "an unresolved reference is retried with backoff")
	assertReady(t, got, metav1.ConditionFalse, v1alpha1.ReasonReferenceNotFound)
	assert.Nil(t, got.Status.ProviderPK, "nothing is written before the key exists")

	keyPair := &v1alpha1.AuthentikCertificateKeyPair{
		Namespace: f.namespace, Name: "signing",
		Spec: v1alpha1.AuthentikCertificateKeyPairSpec{Name: f.slug + "-signing", Algorithm: v1alpha1.KeyAlgorithmMLDSA65},
	}
	require.NoError(t, k8sClient.Create(t.Context(), keyPair))
	_, err = f.keyPairReconciler().Reconcile(t.Context(), reconcile.Request{NamespacedName: client.ObjectKeyFromObject(keyPair)})
	require.NoError(t, err)
	require.NoError(t, k8sClient.Get(t.Context(), client.ObjectKeyFromObject(keyPair), keyPair))
	require.NotEmpty(t, keyPair.Status.UUID)

	// Recording the UUID enqueues the resources that reference the AuthentikCertificateKeyPair.
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.Equal(c, []reconcile.Request{{NamespacedName: client.ObjectKeyFromObject(app)}}, f.reconciler.keyPairRefRequests(t.Context(), keyPair))
	}, 10*time.Second, 50*time.Millisecond)

	_, got, err = f.reconcile(t, got)
	require.NoError(t, err)
	assertReady(t, got, metav1.ConditionTrue, v1alpha1.ReasonReconciled)
	provider, err := f.authentik.GetOAuth2Provider(t.Context(), int32(*got.Status.ProviderPK))
	require.NoError(t, err)
	assert.Equal(t, &keyPair.Status.UUID, provider.SigningKey.Get())
}

func TestKeyPairUUIDChanged(t *testing.T) {
	t.Parallel()

	withUUID := func(uuid string) *v1alpha1.AuthentikCertificateKeyPair {
		return &v1alpha1.AuthentikCertificateKeyPair{Status: v1alpha1.AuthentikCertificateKeyPairStatus{UUID: uuid}}
	}
	const uuid = "uuid"
	tests := []struct {
		name     string
		old, new string
		want     bool
	}{
		{name: "the key is generated", old: "", new: uuid, want: true},
		{name: "the key is generated again", old: uuid, new: "other", want: true},
		{name: "another status field changes", old: uuid, new: uuid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, keyPairUUIDChanged.Update(ctrlevent.UpdateEvent{ObjectOld: withUUID(tt.old), ObjectNew: withUUID(tt.new)}))
		})
	}
}

func TestKeyPairRefNames(t *testing.T) {
	t.Parallel()

	ref := func(name string) *v1alpha1.CertificateKeyPairReference {
		return &v1alpha1.CertificateKeyPairReference{CertificateKeyPairRef: &v1alpha1.LocalObjectReference{Name: name}}
	}
	tests := []struct {
		name     string
		provider *v1alpha1.ProviderSpec
		want     []string
	}{
		{name: "link-only application", want: nil},
		{
			name:     "references by name are not indexed",
			provider: &v1alpha1.ProviderSpec{OAuth2: &v1alpha1.OAuth2ProviderSpec{SigningKey: &v1alpha1.CertificateKeyPairReference{Name: new("key")}}},
			want:     []string{},
		},
		{
			name:     "a key shared by signing and encryption is listed once",
			provider: &v1alpha1.ProviderSpec{OAuth2: &v1alpha1.OAuth2ProviderSpec{SigningKey: ref("key"), EncryptionKey: ref("key")}},
			want:     []string{"key"},
		},
		{
			name:     "proxy certificate",
			provider: &v1alpha1.ProviderSpec{Proxy: &v1alpha1.ProxyProviderSpec{Certificate: ref("tls")}},
			want:     []string{"tls"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := keyPairRefNames(&v1alpha1.AuthentikApplication{Spec: v1alpha1.AuthentikApplicationSpec{Provider: tt.provider}})
			assert.Equal(t, tt.want, got)
		})
	}
}
