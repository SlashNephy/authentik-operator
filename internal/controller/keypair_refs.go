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
	"slices"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/SlashNephy/authentik-operator/api/v1alpha1"
)

// keyPairRefIndexField indexes AuthentikApplications by the AuthentikCertificateKeyPairs that they reference
// (docs/spec.md §2.6).
const keyPairRefIndexField = "spec.provider.certificateKeyPairRefs"

// IndexKeyPairRefs registers the field index of the referenced AuthentikCertificateKeyPair names.
func IndexKeyPairRefs(ctx context.Context, indexer client.FieldIndexer) error {
	return indexer.IndexField(ctx, &v1alpha1.AuthentikApplication{}, keyPairRefIndexField, func(object client.Object) []string {
		return keyPairRefNames(object.(*v1alpha1.AuthentikApplication))
	})
}

// keyPairRefNames returns the names of the AuthentikCertificateKeyPairs that the resource references.
func keyPairRefNames(app *v1alpha1.AuthentikApplication) []string {
	provider := app.Spec.Provider
	if provider == nil {
		return nil
	}
	var refs []*v1alpha1.CertificateKeyPairReference
	if provider.Proxy != nil {
		refs = append(refs, provider.Proxy.Certificate)
	}
	if provider.OAuth2 != nil {
		refs = append(refs, provider.OAuth2.SigningKey, provider.OAuth2.EncryptionKey)
	}
	names := []string{}
	for _, ref := range refs {
		if ref != nil && ref.CertificateKeyPairRef != nil && !slices.Contains(names, ref.CertificateKeyPairRef.Name) {
			names = append(names, ref.CertificateKeyPairRef.Name)
		}
	}
	return names
}

// keyPairRefRequests enqueues the resources in the namespace of the AuthentikCertificateKeyPair that reference it,
// so that a generated or replaced CertificateKeyPair is set on their Providers.
func (r *AuthentikApplicationReconciler) keyPairRefRequests(ctx context.Context, object client.Object) []reconcile.Request {
	var list v1alpha1.AuthentikApplicationList
	if err := r.List(ctx, &list, client.InNamespace(object.GetNamespace()),
		client.MatchingFields{keyPairRefIndexField: object.GetName()}); err != nil {
		return nil
	}
	requests := make([]reconcile.Request, 0, len(list.Items))
	for _, app := range list.Items {
		requests = append(requests, reconcile.Request{Namespace: app.Namespace, Name: app.Name})
	}
	return requests
}

// keyPairUUIDChanged passes the events that change what a reference to the AuthentikCertificateKeyPair resolves to:
// creation, deletion, and a change of the recorded UUID. The UUID is written to the status, which does not change
// the generation.
var keyPairUUIDChanged = predicate.Funcs{
	UpdateFunc: func(e event.UpdateEvent) bool {
		oldKeyPair, oldOK := e.ObjectOld.(*v1alpha1.AuthentikCertificateKeyPair)
		newKeyPair, newOK := e.ObjectNew.(*v1alpha1.AuthentikCertificateKeyPair)
		return oldOK && newOK && oldKeyPair.Status.UUID != newKeyPair.Status.UUID
	},
	GenericFunc: func(event.GenericEvent) bool { return false },
}
