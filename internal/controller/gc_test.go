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
	"sigs.k8s.io/controller-runtime/pkg/event"

	"github.com/SlashNephy/authentik-operator/internal/ownership"
)

func TestMarkerCollectionRemovesMarkersOfDeletedObjects(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, got, err := f.reconcile(t, f.create(t, f.proxySpec()))
	require.NoError(t, err)
	require.Len(t, f.managed(t), 4)

	// Deleting the Application in the UI also deletes its Bindings, but their markers remain.
	require.NoError(t, f.authentik.DeleteApplication(t.Context(), f.slug))
	require.Len(t, f.managed(t), 4)

	removed, err := f.reconciler.Markers.collect(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 3, removed)
	assert.Equal(t, []ownership.Object{providerObject(ownership.ModelProxyProvider, got.Status.ProviderPK)}, f.managed(t))

	removed, err = f.reconciler.Markers.collect(t.Context())
	require.NoError(t, err)
	assert.Zero(t, removed, "a second collection finds nothing")
}

func TestRoleEventsAreAbandonedWhenTheManagerStops(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	// Unbuffered and never received from, as after the manager stopped the controller.
	f.reconciler.roleEvents = make(chan event.GenericEvent)
	f.reconciler.managerStopped = make(chan struct{})

	returned := make(chan struct{})
	go func() {
		defer close(returned)
		f.reconciler.sendRoleEvents([]event.GenericEvent{{Object: f.create(t, f.proxySpec())}})
	}()

	select {
	case <-returned:
		t.Fatal("the send returned before the manager stopped")
	case <-time.After(100 * time.Millisecond):
	}

	close(f.reconciler.managerStopped)
	select {
	case <-returned:
	case <-time.After(10 * time.Second):
		t.Fatal("the send was not abandoned after the manager stopped")
	}
}

func TestRoleRecreationRequeuesEveryResource(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	// Buffered, because the resources of other tests are sent as well and nobody receives them.
	events := make(chan event.GenericEvent, 1024)
	f.reconciler.roleEvents = events
	// SetupWithManager registers the hook in the manager.
	f.reconciler.Markers.OnRoleRecreated(f.reconciler.requeueAll)
	_, got, err := f.reconcile(t, f.create(t, f.proxySpec()))
	require.NoError(t, err)

	roles, err := f.authentik.FindRolesByName(t.Context(), testRole)
	require.NoError(t, err)
	f.authentik.DeleteRole(roles[0].Pk)
	_, err = f.reconciler.Markers.collect(t.Context())
	require.NoError(t, err)

	// Every resource in the cluster is requeued, including those of other tests.
	timeout := time.After(10 * time.Second)
	for {
		select {
		case e := <-events:
			if e.Object.GetUID() == got.UID {
				return
			}
		case <-timeout:
			t.Fatal("the resource was not requeued after the role was recreated")
		}
	}
}
