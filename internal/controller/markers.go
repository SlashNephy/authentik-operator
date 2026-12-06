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
	"sync"
	"time"

	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/SlashNephy/authentik-operator/internal/ownership"
)

// MarkerCache holds the marker list, which is read at most once per resync interval (docs/spec.md §3.1).
// Markers attached by the operator are added to the cached list, so the list stays current between reads.
// One cache is shared by every reconciler, because the marker list covers every model.
type MarkerCache struct {
	marker *ownership.Marker
	ttl    time.Duration
	now    func() time.Time
	// roleRecreatedHooks are called when the role UUID changes, so that every marker can be attached again.
	roleRecreatedHooks []func(ctx context.Context)

	mu      sync.Mutex
	objects map[ownership.Object]struct{}
	fetched time.Time
}

// NewMarkerCache returns a cache of the marker list that is read again after ttl.
func NewMarkerCache(marker *ownership.Marker, ttl time.Duration) *MarkerCache {
	return &MarkerCache{marker: marker, ttl: ttl, now: time.Now}
}

// OnRoleRecreated registers a hook that is called when the ownership role was recreated. Hooks must be registered
// before the cache is used.
func (c *MarkerCache) OnRoleRecreated(hook func(ctx context.Context)) {
	c.roleRecreatedHooks = append(c.roleRecreatedHooks, hook)
}

// refreshLocked reads the marker list when the cached one is missing or older than the resync interval.
// The caller must hold mu.
func (c *MarkerCache) refreshLocked(ctx context.Context) error {
	if c.objects != nil && c.now().Sub(c.fetched) < c.ttl {
		return nil
	}
	current, previous, err := c.marker.EnsureRole(ctx)
	if err != nil {
		return err
	}
	if previous != "" && previous != current {
		// Every marker was deleted with the role. Objects recorded in a status are marked again when their
		// resource is reconciled.
		logf.FromContext(ctx).Info("Detected a recreated ownership role", "role", c.marker.RoleName(), "previous", previous, "current", current)
		for _, hook := range c.roleRecreatedHooks {
			hook(ctx)
		}
	}
	set, err := c.marker.ListManaged(ctx)
	if err != nil {
		return err
	}
	c.objects = make(map[ownership.Object]struct{}, set.Len())
	for _, object := range set.Objects() {
		c.objects[object] = struct{}{}
	}
	c.fetched = c.now()
	return nil
}

// contains reports whether the cached marker list has the object.
func (c *MarkerCache) contains(ctx context.Context, object ownership.Object) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.refreshLocked(ctx); err != nil {
		return false, err
	}
	_, ok := c.objects[object]
	return ok, nil
}

// isManaged reports whether the object carries the marker. An object missing from the cached list is looked up
// individually, because the cached list does not reflect changes made since it was read.
func (c *MarkerCache) isManaged(ctx context.Context, object ownership.Object) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.refreshLocked(ctx); err != nil {
		return false, err
	}
	if _, ok := c.objects[object]; ok {
		return true, nil
	}
	managed, err := c.marker.IsManaged(ctx, object)
	if err != nil || !managed {
		return false, err
	}
	c.objects[object] = struct{}{}
	return true, nil
}

// ensure attaches the marker to the object unless the cached marker list already has it.
func (c *MarkerCache) ensure(ctx context.Context, object ownership.Object) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.refreshLocked(ctx); err != nil {
		return err
	}
	if _, ok := c.objects[object]; ok {
		return nil
	}
	if err := c.marker.Mark(ctx, object); err != nil {
		return err
	}
	c.objects[object] = struct{}{}
	return nil
}

// remove detaches the marker from the object.
func (c *MarkerCache) remove(ctx context.Context, object ownership.Object) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.marker.Unmark(ctx, object); err != nil {
		return err
	}
	delete(c.objects, object)
	return nil
}

// collect reads the marker list again and removes the markers of objects that no longer exist (docs/spec.md §3.9).
// Each object is checked while holding the lock, so a marker removed by a concurrent deletion is not attached again.
func (c *MarkerCache) collect(ctx context.Context) (int, error) {
	c.mu.Lock()
	c.objects = nil
	err := c.refreshLocked(ctx)
	objects := make([]ownership.Object, 0, len(c.objects))
	for object := range c.objects {
		objects = append(objects, object)
	}
	c.mu.Unlock()
	if err != nil {
		return 0, err
	}

	removed := 0
	for _, object := range objects {
		orphaned, err := c.removeIfOrphaned(ctx, object)
		if err != nil {
			return removed, err
		}
		if orphaned {
			removed++
		}
	}
	return removed, nil
}

func (c *MarkerCache) removeIfOrphaned(ctx context.Context, object ownership.Object) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.objects[object]; !ok {
		return false, nil
	}
	exists, err := c.marker.MarkIfExists(ctx, object)
	if err != nil || exists {
		return false, err
	}
	if err := c.marker.Unmark(ctx, object); err != nil {
		return false, err
	}
	delete(c.objects, object)
	return true, nil
}
