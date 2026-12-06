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
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	api "goauthentik.io/api/v3"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	"github.com/SlashNephy/authentik-operator/api/v1alpha1"
	"github.com/SlashNephy/authentik-operator/internal/authentik"
	"github.com/SlashNephy/authentik-operator/internal/ownership"
	"github.com/SlashNephy/authentik-operator/internal/retry"
)

// keyPairNameIndexField is the cluster-wide field index of spec.name of AuthentikCertificateKeyPairs.
const keyPairNameIndexField = "spec.name"

// defaultValidityDays is the validity period applied on creation when validityDays is omitted (docs/spec.md §2.3).
const defaultValidityDays = 365

// keyAlgorithms maps the algorithm of the spec to the alg of the generate API and to the key_type that authentik
// reports for the generated key (docs/spec.md §2.6).
var keyAlgorithms = map[v1alpha1.KeyAlgorithm]struct {
	alg     api.AlgEnum
	keyType api.CertificateKeyPairKeyTypeEnum
}{
	v1alpha1.KeyAlgorithmRSA:     {api.ALGENUM_RSA, api.CERTIFICATEKEYPAIRKEYTYPEENUM_RSA},
	v1alpha1.KeyAlgorithmECDSA:   {api.ALGENUM_ECDSA, api.CERTIFICATEKEYPAIRKEYTYPEENUM_EC},
	v1alpha1.KeyAlgorithmEd25519: {api.ALGENUM_ED25519, api.CERTIFICATEKEYPAIRKEYTYPEENUM_ED25519},
	v1alpha1.KeyAlgorithmEd448:   {api.ALGENUM_ED448, api.CERTIFICATEKEYPAIRKEYTYPEENUM_ED448},
	v1alpha1.KeyAlgorithmMLDSA44: {api.ALGENUM_MLDSA44, api.CERTIFICATEKEYPAIRKEYTYPEENUM_MLDSA44},
	v1alpha1.KeyAlgorithmMLDSA65: {api.ALGENUM_MLDSA65, api.CERTIFICATEKEYPAIRKEYTYPEENUM_MLDSA65},
	v1alpha1.KeyAlgorithmMLDSA87: {api.ALGENUM_MLDSA87, api.CERTIFICATEKEYPAIRKEYTYPEENUM_MLDSA87},
}

// AuthentikCertificateKeyPairReconciler reconciles an AuthentikCertificateKeyPair object (docs/spec.md §3.10).
type AuthentikCertificateKeyPairReconciler struct {
	client.Client
	Scheme    *runtime.Scheme
	Authentik authentik.Client
	// Markers is the marker cache shared with the other reconcilers.
	Markers  *MarkerCache
	Recorder events.EventRecorder
	// ResyncInterval is the period of drift detection and the upper bound of the retry interval.
	ResyncInterval time.Duration

	// roleEvents receives the resources to reconcile after the ownership role was recreated.
	roleEvents chan event.GenericEvent
	// managerStopped is closed when the manager stops, so that sends to roleEvents are not blocked forever.
	managerStopped chan struct{}
}

// +kubebuilder:rbac:groups=authentik.starry.blue,resources=authentikcertificatekeypairs,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=authentik.starry.blue,resources=authentikcertificatekeypairs/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=authentik.starry.blue,resources=authentikcertificatekeypairs/finalizers,verbs=update
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch

// keyPairState carries one reconcile of an AuthentikCertificateKeyPair.
type keyPairState struct {
	keyPair *v1alpha1.AuthentikCertificateKeyPair
	// base is the object as last written, used to compute status patches.
	base *v1alpha1.AuthentikCertificateKeyPair
}

func keyPairObject(uuid string) ownership.Object {
	return ownership.Object{Model: ownership.ModelCertificateKeyPair, PK: uuid}
}

// Reconcile brings the CertificateKeyPair in authentik to the state in the spec.
func (r *AuthentikCertificateKeyPairReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	keyPair := &v1alpha1.AuthentikCertificateKeyPair{}
	if err := r.Get(ctx, req.NamespacedName, keyPair); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !keyPair.DeletionTimestamp.IsZero() {
		return r.finalize(ctx, keyPair)
	}
	if controllerutil.AddFinalizer(keyPair, finalizer) {
		if err := r.Update(ctx, keyPair); err != nil {
			return ctrl.Result{}, fmt.Errorf("failed to add the finalizer: %w", err)
		}
	}

	s := &keyPairState{keyPair: keyPair, base: keyPair.DeepCopy()}
	return r.finish(ctx, s, r.reconcile(ctx, s))
}

func (r *AuthentikCertificateKeyPairReconciler) reconcile(ctx context.Context, s *keyPairState) error {
	if err := r.checkConflict(ctx, s); err != nil {
		return err
	}
	observed, err := r.observe(ctx, s)
	if err != nil {
		return err
	}
	if observed == nil {
		if observed, err = r.generate(ctx, s); err != nil {
			return err
		}
	}

	if observed.Name != s.keyPair.Spec.Name {
		if observed, err = r.Authentik.PatchCertificateKeyPair(ctx, observed.Pk, &api.PatchedCertificateKeyPairRequest{Name: new(s.keyPair.Spec.Name)}); err != nil {
			return err
		}
		logf.FromContext(ctx).Info("Updated CertificateKeyPair", "uuid", observed.Pk, "name", observed.Name)
	}

	status := &s.keyPair.Status
	status.KeyType = ""
	if keyType := observed.KeyType.Get(); keyType != nil {
		status.KeyType = string(*keyType)
	}
	status.CertExpiry = nil
	if expiry := observed.CertExpiry.Get(); expiry != nil {
		status.CertExpiry = new(metav1.NewTime(*expiry))
	}
	if want := keyAlgorithms[s.keyPair.Spec.Algorithm].keyType; status.KeyType != string(want) {
		// Regenerating the key would replace the signature of every client without notice (docs/spec.md §3.10).
		return &stopError{
			reason:  v1alpha1.ReasonAlgorithmMismatch,
			message: fmt.Sprintf("CertificateKeyPair %q has key type %q, but algorithm %s expects %q", observed.Name, status.KeyType, s.keyPair.Spec.Algorithm, want),
		}
	}
	return nil
}

// observe returns the CertificateKeyPair that the resource manages, adopting an unmanaged one with the same name
// when adopt allows it. It returns nil when the CertificateKeyPair does not exist and has to be generated.
func (r *AuthentikCertificateKeyPairReconciler) observe(ctx context.Context, s *keyPairState) (*api.CertificateKeyPair, error) {
	status := &s.keyPair.Status
	if status.UUID != "" {
		observed, err := r.Authentik.GetCertificateKeyPair(ctx, status.UUID)
		if err == nil {
			// The recorded UUID shows that the operator generated or adopted the CertificateKeyPair, so a lost
			// marker is attached again without the adoption check (docs/spec.md §3.1).
			return observed, r.Markers.ensure(ctx, keyPairObject(observed.Pk))
		}
		if !errors.Is(err, authentik.ErrNotFound) {
			return nil, err
		}
		r.Recorder.Eventf(s.keyPair, nil, corev1.EventTypeWarning, eventReasonRecreated, eventActionReconcile,
			"CertificateKeyPair %q was deleted outside the operator and is generated again", s.keyPair.Spec.Name)
		status.UUID = ""
	}

	found, err := r.Authentik.FindCertificateKeyPairsByName(ctx, s.keyPair.Spec.Name)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	observed := &found[0]
	managed, err := r.Markers.isManaged(ctx, keyPairObject(observed.Pk))
	if err != nil {
		return nil, err
	}
	if !managed {
		if err := r.adopt(ctx, s, observed); err != nil {
			return nil, err
		}
	}
	if err := r.record(ctx, s, observed); err != nil {
		return nil, err
	}
	return observed, r.Markers.ensure(ctx, keyPairObject(observed.Pk))
}

// adopt decides whether an unmanaged CertificateKeyPair with the same name is adopted. Only its key type is
// compared, because the validity period and the subject alternative names are used only on creation.
func (r *AuthentikCertificateKeyPairReconciler) adopt(ctx context.Context, s *keyPairState, observed *api.CertificateKeyPair) error {
	switch *cmp.Or(s.keyPair.Spec.Adopt, new(v1alpha1.AdoptionPolicyNever)) {
	case v1alpha1.AdoptionPolicyIfMatch:
		want := keyAlgorithms[s.keyPair.Spec.Algorithm].keyType
		if keyType := observed.KeyType.Get(); keyType == nil || *keyType != want {
			actual := ""
			if keyType != nil {
				actual = string(*keyType)
			}
			return &stopError{
				reason:  v1alpha1.ReasonAdoptionDiff,
				message: fmt.Sprintf("Unmanaged CertificateKeyPair %q has key type %q, but algorithm %s expects %q", observed.Name, actual, s.keyPair.Spec.Algorithm, want),
			}
		}
		r.Recorder.Eventf(s.keyPair, nil, corev1.EventTypeNormal, eventReasonAdopted, eventActionReconcile, "Adopted CertificateKeyPair %q", observed.Name)
		logf.FromContext(ctx).Info("Adopted CertificateKeyPair", "uuid", observed.Pk, "name", observed.Name)
		return nil
	default:
		return &stopError{
			reason:  v1alpha1.ReasonUnmanaged,
			message: fmt.Sprintf("CertificateKeyPair %q exists and is not managed by the operator; set adopt to IfMatch to adopt it", observed.Name),
		}
	}
}

// generate creates the CertificateKeyPair. The UUID is recorded before the marker is attached, so that a crash in
// between is recovered by the recorded UUID instead of leaving an unmanaged CertificateKeyPair behind.
func (r *AuthentikCertificateKeyPairReconciler) generate(ctx context.Context, s *keyPairState) (*api.CertificateKeyPair, error) {
	spec := &s.keyPair.Spec
	request := &api.CertificateGenerationRequest{
		CommonName:   spec.Name,
		ValidityDays: *cmp.Or(spec.ValidityDays, new(int32(defaultValidityDays))),
		Alg:          new(keyAlgorithms[spec.Algorithm].alg),
	}
	if len(spec.SubjectAltNames) > 0 {
		request.SubjectAltName = new(strings.Join(spec.SubjectAltNames, ","))
	}
	created, err := r.Authentik.GenerateCertificateKeyPair(ctx, request)
	if err != nil {
		return nil, err
	}
	if err := r.record(ctx, s, created); err != nil {
		return nil, err
	}
	if err := r.Markers.ensure(ctx, keyPairObject(created.Pk)); err != nil {
		return nil, err
	}
	r.Recorder.Eventf(s.keyPair, nil, corev1.EventTypeNormal, eventReasonCreated, eventActionReconcile, "Generated CertificateKeyPair %q", created.Name)
	logf.FromContext(ctx).Info("Generated CertificateKeyPair", "uuid", created.Pk, "name", created.Name)
	return created, nil
}

// record writes the UUID of the managed CertificateKeyPair to the status.
func (r *AuthentikCertificateKeyPairReconciler) record(ctx context.Context, s *keyPairState, keyPair *api.CertificateKeyPair) error {
	s.keyPair.Status.UUID = keyPair.Pk
	return r.patchStatus(ctx, s)
}

// finish records the outcome in the status and decides how the resource is requeued.
func (r *AuthentikCertificateKeyPairReconciler) finish(ctx context.Context, s *keyPairState, err error) (ctrl.Result, error) {
	s.keyPair.Status.ObservedGeneration = s.keyPair.Generation
	var stop *stopError
	switch {
	case err == nil:
		r.setReady(s, metav1.ConditionTrue, v1alpha1.ReasonReconciled, "The CertificateKeyPair matches the spec")
	case errors.As(err, &stop):
		r.setReady(s, metav1.ConditionFalse, stop.reason, stop.message)
	default:
		r.setReady(s, metav1.ConditionFalse, v1alpha1.ReasonAPIError, err.Error())
	}

	if patchErr := r.patchStatus(ctx, s); patchErr != nil {
		return ctrl.Result{}, errors.Join(err, patchErr)
	}
	if err == nil || stop != nil {
		return ctrl.Result{RequeueAfter: r.ResyncInterval}, nil
	}
	return ctrl.Result{}, err
}

// setReady sets the Ready condition and records an Event when its status or reason changes.
func (r *AuthentikCertificateKeyPairReconciler) setReady(s *keyPairState, status metav1.ConditionStatus, reason, message string) {
	previous := meta.FindStatusCondition(s.keyPair.Status.Conditions, v1alpha1.ConditionTypeReady)
	changed := previous == nil || previous.Status != status || previous.Reason != reason
	meta.SetStatusCondition(&s.keyPair.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionTypeReady,
		Status:             status,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: s.keyPair.Generation,
	})
	if !changed {
		return
	}
	eventType := corev1.EventTypeWarning
	if status == metav1.ConditionTrue {
		eventType = corev1.EventTypeNormal
	}
	r.Recorder.Eventf(s.keyPair, nil, eventType, reason, eventActionReconcile, "%s", message)
}

// patchStatus writes the status when it differs from the last written one.
func (r *AuthentikCertificateKeyPairReconciler) patchStatus(ctx context.Context, s *keyPairState) error {
	if equality.Semantic.DeepEqual(s.base.Status, s.keyPair.Status) {
		return nil
	}
	if err := r.Status().Patch(ctx, s.keyPair, client.MergeFrom(s.base)); err != nil {
		return fmt.Errorf("failed to update the status: %w", err)
	}
	s.base = s.keyPair.DeepCopy()
	return nil
}

// finalize releases the CertificateKeyPair according to spec.deletionPolicy and removes the finalizer.
func (r *AuthentikCertificateKeyPairReconciler) finalize(ctx context.Context, keyPair *v1alpha1.AuthentikCertificateKeyPair) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(keyPair, finalizer) {
		return ctrl.Result{}, nil
	}

	if uuid := keyPair.Status.UUID; uuid != "" {
		s := &keyPairState{keyPair: keyPair, base: keyPair.DeepCopy()}
		if err := r.release(ctx, s, uuid); err != nil {
			if _, ok := errors.AsType[*stopError](err); ok {
				// The CertificateKeyPair is still in use, which only a change outside the resource resolves.
				return r.finish(ctx, s, err)
			}
			s.keyPair.Status.ObservedGeneration = s.keyPair.Generation
			r.setReady(s, metav1.ConditionFalse, v1alpha1.ReasonAPIError, "Failed to release the CertificateKeyPair in authentik: "+err.Error())
			return ctrl.Result{}, errors.Join(err, r.patchStatus(ctx, s))
		}
	}

	base := keyPair.DeepCopy()
	controllerutil.RemoveFinalizer(keyPair, finalizer)
	if err := r.Patch(ctx, keyPair, client.MergeFrom(base)); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(fmt.Errorf("failed to remove the finalizer: %w", err))
	}
	return ctrl.Result{}, nil
}

// release deletes the CertificateKeyPair when deletionPolicy is Delete and nothing uses it, and removes its marker
// in both modes. A CertificateKeyPair that no longer exists counts as released.
func (r *AuthentikCertificateKeyPairReconciler) release(ctx context.Context, s *keyPairState, uuid string) error {
	if s.keyPair.Spec.DeletionPolicy != nil && *s.keyPair.Spec.DeletionPolicy == v1alpha1.DeletionPolicyDelete {
		users, err := r.Authentik.ListCertificateKeyPairUsers(ctx, uuid)
		if err != nil && !errors.Is(err, authentik.ErrNotFound) {
			return err
		}
		if len(users) > 0 {
			// Deleting a key in use sets the references to null, so tokens fall back to HS256 (docs/spec.md §3.10).
			names := make([]string, 0, len(users))
			for _, user := range users {
				names = append(names, user.Name)
			}
			slices.Sort(names)
			return &stopError{
				reason:  v1alpha1.ReasonKeyPairInUse,
				message: fmt.Sprintf("CertificateKeyPair %q is used by %s", s.keyPair.Spec.Name, strings.Join(names, ", ")),
			}
		}
		if err := ignoreNotFound(r.Authentik.DeleteCertificateKeyPair(ctx, uuid)); err != nil {
			return err
		}
		r.Recorder.Eventf(s.keyPair, nil, corev1.EventTypeNormal, "Deleted", "Delete", "Deleted CertificateKeyPair %q", s.keyPair.Spec.Name)
	}
	if err := r.Markers.remove(ctx, keyPairObject(uuid)); err != nil {
		return err
	}
	logf.FromContext(ctx).Info("Released the CertificateKeyPair in authentik", "uuid", uuid)
	return nil
}

// IndexKeyPairName registers the field index of spec.name of AuthentikCertificateKeyPairs.
func IndexKeyPairName(ctx context.Context, indexer client.FieldIndexer) error {
	return indexer.IndexField(ctx, &v1alpha1.AuthentikCertificateKeyPair{}, keyPairNameIndexField, func(object client.Object) []string {
		return []string{object.(*v1alpha1.AuthentikCertificateKeyPair).Spec.Name}
	})
}

// checkConflict stops the reconcile with Conflict when another resource with the same name wins. The winner is the
// one that has recorded a UUID, and otherwise the oldest one, as for slugs (docs/spec.md §3.2).
func (r *AuthentikCertificateKeyPairReconciler) checkConflict(ctx context.Context, s *keyPairState) error {
	var list v1alpha1.AuthentikCertificateKeyPairList
	if err := r.List(ctx, &list, client.MatchingFields{keyPairNameIndexField: s.keyPair.Spec.Name}); err != nil {
		return fmt.Errorf("failed to list resources with name %q: %w", s.keyPair.Spec.Name, err)
	}
	candidates := []v1alpha1.AuthentikCertificateKeyPair{*s.keyPair}
	for _, other := range list.Items {
		if other.UID != s.keyPair.UID && other.DeletionTimestamp.IsZero() {
			candidates = append(candidates, other)
		}
	}
	winner := slices.MinFunc(candidates, func(a, b v1alpha1.AuthentikCertificateKeyPair) int {
		aRecorded, bRecorded := a.Status.UUID != "", b.Status.UUID != ""
		if aRecorded != bRecorded {
			if aRecorded {
				return -1
			}
			return 1
		}
		return cmp.Or(
			a.CreationTimestamp.Compare(b.CreationTimestamp.Time),
			cmp.Compare(a.Namespace, b.Namespace),
			cmp.Compare(a.Name, b.Name),
		)
	})
	if winner.UID == s.keyPair.UID {
		return nil
	}
	return &stopError{
		reason:  v1alpha1.ReasonConflict,
		message: fmt.Sprintf("name %q is managed by %s/%s", s.keyPair.Spec.Name, winner.Namespace, winner.Name),
	}
}

// sameNameRequests enqueues the other resources that share the name of the object, so that a loser takes over
// when the winner is deleted or starts managing.
func (r *AuthentikCertificateKeyPairReconciler) sameNameRequests(ctx context.Context, object client.Object) []reconcile.Request {
	keyPair := object.(*v1alpha1.AuthentikCertificateKeyPair)
	var list v1alpha1.AuthentikCertificateKeyPairList
	if err := r.List(ctx, &list, client.MatchingFields{keyPairNameIndexField: keyPair.Spec.Name}); err != nil {
		return nil
	}
	requests := make([]reconcile.Request, 0, len(list.Items))
	for _, other := range list.Items {
		if other.UID != keyPair.UID {
			requests = append(requests, reconcile.Request{Namespace: other.Namespace, Name: other.Name})
		}
	}
	return requests
}

// keyPairConflictPredicate passes the events that can change the winner of a name: creation, deletion, a started
// deletion, and a change of the recorded UUID.
var keyPairConflictPredicate = predicate.Funcs{
	UpdateFunc: func(e event.UpdateEvent) bool {
		oldKeyPair, oldOK := e.ObjectOld.(*v1alpha1.AuthentikCertificateKeyPair)
		newKeyPair, newOK := e.ObjectNew.(*v1alpha1.AuthentikCertificateKeyPair)
		if !oldOK || !newOK {
			return false
		}
		return oldKeyPair.Status.UUID != newKeyPair.Status.UUID ||
			oldKeyPair.DeletionTimestamp.IsZero() != newKeyPair.DeletionTimestamp.IsZero()
	},
	GenericFunc: func(event.GenericEvent) bool { return false },
}

// requeueAll reconciles every resource, so that the markers of the CertificateKeyPairs recorded in their status
// are attached again after the role was recreated (docs/spec.md §3.1).
func (r *AuthentikCertificateKeyPairReconciler) requeueAll(ctx context.Context) {
	if r.roleEvents == nil {
		return
	}
	var list v1alpha1.AuthentikCertificateKeyPairList
	if err := r.List(ctx, &list); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list AuthentikCertificateKeyPairs to attach markers again")
		return
	}
	requeued := make([]event.GenericEvent, 0, len(list.Items))
	for i := range list.Items {
		requeued = append(requeued, event.GenericEvent{Object: client.Object(&list.Items[i])})
	}
	go sendGenericEvents(r.roleEvents, r.managerStopped, requeued)
}

// SetupWithManager sets up the controller with the Manager.
func (r *AuthentikCertificateKeyPairReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := IndexKeyPairName(context.Background(), mgr.GetFieldIndexer()); err != nil {
		return fmt.Errorf("failed to index %s: %w", keyPairNameIndexField, err)
	}
	r.Markers.OnRoleRecreated(r.requeueAll)
	r.roleEvents = make(chan event.GenericEvent)
	r.managerStopped = make(chan struct{})
	if err := mgr.Add(&managerLifetime{done: r.managerStopped}); err != nil {
		return fmt.Errorf("failed to add the manager lifetime signal: %w", err)
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.AuthentikCertificateKeyPair{}, builder.WithPredicates(predicate.Or[client.Object](
			predicate.GenerationChangedPredicate{},
			deletionStarted,
		))).
		Watches(&v1alpha1.AuthentikCertificateKeyPair{}, handler.EnqueueRequestsFromMapFunc(r.sameNameRequests),
			builder.WithPredicates(keyPairConflictPredicate)).
		WatchesRawSource(source.Channel(r.roleEvents, &handler.EnqueueRequestForObject{})).
		Named("authentikcertificatekeypair").
		WithOptions(controller.Options{
			RateLimiter: retry.NewRateLimiter[reconcile.Request](r.ResyncInterval),
		}).
		Complete(r)
}
