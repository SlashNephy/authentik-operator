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

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// AuthentikCertificateKeyPairSpec defines the desired state of AuthentikCertificateKeyPair (docs/spec.md §2.6).
type AuthentikCertificateKeyPairSpec struct {
	// name is the name of the CertificateKeyPair in authentik, which is unique across the instance.
	// It is also the common name of the generated certificate. It cannot be changed after creation.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="name is immutable"
	Name string `json:"name"`

	// algorithm is the key algorithm. It cannot be changed after creation; to replace the key, create another
	// resource and switch the references to it.
	// +required
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="algorithm is immutable"
	Algorithm KeyAlgorithm `json:"algorithm"`

	// validityDays is the validity period of the generated certificate in days. It is used only on creation.
	// Defaults to 365 on creation.
	// +optional
	// +kubebuilder:validation:Minimum=1
	ValidityDays *int32 `json:"validityDays,omitempty"`

	// subjectAltNames are the subject alternative names of the generated certificate. They are used only on
	// creation.
	// +optional
	// +listType=atomic
	SubjectAltNames []string `json:"subjectAltNames,omitempty"`

	// deletionPolicy controls what happens to the CertificateKeyPair when this resource is deleted.
	// +optional
	// +kubebuilder:default=Retain
	DeletionPolicy *DeletionPolicy `json:"deletionPolicy,omitempty"`

	// adopt controls whether an existing CertificateKeyPair with the same name that the operator does not manage
	// is adopted. Force is not supported, because an existing key cannot be regenerated.
	// +optional
	// +kubebuilder:default=Never
	// +kubebuilder:validation:XValidation:rule="self != 'Force'",message="adopt must be Never or IfMatch"
	Adopt *AdoptionPolicy `json:"adopt,omitempty"`
}

// KeyAlgorithm is the algorithm of a generated key.
// +kubebuilder:validation:Enum=RSA;ECDSA;Ed25519;Ed448;MLDSA44;MLDSA65;MLDSA87
type KeyAlgorithm string

const (
	// KeyAlgorithmRSA generates an RSA 4096 bit key.
	KeyAlgorithmRSA KeyAlgorithm = "RSA"
	// KeyAlgorithmECDSA generates an ECDSA P-256 key.
	KeyAlgorithmECDSA KeyAlgorithm = "ECDSA"
	// KeyAlgorithmEd25519 generates an Ed25519 key.
	KeyAlgorithmEd25519 KeyAlgorithm = "Ed25519"
	// KeyAlgorithmEd448 generates an Ed448 key.
	KeyAlgorithmEd448 KeyAlgorithm = "Ed448"
	// KeyAlgorithmMLDSA44 generates an ML-DSA-44 key.
	KeyAlgorithmMLDSA44 KeyAlgorithm = "MLDSA44"
	// KeyAlgorithmMLDSA65 generates an ML-DSA-65 key.
	KeyAlgorithmMLDSA65 KeyAlgorithm = "MLDSA65"
	// KeyAlgorithmMLDSA87 generates an ML-DSA-87 key.
	KeyAlgorithmMLDSA87 KeyAlgorithm = "MLDSA87"
)

// Reasons of the Ready condition that only AuthentikCertificateKeyPair uses.
const (
	// ReasonAlgorithmMismatch means the key type of the managed CertificateKeyPair differs from the algorithm.
	ReasonAlgorithmMismatch = "AlgorithmMismatch"
	// ReasonKeyPairInUse means deletionPolicy is Delete and the CertificateKeyPair is still in use.
	ReasonKeyPairInUse = "KeyPairInUse"
)

// AuthentikCertificateKeyPairStatus defines the observed state of AuthentikCertificateKeyPair.
type AuthentikCertificateKeyPairStatus struct {
	// observedGeneration is the generation of the spec that was last reconciled.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// uuid is the UUID of the managed CertificateKeyPair.
	// +optional
	UUID string `json:"uuid,omitempty"`

	// keyType is the key type that authentik reports, such as ec or mldsa65.
	// +optional
	KeyType string `json:"keyType,omitempty"`

	// certExpiry is the expiry of the certificate. authentik keeps signing with a key whose certificate expired.
	// +optional
	CertExpiry *metav1.Time `json:"certExpiry,omitempty"`

	// conditions represent the current state of the resource.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=akkeypair
// +kubebuilder:printcolumn:name="Name",type=string,JSONPath=`.spec.name`
// +kubebuilder:printcolumn:name="Algorithm",type=string,JSONPath=`.spec.algorithm`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].reason`
// +kubebuilder:printcolumn:name="Expiry",type=string,JSONPath=`.status.certExpiry`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// AuthentikCertificateKeyPair generates and manages an authentik CertificateKeyPair.
type AuthentikCertificateKeyPair struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of AuthentikCertificateKeyPair
	// +required
	Spec AuthentikCertificateKeyPairSpec `json:"spec"`

	// status defines the observed state of AuthentikCertificateKeyPair
	// +optional
	Status AuthentikCertificateKeyPairStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// AuthentikCertificateKeyPairList contains a list of AuthentikCertificateKeyPair
type AuthentikCertificateKeyPairList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []AuthentikCertificateKeyPair `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(scheme *runtime.Scheme) error {
		scheme.AddKnownTypes(SchemeGroupVersion, &AuthentikCertificateKeyPair{}, &AuthentikCertificateKeyPairList{})
		return nil
	})
}
