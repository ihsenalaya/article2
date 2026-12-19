package v1alpha1

// OwnerRequirements records the signed OPA decision reference and, for the
// enriched profile, pins approved measurements. All digests are hex SHA-256.
// +kubebuilder:validation:XValidation:rule="self.requireVM && self.requireGPU",message="both attestations are mandatory"
// +kubebuilder:validation:XValidation:rule="self.profile == 'enriched' ? (has(self.vmPCRSHA256) && has(self.gpuUEIDSHA256)) : (!has(self.vmPCRSHA256) && !has(self.gpuUEIDSHA256))",message="measurement pins must match the selected profile"
type OwnerRequirements struct {
	// +kubebuilder:validation:Enum=control;enriched
	Profile string `json:"profile"`
	// +kubebuilder:validation:Pattern=`^[a-zA-Z0-9._:-]{1,128}$`
	OPADecisionID string `json:"opaDecisionID"`
	// +kubebuilder:validation:Pattern=`^[a-f0-9]{64}$`
	RegoRevision string `json:"regoRevision"`
	// +kubebuilder:validation:Pattern=`^[a-f0-9]{64}$`
	OPAInputSHA256 string `json:"opaInputSHA256"`
	// +kubebuilder:validation:Pattern=`^[a-f0-9]{64}$`
	OPAResponseSHA256 string `json:"opaResponseSHA256"`
	RequireVM         bool   `json:"requireVM"`
	RequireGPU        bool   `json:"requireGPU"`
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=50
	MaxAgeSeconds int32 `json:"maxAgeSeconds"`
	// +kubebuilder:validation:Pattern=`^[a-f0-9]{64}$`
	VMPCRSHA256 string `json:"vmPCRSHA256,omitempty"`
	// +kubebuilder:validation:Pattern=`^[a-f0-9]{64}$`
	GPUUEIDSHA256 string `json:"gpuUEIDSHA256,omitempty"`
}

// ComponentStatus separates successful verification from missing evidence
// and acquisition errors. A missing proof has no evidence or reference hash.
type ComponentStatus struct {
	// +kubebuilder:validation:Enum=valid;absent;invalid;expired;acquisition_error
	State string `json:"state"`
	// +kubebuilder:validation:Pattern=`^[a-f0-9]{64}$`
	EvidenceSHA256 string `json:"evidenceSHA256,omitempty"`
	// +kubebuilder:validation:Pattern=`^[a-f0-9]{64}$`
	ReferenceSHA256 string `json:"referenceSHA256,omitempty"`
}

// AttestationStatus references the verifier's signed observation. Allowed
// records the local comparison against the immutable policy requirements.
type AttestationStatus struct {
	VM  ComponentStatus `json:"vm"`
	GPU ComponentStatus `json:"gpu"`
	// +kubebuilder:validation:Pattern=`^[a-f0-9]{64}$`
	VerdictSHA256 string `json:"verdictSHA256"`
	Session       string `json:"session"`
	// +kubebuilder:validation:Pattern=`^[a-f0-9]{64}$`
	DecisionHash string `json:"decisionHash"`
	// +kubebuilder:validation:Pattern=`^[a-f0-9]{64}$`
	PolicyHash  string `json:"policyHash"`
	Generation  int64  `json:"generation"`
	ValidUntil  int64  `json:"validUntil"`
	Allowed     bool   `json:"allowed"`
	Valid       bool   `json:"valid"`
	Reason      string `json:"reason"`
	ContainerID string `json:"containerID,omitempty"`
	PodUID      string `json:"podUID,omitempty"`
	CgroupID    string `json:"cgroupID,omitempty"`
	// +kubebuilder:validation:Pattern=`^[a-f0-9]{64}$`
	ChallengeSHA256 string `json:"challengeSHA256,omitempty"`
}
