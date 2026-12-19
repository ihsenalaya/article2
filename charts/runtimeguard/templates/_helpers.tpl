{{- define "runtimeguard.name" -}}
{{- .Release.Name -}}
{{- end -}}

{{- define "runtimeguard.rbacName" -}}
{{- printf "%s-%s" (.Release.Name | trunc 40 | trimSuffix "-") (printf "%s/%s" .Release.Namespace .Release.Name | sha256sum | trunc 10) -}}
{{- end -}}

{{- define "runtimeguard.selector" -}}
app.kubernetes.io/name: runtimeguard
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}

{{- define "runtimeguard.labels" -}}
{{ include "runtimeguard.selector" . }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end -}}

{{- define "runtimeguard.agentImage" -}}
{{- $cpu := .Values.agent.image -}}
{{- if eq .Values.profile "cpu" -}}
  {{- if not (regexMatch "^sha256:[a-f0-9]{64}$" $cpu.digest) -}}
    {{- fail "agent.image.digest must be the CPU image sha256:<64 lowercase hex>" -}}
  {{- end -}}
  {{- printf "%s@%s" $cpu.repository $cpu.digest -}}
{{- else -}}
  {{- $gpu := .Values.gpu -}}
  {{- if .Values.agent.cpu.existingSigningSecret -}}
    {{- fail "H100 uses the TPM, remove agent.cpu.existingSigningSecret" -}}
  {{- end -}}
  {{- if or (not (regexMatch "^[a-z0-9][a-z0-9.:-]*/[a-z0-9._/-]+@sha256:[a-f0-9]{64}$" $gpu.agentImage)) (and $cpu.digest (hasSuffix (printf "@%s" $cpu.digest) $gpu.agentImage)) -}}
    {{- fail "gpu.agentImage must pin a qualified H100 image by digest, distinct from the CPU agent" -}}
  {{- end -}}
  {{- if not (regexMatch "^[a-fA-F0-9]{64}$" $gpu.verifierKeyHex) -}}
    {{- fail "gpu.verifierKeyHex must contain 64 hex characters" -}}
  {{- end -}}
  {{- if or (not $gpu.session) (not $gpu.nodeName) -}}
    {{- fail "gpu.nodeName and gpu.session are required for an H100 deployment" -}}
  {{- end -}}
  {{- $gpu.agentImage -}}
{{- end -}}
{{- end -}}

{{- define "runtimeguard.operatorImage" -}}
{{- with .Values.operator.image -}}
{{- if .digest -}}
{{ printf "%s@%s" .repository .digest }}
{{- else -}}
{{ printf "%s:%s" .repository .tag }}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "runtimeguard.sharedEnv" -}}
- name: AGENT_IMAGE_DIGEST
  value: {{ include "runtimeguard.agentImage" . | quote }}
- name: TRUST_ANCHOR_NAMESPACE
  value: {{ .Values.trustAnchor.namespace | quote }}
- name: TRUST_ANCHOR_CONFIGMAP_NAME
  value: {{ .Values.trustAnchor.configMap | quote }}
- name: TRUST_ANCHOR_CONFIGMAP_KEY
  value: {{ .Values.trustAnchor.key | quote }}
{{- end -}}
