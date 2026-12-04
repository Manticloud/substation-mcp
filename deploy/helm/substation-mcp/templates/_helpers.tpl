{{/*
Chart name and full name.
*/}}
{{- define "substation-mcp.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "substation-mcp.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
The namespace the objects land in.
*/}}
{{- define "substation-mcp.namespace" -}}
{{- default .Release.Namespace .Values.namespaceOverride -}}
{{- end -}}

{{- define "substation-mcp.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/name: {{ include "substation-mcp.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: substation-mcp
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end -}}

{{- define "substation-mcp.selectorLabels" -}}
app.kubernetes.io/name: {{ include "substation-mcp.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/*
The image reference: repository plus the tag, which defaults to the chart's
appVersion so one pin says both.
*/}}
{{- define "substation-mcp.image" -}}
{{- if .Values.image.reference -}}
{{- /* A whole reference, digest included: what a deployer that pins by digest passes. */ -}}
{{- .Values.image.reference -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default .Chart.AppVersion) -}}
{{- end -}}
{{- end -}}

{{/*
Whether the chart renders its own config / clouds objects, or mounts ones it is
only told the name of.
*/}}
{{- define "substation-mcp.ownConfig" -}}
{{- if not .Values.config.map -}}true{{- end -}}
{{- end -}}

{{- define "substation-mcp.ownClouds" -}}
{{- if not .Values.clouds.secret -}}true{{- end -}}
{{- end -}}
