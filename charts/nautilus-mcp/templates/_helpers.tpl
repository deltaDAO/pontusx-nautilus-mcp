{{/* ---------- names and labels ---------- */}}

{{- define "nautilus-mcp.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "nautilus-mcp.fullname" -}}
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

{{- define "nautilus-mcp.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{ include "nautilus-mcp.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: nautilus-mcp
{{- with .Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{- define "nautilus-mcp.selectorLabels" -}}
app.kubernetes.io/name: {{ include "nautilus-mcp.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* Labels of one component. Usage: include "nautilus-mcp.componentLabels" (list . "gateway") */}}
{{- define "nautilus-mcp.componentLabels" -}}
{{- $ := index . 0 -}}
{{ include "nautilus-mcp.labels" $ }}
app.kubernetes.io/component: {{ index . 1 }}
{{- end -}}

{{- define "nautilus-mcp.componentSelector" -}}
{{- $ := index . 0 -}}
{{ include "nautilus-mcp.selectorLabels" $ }}
app.kubernetes.io/component: {{ index . 1 }}
{{- end -}}

{{/*
Network role label: the NetworkPolicies select pods by it. The doctor test pod shares the
gateway's role (same network view) without being selected by the gateway Service.
*/}}
{{- define "nautilus-mcp.netRole" -}}
nautilus-mcp.io/network-role: {{ . }}
{{- end -}}

{{- define "nautilus-mcp.gatewaySA" -}}
{{- default (printf "%s-gateway" (include "nautilus-mcp.fullname" .)) .Values.gateway.serviceAccount.name -}}
{{- end -}}

{{- define "nautilus-mcp.signerSA" -}}
{{- default (printf "%s-signer" (include "nautilus-mcp.fullname" .)) .Values.signer.serviceAccount.name -}}
{{- end -}}

{{/* ---------- images ---------- */}}

{{- define "nautilus-mcp.image" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) -}}
{{- end -}}
{{- end -}}

{{/* ---------- addresses ---------- */}}

{{- define "nautilus-mcp.openbaoFullname" -}}
{{- if .Values.openbao.fullnameOverride -}}
{{- .Values.openbao.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else if contains "openbao" .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-openbao" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "nautilus-mcp.baoAddr" -}}
{{- if .Values.openbao.enabled -}}
{{- printf "https://%s-active.%s.svc:8200" (include "nautilus-mcp.openbaoFullname" .) .Release.Namespace -}}
{{- else -}}
{{- .Values.existingOpenBao.address -}}
{{- end -}}
{{- end -}}

{{- define "nautilus-mcp.signerHost" -}}
{{- printf "%s-signer.%s.svc" (include "nautilus-mcp.fullname" .) .Release.Namespace -}}
{{- end -}}

{{/* ---------- TLS secret names ---------- */}}

{{- define "nautilus-mcp.tlsSecret" -}}
{{- $ := index . 0 -}}
{{- $which := index . 1 -}}
{{- $existing := (index $.Values.tls $which).existingSecret -}}
{{- if $existing -}}
{{- $existing -}}
{{- else if eq $which "openbao" -}}
{{- $.Values.tls.openbao.secretName -}}
{{- else -}}
{{- printf "%s-%s-tls" (include "nautilus-mcp.fullname" $) (kebabcase $which) -}}
{{- end -}}
{{- end -}}

{{/* CA bundle that signer and gateway use to verify OpenBao. */}}
{{- define "nautilus-mcp.baoCaVolume" -}}
{{- if .Values.openbao.enabled }}
- name: openbao-ca
  secret:
    secretName: {{ include "nautilus-mcp.tlsSecret" (list . "openbao") }}
    items: [{ key: ca.crt, path: ca.crt }]
{{- else if .Values.existingOpenBao.caSecret.name }}
- name: openbao-ca
  secret:
    secretName: {{ .Values.existingOpenBao.caSecret.name }}
    items: [{ key: {{ .Values.existingOpenBao.caSecret.key | default "ca.crt" }}, path: ca.crt }]
{{- end }}
{{- end -}}

{{- define "nautilus-mcp.hasBaoCa" -}}
{{- if or .Values.openbao.enabled .Values.existingOpenBao.caSecret.name -}}true{{- end -}}
{{- end -}}

{{/* ---------- environment ---------- */}}

{{/*
Renders `name: value` env entries from merged config maps, skipping empty values.
Usage: include "nautilus-mcp.configEnv" (list $map1 $map2 ...) - later maps win.
*/}}
{{- define "nautilus-mcp.configEnv" -}}
{{- $merged := dict -}}
{{- range . -}}
{{- range $k, $v := . -}}
{{- if and (ne (toString $v) "") (ne (toString $v) "<nil>") -}}
{{- $_ := set $merged $k $v -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- range $k := keys $merged | sortAlpha }}
- name: {{ $k }}
  value: {{ toString (index $merged $k) | quote }}
{{- end }}
{{- end -}}

{{/* Secret files: env `<NAME>_FILE` for every secret with a name. Arg: the secrets map. */}}
{{- define "nautilus-mcp.secretEnv" -}}
{{- range $env, $ref := . }}
{{- if and $ref $ref.name }}
- name: {{ $env }}_FILE
  value: /var/run/nautilus/secrets/{{ $env }}
{{- end }}
{{- end }}
{{- end -}}

{{/* One projected volume with every referenced secret key. Arg: the secrets map. */}}
{{- define "nautilus-mcp.secretVolume" -}}
{{- $has := false -}}
{{- range $env, $ref := . -}}{{- if and $ref $ref.name -}}{{- $has = true -}}{{- end -}}{{- end -}}
{{- if $has }}
- name: app-secrets
  projected:
    defaultMode: 0440
    sources:
    {{- range $env, $ref := . }}
    {{- if and $ref $ref.name }}
      - secret:
          name: {{ $ref.name }}
          items:
            - key: {{ required (printf "secrets.%s.key is required" $env) $ref.key }}
              path: {{ $env }}
    {{- end }}
    {{- end }}
{{- end }}
{{- end -}}

{{- define "nautilus-mcp.hasSecrets" -}}
{{- range $env, $ref := . -}}{{- if and $ref $ref.name -}}true{{- end -}}{{- end -}}
{{- end -}}

{{/* Gateway config with chart-computed defaults (signer URL, OpenBao). */}}
{{- define "nautilus-mcp.gatewayComputed" -}}
{{- $c := dict -}}
{{- if .Values.tls.enabled -}}
{{- $_ := set $c "SIGNER_URL" (printf "https://%s:%v" (include "nautilus-mcp.signerHost" .) .Values.signer.service.port) -}}
{{- $_ := set $c "SIGNER_TLS_CERT" "/var/run/nautilus/tls/signer-client/tls.crt" -}}
{{- $_ := set $c "SIGNER_TLS_KEY" "/var/run/nautilus/tls/signer-client/tls.key" -}}
{{- $_ := set $c "SIGNER_TLS_CA" "/var/run/nautilus/tls/signer-client/ca.crt" -}}
{{- $_ := set $c "NODE_EXTRA_CA_CERTS" "/var/run/nautilus/tls/signer-client/ca.crt" -}}
{{- else -}}
{{- $_ := set $c "SIGNER_URL" (printf "http://%s:%v" (include "nautilus-mcp.signerHost" .) .Values.signer.service.port) -}}
{{- end -}}
{{- $bao := include "nautilus-mcp.baoAddr" . -}}
{{- if $bao -}}{{- $_ := set $c "BAO_ADDR" $bao -}}{{- end -}}
{{- if include "nautilus-mcp.hasBaoCa" . -}}{{- $_ := set $c "BAO_CA_CERT" "/var/run/nautilus/tls/openbao-ca/ca.crt" -}}{{- end -}}
{{- toYaml $c -}}
{{- end -}}

{{- define "nautilus-mcp.signerComputed" -}}
{{- $c := dict -}}
{{- if .Values.tls.enabled -}}
{{- $_ := set $c "TLS_CERT" "/var/run/nautilus/tls/server/tls.crt" -}}
{{- $_ := set $c "TLS_KEY" "/var/run/nautilus/tls/server/tls.key" -}}
{{- $_ := set $c "TLS_CLIENT_CA" "/var/run/nautilus/tls/server/ca.crt" -}}
{{- end -}}
{{- $bao := include "nautilus-mcp.baoAddr" . -}}
{{- if $bao -}}{{- $_ := set $c "BAO_ADDR" $bao -}}{{- end -}}
{{- if include "nautilus-mcp.hasBaoCa" . -}}
{{- $_ := set $c "BAO_CA_CERT" "/var/run/nautilus/tls/openbao-ca/ca.crt" -}}
{{- $_ := set $c "NODE_EXTRA_CA_CERTS" "/var/run/nautilus/tls/openbao-ca/ca.crt" -}}
{{- end -}}
{{- if or .Values.signer.policy .Values.signer.existingPolicyConfigMap -}}
{{- $_ := set $c "POLICY_FILE" "/etc/nautilus/policy/policy.json" -}}
{{- end -}}
{{- toYaml $c -}}
{{- end -}}

{{/*
Full gateway env (also used by the doctor test pod and the keycloak setup job).
Order of precedence: chart-computed defaults < shared config < gateway.config.
*/}}
{{- define "nautilus-mcp.gatewayEnv" -}}
{{- $computed := include "nautilus-mcp.gatewayComputed" . | fromYaml -}}
{{- include "nautilus-mcp.configEnv" (list $computed .Values.config .Values.gateway.config) }}
{{- include "nautilus-mcp.secretEnv" .Values.gateway.secrets }}
{{- with .Values.gateway.extraEnv }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{/* Volumes the gateway-like pods need (secrets, TLS, projected SA token, tmp). */}}
{{- define "nautilus-mcp.gatewayVolumes" -}}
{{- include "nautilus-mcp.secretVolume" .Values.gateway.secrets }}
{{- if .Values.tls.enabled }}
- name: signer-client-tls
  secret:
    secretName: {{ include "nautilus-mcp.tlsSecret" (list . "gatewayClient") }}
    defaultMode: 0440
{{- end }}
{{- include "nautilus-mcp.baoCaVolume" . }}
{{ include "nautilus-mcp.baoTokenVolume" . }}
- name: tmp
  emptyDir: { sizeLimit: 128Mi }
{{- end -}}

{{- define "nautilus-mcp.gatewayVolumeMounts" -}}
{{- if include "nautilus-mcp.hasSecrets" .Values.gateway.secrets }}
- name: app-secrets
  mountPath: /var/run/nautilus/secrets
  readOnly: true
{{- end }}
{{- if .Values.tls.enabled }}
- name: signer-client-tls
  mountPath: /var/run/nautilus/tls/signer-client
  readOnly: true
{{- end }}
{{- if include "nautilus-mcp.hasBaoCa" . }}
- name: openbao-ca
  mountPath: /var/run/nautilus/tls/openbao-ca
  readOnly: true
{{- end }}
- name: bao-sa-token
  mountPath: /var/run/secrets/kubernetes.io/serviceaccount
  readOnly: true
- name: tmp
  mountPath: /tmp
{{- end -}}

{{/*
Projected ServiceAccount token at the default path, with the OpenBao audience and a short
expiry. automountServiceAccountToken is off, so this is the only token in the pod and it is
not accepted by the Kubernetes API server.
*/}}
{{- define "nautilus-mcp.baoTokenVolume" -}}
- name: bao-sa-token
  projected:
    defaultMode: 0440
    sources:
      - serviceAccountToken:
          audience: {{ .Values.openbaoAuth.tokenAudience }}
          expirationSeconds: {{ .Values.openbaoAuth.tokenExpirationSeconds }}
          path: token
{{- end -}}

{{/* ---------- security contexts ---------- */}}

{{- define "nautilus-mcp.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
fsGroup: 65532
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "nautilus-mcp.containerSecurityContext" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
runAsNonRoot: true
privileged: false
capabilities:
  drop: [ALL]
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{/* ---------- NetworkPolicy peers ---------- */}}

{{/*
How an `except` entry relates to a `cidr` (dict "cidr" "except"): "inside" (a strict
subset, the only case Kubernetes accepts), "disjoint" (excludes nothing, safe to drop),
"covers" (the except contains the whole cidr) or "unknown" (IPv6 other than ::/0).
IPv4: both addresses as 32-bit numbers; they share a network when they agree in the
shorter prefix's leading bits, i.e. floor(addr / 2^(32-shorter)) is equal.
*/}}
{{- define "nautilus-mcp.cidrRelation" -}}
{{- $c := .cidr | toString -}}
{{- $e := .except | toString -}}
{{- $c6 := contains ":" $c -}}
{{- $e6 := contains ":" $e -}}
{{- if ne $c6 $e6 -}}
disjoint
{{- else if $c6 -}}
{{- if and (eq $c "::/0") (ne $e "::/0") }}inside{{ else }}unknown{{ end -}}
{{- else -}}
{{- $re := `^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/[0-9]{1,2}$` -}}
{{- if not (regexMatch $re $c) }}{{ fail (printf "networkPolicy: cidr %q is not an IPv4 CIDR" $c) }}{{ end -}}
{{- if not (regexMatch $re $e) }}{{ fail (printf "networkPolicy: except %q is not an IPv4 CIDR" $e) }}{{ end -}}
{{- $cp := splitList "/" $c -}}
{{- $ep := splitList "/" $e -}}
{{- $cLen := index $cp 1 | atoi | int64 -}}
{{- $eLen := index $ep 1 | atoi | int64 -}}
{{- $cNum := 0 | int64 -}}
{{- range splitList "." (index $cp 0) }}{{ $cNum = add (mul $cNum 256) (atoi .) | int64 }}{{ end -}}
{{- $eNum := 0 | int64 -}}
{{- range splitList "." (index $ep 0) }}{{ $eNum = add (mul $eNum 256) (atoi .) | int64 }}{{ end -}}
{{- $short := $cLen -}}
{{- if lt $eLen $cLen }}{{ $short = $eLen }}{{ end -}}
{{- $block := 1 | int64 -}}
{{- range until (sub 32 $short | int) }}{{ $block = mul $block 2 | int64 }}{{ end -}}
{{- if ne (div $cNum $block) (div $eNum $block) -}}
disjoint
{{- else if gt $eLen $cLen -}}
inside
{{- else -}}
covers
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Renders `- ipBlock/namespaceSelector/podSelector` peers from {cidrs, except, namespaceSelector, podSelector}.
Under each cidr only the except entries inside it are emitted; Kubernetes rejects any
other. An except entry outside the cidr excluded nothing and is dropped. A cidr that an
except entry fully covers fails the render, since dropping the entry would open a range
the except list is meant to block.
*/}}
{{- define "nautilus-mcp.peers" -}}
{{- $p := . -}}
{{- range $cidr := $p.cidrs }}
{{- $keep := list }}
{{- range $ex := $p.except }}
{{- $rel := include "nautilus-mcp.cidrRelation" (dict "cidr" $cidr "except" $ex) }}
{{- if eq $rel "inside" }}
{{- $keep = append $keep $ex }}
{{- else if eq $rel "covers" }}
{{- fail (printf "networkPolicy: cidr %s lies inside the excluded range %s. Remove one of them; a private destination needs its own peer (e.g. extraGatewayEgress)" $cidr $ex) }}
{{- else if eq $rel "unknown" }}
{{- fail (printf "networkPolicy: cannot check except %s against IPv6 cidr %s; only ::/0 takes IPv6 except entries" $ex $cidr) }}
{{- end }}
{{- end }}
- ipBlock:
    cidr: {{ $cidr }}
    {{- with $keep }}
    except:
      {{- toYaml . | nindent 6 }}
    {{- end }}
{{- end }}
{{- if or $p.namespaceSelector $p.podSelector }}
- {{- with $p.namespaceSelector }}
  namespaceSelector:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  {{- with $p.podSelector }}
  podSelector:
    {{- toYaml . | nindent 4 }}
  {{- end }}
{{- end }}
{{- end -}}

{{- define "nautilus-mcp.hasPeers" -}}
{{- if or .cidrs .namespaceSelector .podSelector -}}true{{- end -}}
{{- end -}}

{{- define "nautilus-mcp.dnsEgress" -}}
- to:
    - namespaceSelector:
        {{- toYaml .Values.networkPolicy.dns.namespaceSelector | nindent 8 }}
      podSelector:
        {{- toYaml .Values.networkPolicy.dns.podSelector | nindent 8 }}
  ports:
    - { protocol: UDP, port: 53 }
    - { protocol: TCP, port: 53 }
{{- end -}}

{{/* Egress to OpenBao (bundled or existing) on 8200. */}}
{{- define "nautilus-mcp.openbaoEgress" -}}
{{- if .Values.openbao.enabled }}
- to:
    - podSelector:
        matchLabels:
          app.kubernetes.io/name: openbao
          app.kubernetes.io/instance: {{ .Release.Name }}
          component: server
  ports:
    - { protocol: TCP, port: 8200 }
{{- else if include "nautilus-mcp.hasPeers" .Values.existingOpenBao.networkPeer }}
- to:
    {{- include "nautilus-mcp.peers" .Values.existingOpenBao.networkPeer | nindent 4 }}
  ports:
    - { protocol: TCP, port: {{ .Values.existingOpenBao.networkPeer.port }} }
{{- end }}
{{- end -}}

{{- define "nautilus-mcp.postgresEgress" -}}
{{- $pg := .Values.networkPolicy.postgres -}}
{{- if .Values.postgresql.cnpg.enabled }}
- to:
    - podSelector:
        matchLabels:
          cnpg.io/cluster: {{ include "nautilus-mcp.fullname" . }}-pg
  ports:
    - { protocol: TCP, port: 5432 }
{{- end }}
{{- if include "nautilus-mcp.hasPeers" $pg }}
- to:
    {{- include "nautilus-mcp.peers" $pg | nindent 4 }}
  ports:
    - { protocol: TCP, port: {{ $pg.port }} }
{{- end }}
{{- end -}}

{{- define "nautilus-mcp.externalEgress" -}}
{{- $e := .Values.networkPolicy.externalEgress -}}
{{- if $e.enabled }}
- to:
    {{- include "nautilus-mcp.peers" (dict "cidrs" $e.cidrs "except" $e.except) | nindent 4 }}
  ports:
    {{- range $e.ports }}
    - { protocol: TCP, port: {{ . }} }
    {{- end }}
{{- end }}
{{- end -}}

{{/* Egress to explicit peers, or to the external egress range when none are given. */}}
{{- define "nautilus-mcp.peerOrExternalEgress" -}}
{{- $ := index . 0 -}}
{{- $p := index . 1 -}}
{{- $e := $.Values.networkPolicy.externalEgress -}}
- to:
    {{- if include "nautilus-mcp.hasPeers" $p }}
    {{- include "nautilus-mcp.peers" $p | nindent 4 }}
    {{- else }}
    {{- include "nautilus-mcp.peers" (dict "cidrs" $e.cidrs "except" $e.except) | nindent 4 }}
    {{- end }}
  ports:
    {{- range $p.ports }}
    - { protocol: TCP, port: {{ . }} }
    {{- end }}
{{- end -}}

{{/* ---------- validation ---------- */}}

{{- define "nautilus-mcp.validate" -}}
{{- $prod := eq (toString (default "production" (default .Values.config.NODE_ENV .Values.gateway.config.NODE_ENV))) "production" -}}
{{- if and $prod (not .Values.image.digest) -}}
{{- fail "image.digest is required in production (NODE_ENV=production): pin the signed image by digest" -}}
{{- end -}}
{{- if and $prod (not .Values.tls.enabled) -}}
{{- fail "tls.enabled=false is not allowed in production: the gateway requires mTLS to the signer" -}}
{{- end -}}
{{- if and .Values.tls.enabled (not .Values.tls.certManager.enabled) -}}
{{- if or (not .Values.tls.signer.existingSecret) (not .Values.tls.gatewayClient.existingSecret) -}}
{{- fail "without cert-manager, set tls.signer.existingSecret and tls.gatewayClient.existingSecret" -}}
{{- end -}}
{{- if and .Values.openbao.enabled (not .Values.tls.openbao.existingSecret) -}}
{{- fail "without cert-manager, set tls.openbao.existingSecret (and the subchart TLS paths)" -}}
{{- end -}}
{{- end -}}
{{- if and (not .Values.openbao.enabled) (not .Values.existingOpenBao.address) (eq (toString (default "openbao" .Values.signer.config.KEY_BACKEND)) "openbao") -}}
{{- fail "set existingOpenBao.address or openbao.enabled=true (the signer keeps its key in OpenBao)" -}}
{{- end -}}
{{- if not .Values.gateway.config.PONTUSX_WALLET_URL -}}
{{- fail "gateway.config.PONTUSX_WALLET_URL is required (https URL of the organisation's wallet UI)" -}}
{{- end -}}
{{- if not (dig "PONTUSX_ACCESS_KEY" "name" "" .Values.gateway.secrets) -}}
{{- fail "gateway.secrets.PONTUSX_ACCESS_KEY is required (Secret with the organisation's wallet access key)" -}}
{{- end -}}
{{- if and .Values.migrations.enabled (not .Values.postgresql.cnpg.enabled) (not .Values.migrations.databaseUrlSecret.name) -}}
{{- fail "migrations.databaseUrlSecret is required (the schema owner's connection URL)" -}}
{{- end -}}
{{- end -}}
