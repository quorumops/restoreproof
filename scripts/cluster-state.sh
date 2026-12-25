#!/usr/bin/env bash
# Snapshot what the cluster looks like, read-only, in the shape RestoreProof
# grades target existence against.
set -euo pipefail
out="${1:-cluster-state.json}"
cluster="${CLUSTER_NAME:-}"

namespaces=$(kubectl get namespaces -o json)
workloads=$(kubectl get deployments,statefulsets -A -o json)
pvcs=$(kubectl get pvc -A -o json)

jq -n \
  --argjson ns "$namespaces" \
  --argjson wl "$workloads" \
  --argjson pvc "$pvcs" \
  --arg cluster "$cluster" \
  '{
    schema: "restoreproof.clusterstate/v1",
    captured_at: (now | todate),
    cluster: $cluster,
    namespaces: [$ns.items[].metadata.name],
    workloads: [$wl.items[] | {namespace: .metadata.namespace, kind: .kind, name: .metadata.name}],
    pvcs: [$pvc.items[] | {namespace: .metadata.namespace, name: .metadata.name, uid: .metadata.uid, phase: .status.phase}]
  }' > "$out"
echo "cluster state written to $out"
