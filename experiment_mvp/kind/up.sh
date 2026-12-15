#!/usr/bin/env bash
# Provisions the isolated local kind testbed (pins Kubernetes v1.37.0 and explicit kind-kubecontain context).
set -euo pipefail
cd "$(dirname "$0")"
PROFILE="${1:-R0_cluster_admin}"
KIND_NODE_IMAGE="${KIND_NODE_IMAGE:-kindest/node:v1.37.0}"
CTX="kind-kubecontain"

kind create cluster --name kubecontain --image "${KIND_NODE_IMAGE}" --config cluster.yaml
kubectl --context "${CTX}" apply -f namespaces.yaml
kubectl --context "${CTX}" apply -f crd_appconfig.yaml
kubectl --context "${CTX}" apply -f "rbac/${PROFILE}.yaml"
kubectl --context "${CTX}" apply -f vap/
kubectl --context "${CTX}" auth can-i --list --as=system:serviceaccount:ops:agent -n team-a | head -40
