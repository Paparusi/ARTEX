---
name: container-k8s
description: "Invoke this skill for container and Kubernetes security testing: Docker image scanning, K8s cluster enumeration, RBAC misconfiguration, privilege escalation, and container escape. Use when the target runs Docker, Kubernetes, or cloud-native infrastructure."
---

# container-k8s: Container and Kubernetes pentest

Tools: `trivy`, `kube-hunter`, `kubectl`, `cdk` (CDK — container escape toolkit).

## Docker image scanning

```bash
# Scan a Docker image for CVEs
trivy image <image:tag>
trivy image --severity HIGH,CRITICAL nginx:latest

# Scan a running container's filesystem
trivy rootfs /

# Scan a tar archive
trivy image --input /tmp/image.tar

# Scan for misconfigurations
trivy config /path/to/dockerfile
trivy config /path/to/k8s-manifests/
```

## Kubernetes enumeration

```bash
# Enumerate cluster (unauthenticated attempt)
kube-hunter --remote <k8s-api-ip>

# Authenticated enumeration
kube-hunter --remote <k8s-api-ip> --token <bearer-token>

# Network mode (scan local network for K8s nodes)
kube-hunter --cidr <subnet>/24

# RBAC audit — who can do what
kubectl-who-can get secrets -n kube-system
kubectl-who-can create pods -n default
kubectl-who-can exec pods --all-namespaces

# Manual enumeration
kubectl get pods --all-namespaces
kubectl get secrets --all-namespaces
kubectl get serviceaccounts --all-namespaces
kubectl auth can-i --list   # check own permissions
```

## Container escape (CDK)

```bash
# Auto-detect escape vectors
cdk evaluate --full

# Exploit specific vectors
cdk run docker-sock-check    # Docker socket escape
cdk run mount-disk           # Sensitive mount check
cdk run cap-mknod            # Capability check
cdk exploit docker-sock-container-escape

# Enumerate from inside container
cdk run find-creds           # Hunt for credentials
cdk run find-git-internals   # Find .git dirs
cdk run service-account-token  # K8s service account
```

## Common attack paths

1. **Exposed API server**: `kube-hunter` → find anonymous API access → `kubectl get secrets`
2. **Privileged container**: `cdk evaluate` → host mount or CAP_SYS_ADMIN → escape to host
3. **Service account abuse**: `cdk run service-account-token` → use token to access K8s API
4. **Image vuln**: `trivy image` → find unpatched CVE → check for public exploit
5. **RBAC misconfiguration**: `kubectl-who-can` → find overly permissive roles → escalate
