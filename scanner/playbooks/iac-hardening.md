# Harden infrastructure-as-code

**Fix**
- Network: no `0.0.0.0/0` on SSH/RDP/database ports; use a VPN, bastion, SSM or IAP.
- Storage: private ACLs, Block Public Access, encryption at rest with KMS keys.
- Kubernetes:
  - `runAsNonRoot: true` and `allowPrivilegeEscalation: false`
  - drop all capabilities
  - no host namespaces or `privileged`
- Add a policy scanner (Checkov, tfsec/Trivy, kube-linter) to CI.

```yaml
securityContext:
  runAsNonRoot: true
  allowPrivilegeEscalation: false
  capabilities: { drop: ["ALL"] }
```

**References:** CWE-284, CWE-732, CWE-311, CWE-250.
