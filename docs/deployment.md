# Containers and deployment

Maintained platform deployment instructions are in the [runtime guide](../infra/platform/README.md) and [Kubernetes guide](../infra/kubernetes/README.md). Independent Customer Identity deployables are documented in their [API](../apps/customer-identity-api/README.md) and [UI](../apps/customer-identity-ui/README.md) guides. Build from the repository root with each current app Dockerfile.

The retired Realm API/console are absent from build inputs, dependency monitoring and Compose. Their historical [deployment record](history/legacy-apps/docs/deployment.md) is preserved and must not be used for current setup. Persistent legacy volumes are intentionally retained; removing source does not authorize data cleanup or migrate stored resources. No live deployment is changed by this retirement.
