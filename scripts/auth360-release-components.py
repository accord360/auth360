"""Explicit release selection; example publication is opt-in and never activation."""


def components(include_sales_genie=False):
    rows = [
        {
            "name": "platform_api",
            "file": "apps/auth360-api/Dockerfile",
            "target": "kubernetes-api",
            "context": ".",
        },
        {
            "name": "worker",
            "file": "apps/auth360-api/Dockerfile",
            "target": "kubernetes-worker",
            "context": ".",
        },
        {
            "name": "platform_ui",
            "file": "apps/auth360-ui/Dockerfile",
            "target": "",
            "context": ".",
        },
        {
            "name": "customer_api",
            "file": "apps/customer-identity-api/Dockerfile",
            "target": "",
            "context": ".",
        },
        {
            "name": "customer_ui",
            "file": "apps/customer-identity-ui/Dockerfile",
            "target": "",
            "context": ".",
        },
        {
            "name": "bootstrap",
            "file": "infra/platform/bootstrap/Dockerfile",
            "target": "kubernetes",
            "context": "infra/platform/bootstrap",
        },
    ]
    if include_sales_genie:
        rows.append(
            {
                "name": "sales_genie",
                "file": "apps/examples/sales-genie/Dockerfile",
                "target": "",
                "context": ".",
            }
        )
    return rows
