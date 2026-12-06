"""Pure template checks: fixed capabilities, UUID names and retained-volume inventory."""

import os
import sys
import tempfile
import uuid
from pathlib import Path

# Make repository packages importable when executing this script by path.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from infra.platform import compose_manifest as m

installation = str(uuid.uuid4())
record = {
    "id": str(uuid.uuid4()),
    "workspace": str(uuid.uuid4()),
    "api_port": 32000,
    "ui_port": 33000,
    "retired": False,
}
images = {key: "sha256:" + "1" * 64 for key in ["api", "ui", "mail", "database"]}
result = m.render(installation, [record], images)
assert len(result["services"]) == 4
assert all(
    "auth360.deployment" in value["labels"] for value in result["services"].values()
)
assert all(value["profiles"] == ["managed"] for value in result["services"].values())
retired = m.render(installation, [{**record, "retired": True}], images)
assert len(retired["services"]) == 1 and len(retired["volumes"]) == 1
assert next(iter(retired["services"].values()))["deploy"]["replicas"] == 0
assert len(retired["networks"]) == 2
for bad in [
    {**record, "id": "../../escape"},
    {**record, "image": "untrusted"},
    {**record, "api_port": 3102},
    {**record, "ui_port": 34000},
]:
    try:
        m.render(installation, [bad], images)
    except ValueError:
        pass
    else:
        raise AssertionError("Unsafe template input accepted")
with tempfile.TemporaryDirectory(prefix="auth360-compose-test-") as directory:
    os.environ["AUTH360_GATEWAY_ROUTES"] = directory + "/routes"
    m.ROOT = Path(directory)
    m.TARGET = m.ROOT / "docker-compose.override.yml"
    m.update(record, installation, images)
    m.update(record, installation, images)
    assert len(__import__("json").loads(m.TARGET.read_text())["services"]) == 4
    try:
        m.update(record, str(uuid.uuid4()), images)
    except ValueError:
        pass
    else:
        raise AssertionError("Foreign installation accepted")
print("Platform fixed Compose template checks passed")

# Older records must remain untouched until their durable key has been prepared.
api = "customer-" + record["id"] + "-api"
assert "CUSTOMER_VAULT_BACKEND" not in result["services"][api]["environment"]
ready_record = {**record, "vault": True}
ready = m.render(installation, [ready_record], images)
assert ready["services"][api]["environment"]["CUSTOMER_VAULT_BACKEND"] == "local_dev"
assert (
    ready["services"][api]["environment"]["CUSTOMER_VAULT_ENCRYPTION_KEY_FILE"]
    == "/run/customer/vault-key"
)
for name, service in ready["services"].items():
    if name != api:
        assert not any(
            key.startswith("CUSTOMER_VAULT_") for key in service.get("environment", {})
        )
assert "vault-key" not in str(
    m.render(installation, [{**ready_record, "retired": True}], images)
)
print("Managed vault opt-in and isolation checks passed")

# Local managed deployments share the exact gateway browser origin. Configuring
# the verifier does not enable directory policy or grant platform authority.
assert result["services"][api]["environment"]["CUSTOMER_PASSKEY_RP_ID"] == "localhost"
assert (
    result["services"][api]["environment"]["CUSTOMER_PASSKEY_ALLOWED_ORIGINS"]
    == result["services"][api]["environment"]["CUSTOMER_AUTH_UI_ORIGIN"]
)
print("Managed local passkey origin template checks passed")

# Explicit Relay360 managed configuration has no SMTP bypass and mounts only a file path.
os.environ.update(
    AUTH360_PLATFORM_MAIL_TRANSPORT="relay360",
    AUTH360_PLATFORM_RELAY360_ENDPOINT="http://host.docker.internal:8109",
    AUTH360_PLATFORM_RELAY360_SENDER_ID="identity-email",
    AUTH360_PLATFORM_RELAY360_LOCAL="true",
)
relay = m.render(installation, [record], images)
api = relay["services"]["customer-" + record["id"] + "-api"]
assert api["environment"]["CUSTOMER_MAIL_TRANSPORT"] == "relay360"
assert (
    api["environment"]["CUSTOMER_RELAY360_SERVICE_KEY_FILE"]
    == "/run/customer/relay360-service-key"
)
assert not any(k.startswith("CUSTOMER_SMTP_") for k in api["environment"])
assert "SERVICE_KEY" not in api["environment"]
os.environ["AUTH360_PLATFORM_RELAY360_LOCAL"] = "false"
try:
    m.render(installation, [record], images)
except ValueError:
    pass
else:
    raise AssertionError("Managed plaintext Relay360 without local opt-in")
for name in list(os.environ):
    if (
        name.startswith("AUTH360_PLATFORM_RELAY360_")
        or name == "AUTH360_PLATFORM_MAIL_TRANSPORT"
    ):
        del os.environ[name]
print("Managed Relay360 transport template checks passed")
