"""Pure template checks: fixed capabilities, UUID names and retained-volume inventory."""

import os
import importlib.util
import tempfile
import uuid
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "compose_manifest",
    Path(__file__).resolve().parents[1] / "infra/platform/compose_manifest.py",
)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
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
