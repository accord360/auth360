"""Check a locally built auth360-sales-genie image with disposable credentials and cleanup."""

import json
import subprocess
import tempfile
import time
from pathlib import Path
from uuid import uuid4


def command(*args, check=True):
    result = subprocess.run(args, text=True, capture_output=True)
    if check and result.returncode:
        raise RuntimeError(result.stderr[-1500:])
    return result


with tempfile.TemporaryDirectory(
    prefix="sales-genie-container-", dir=Path(__file__).resolve().parents[4]
) as folder:
    root = Path(folder)
    root.chmod(0o755)
    secrets = root / "secrets"
    secrets.mkdir(mode=0o755)
    for name in ["SALES_GENIE_CLIENT_SECRET", "SALES_GENIE_GEMINI_API_KEY"]:
        file = secrets / name
        file.write_text("container-fixture-canary")
        file.chmod(0o444)
    env = root / "container.env"
    env.write_text(
        "\n".join(
            [
                "SALES_GENIE_ENVIRONMENT=local",
                "SALES_GENIE_PUBLIC_ORIGIN=http://localhost:3022",
                f"SALES_GENIE_ISSUER=http://localhost:39999/directories/{uuid4()}",
                f"SALES_GENIE_CLIENT_ID={uuid4()}",
                f"SALES_GENIE_CALENDAR_CONNECTOR_ID={uuid4()}",
                f"SALES_GENIE_GMAIL_CONNECTOR_ID={uuid4()}",
                "SALES_GENIE_GEMINI_MODEL=gemini-fixture-never-called",
            ]
        )
    )
    name = "sales-genie-check-" + uuid4().hex[:8]
    try:
        command(
            "docker",
            "run",
            "--detach",
            "--name",
            name,
            "--env-file",
            str(env),
            "--mount",
            f"type=bind,src={secrets},dst=/run/secrets,readonly",
            "auth360-sales-genie",
        )
        for _ in range(40):
            status = json.loads(command("docker", "inspect", name).stdout)[0]
            if status["State"].get("Health", {}).get("Status") == "healthy":
                break
            if not status["State"]["Running"]:
                raise RuntimeError(command("docker", "logs", name).stdout)
            time.sleep(0.5)
        else:
            raise RuntimeError("Container did not become healthy")
        assert command("docker", "exec", name, "id", "-u").stdout.strip() == "65532"
        command(
            "docker",
            "exec",
            name,
            "python",
            "-c",
            "from pathlib import Path; from sales_genie.config import Config; "
            "c=Config.from_env(); assert c.model_configured; "
            "assert c.client_secret.get_secret_value()=='container-fixture-canary'; "
            "assert Path('data/operations.sqlite').stat().st_mode & 0o777 == 0o600",
        )
        command(
            "docker",
            "exec",
            name,
            "python",
            "-c",
            "import urllib.request; "
            "html=urllib.request.urlopen('http://127.0.0.1:3022').read().decode(); "
            "assert 'Sign in with Auth360' in html; "
            "assert b'font-family' in "
            "urllib.request.urlopen('http://127.0.0.1:3022/static/chat.css').read(); "
            "assert b'.landing' in "
            "urllib.request.urlopen('http://127.0.0.1:3022/static/landing.css').read()",
        )
        print("Non-root startup, mounted Pydantic secrets, readiness and private journal: passed")
    finally:
        command("docker", "rm", "--force", name, check=False)

missing = command("docker", "run", "--rm", "auth360-sales-genie", check=False)
assert missing.returncode != 0
assert "Configure Sales Genie settings" in missing.stdout + missing.stderr
print("Missing configuration fails safely: passed")
