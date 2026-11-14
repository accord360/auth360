"""Private .env/secret loading is a credential boundary, not a frontend configuration file."""

import json
from pathlib import Path
from uuid import uuid4

import pytest

from sales_genie.config import Config, ConfigError


def settings_text() -> str:
    return (
        "SALES_GENIE_ENVIRONMENT=local\n"
        "SALES_GENIE_PUBLIC_ORIGIN=http://localhost:3022\n"
        f"SALES_GENIE_ISSUER=http://localhost:3003/directories/{uuid4()}\n"
        f"SALES_GENIE_CLIENT_ID={uuid4()}\n"
        f"SALES_GENIE_CALENDAR_CONNECTOR_ID={uuid4()}\n"
        f"SALES_GENIE_GMAIL_CONNECTOR_ID={uuid4()}\n"
    )


def test_dotenv_is_validated_and_secrets_never_serialize(tmp_path: Path) -> None:
    dotenv = tmp_path / ".env"
    dotenv.write_text(
        settings_text() + "SALES_GENIE_CLIENT_SECRET=client-secret-canary\n"
        "SALES_GENIE_GEMINI_API_KEY=gemini-secret-canary\n"
        "SALES_GENIE_GEMINI_MODEL=gemini-3.7-flash\n"
    )
    config = Config.from_env(env_file=dotenv)
    assert config.client_secret.get_secret_value() == "client-secret-canary"
    assert config.model_configured
    assert config.callback == "http://localhost:3022/callback"
    serialized = (
        config.model_dump_json() + repr(config) + json.dumps(config.model_dump(mode="json"))
    )
    assert "client-secret-canary" not in serialized
    assert "gemini-secret-canary" not in serialized
    assert "client_secret" not in config.model_dump()
    assert "gemini_api_key" not in config.model_dump()


def test_mounted_secret_source_and_environment_priority(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dotenv = tmp_path / ".env"
    dotenv.write_text(settings_text())
    secrets = tmp_path / "secrets"
    secrets.mkdir(mode=0o700)
    (secrets / "SALES_GENIE_CLIENT_SECRET").write_text("mounted-client-canary")
    (secrets / "SALES_GENIE_GEMINI_API_KEY").write_text("mounted-gemini-canary")
    config = Config.from_env(env_file=dotenv, secrets_dir=secrets)
    assert config.client_secret.get_secret_value() == "mounted-client-canary"
    assert config.gemini_key is not None
    assert config.gemini_key.get_secret_value() == "mounted-gemini-canary"
    monkeypatch.setenv("SALES_GENIE_CLIENT_SECRET", "environment-client-canary")
    assert (
        Config.from_env(env_file=dotenv, secrets_dir=secrets).client_secret.get_secret_value()
        == "environment-client-canary"
    )


def test_validation_errors_omit_credential_input(tmp_path: Path) -> None:
    dotenv = tmp_path / ".env"
    dotenv.write_text(settings_text() + 'SALES_GENIE_CLIENT_SECRET="bad-secret-canary\\ninvalid"\n')
    with pytest.raises(ConfigError) as caught:
        Config.from_env(env_file=dotenv)
    assert "bad-secret-canary" not in str(caught.value)
    assert "client_secret" in str(caught.value)


def test_missing_gemini_stays_unconfigured_without_a_fake_model(tmp_path: Path) -> None:
    dotenv = tmp_path / ".env"
    dotenv.write_text(settings_text() + "SALES_GENIE_CLIENT_SECRET=client-secret-canary\n")
    assert not Config.from_env(env_file=dotenv).model_configured


@pytest.mark.parametrize(
    "origin",
    [
        "http://external.example",
        "https://host.example/path",
        "https://host.example?query=1",
        "https://user:password@host.example",
        "https://host.example\n",
        "https://host.example; form-action *",
    ],
)
def test_hosted_ui_origin_cannot_inject_or_broaden_form_policy(tmp_path: Path, origin: str) -> None:
    dotenv = tmp_path / ".env"
    dotenv.write_text(
        settings_text()
        + "SALES_GENIE_CLIENT_SECRET=client-secret-canary\n"
        + "SALES_GENIE_AUTH_UI_ORIGIN="
        + json.dumps(origin)
        + "\n"
    )
    with pytest.raises(ConfigError):
        Config.from_env(env_file=dotenv)


def test_signup_stays_on_trusted_ui_and_in_same_directory(config: Config) -> None:
    values = config.model_dump()
    values["client_secret"] = config.client_secret
    values["auth_ui_origin"] = "http://localhost:3000"
    path = f"/customer-identity/{uuid4()}/identity-directories/{config.directory}/signup"
    accepted = Config(_env_file=None, **{**values, "signup_url": "http://localhost:3000" + path})
    assert accepted.signup_url.endswith(path)
    for url in [
        "https://external.example" + path,
        f"http://localhost:3000/identity-directories/{uuid4()}/signup",
        "http://localhost:3000/admin/login",
        "http://localhost:3000" + path + "?redirect=https://external.example",
    ]:
        with pytest.raises(ValueError):
            Config(_env_file=None, **{**values, "signup_url": url})


def test_kubernetes_private_transport_is_explicit_and_bound_to_public_deployment():
    deployment = str(uuid4())
    directory = str(uuid4())
    values = {
        "environment": "production",
        "public_origin": "https://genie.example.test",
        "issuer": f"https://{deployment}.ci.example.test/directories/{directory}",
        "api_url": f"http://ci-{deployment}-api.auth360-managed.svc:3002",
        "api_transport": "kubernetes",
        "client_id": str(uuid4()),
        "client_secret": "private-client-fixture",
        "gemini_api_key": "private-model-fixture",
        "gemini_model": "gemini-fixture",
        "calendar_connector_id": str(uuid4()),
        "gmail_connector_id": str(uuid4()),
    }
    config = Config(_env_file=None, **values)
    assert config.api_url == values["api_url"]
    for change in [
        {"api_transport": "public_https"},
        {"api_url": "http://169.254.169.254:3002"},
        {"api_url": f"http://ci-{uuid4()}-api.auth360-managed.svc:3002"},
        {"api_url": values["api_url"] + "/path"},
        {"api_url": values["api_url"].replace("auth360-managed", "other")},
    ]:
        with pytest.raises(ValueError):
            Config(_env_file=None, **{**values, **change})
