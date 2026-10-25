export type IntegrationConfig = {
  issuer: string;
  tokenEndpoint: string;
  authorizationEndpoint?: string;
  clientId: string;
  confidential: boolean;
  machine: boolean;
  audience: string;
  scope: string;
  callback?: string;
};

// The here-document delimiter is static, and untrusted metadata is encoded
// inside a JSON string literal rather than interpolated as executable code.
export function integrationExample(config: IntegrationConfig) {
  return `python3 - <<'PY'
import base64, getpass, hashlib, json, os, secrets
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

config = json.loads(${JSON.stringify(JSON.stringify(config))})
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None
opener = build_opener(NoRedirect())
headers = {"Content-Type": "application/x-www-form-urlencoded"}
form = {"client_id": config["clientId"], "scope": config["scope"]}
if config["confidential"]:
    # Set CLIENT_SECRET to a newly created credential in your local environment.
    # Auth360 never retrieves or embeds an existing credential here.
    from urllib.parse import quote
    credential = quote(config["clientId"], safe="") + ":" + quote(os.environ["CLIENT_SECRET"], safe="")
    headers["Authorization"] = "Basic " + base64.b64encode(credential.encode()).decode()
if config["machine"]:
    form["grant_type"] = "client_credentials"
else:
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    state = secrets.token_urlsafe(32)
    params = {"response_type": "code", "client_id": config["clientId"], "redirect_uri": config["callback"], "scope": config["scope"], "state": state, "code_challenge": challenge, "code_challenge_method": "S256"}
    print("Open this authorization URL in your browser:")
    print(config["authorizationEndpoint"] + "?" + urlencode(params))
    # stdin contains this script; read the callback from the terminal without echoing its code.
    try:
        with open("/dev/tty", "w") as terminal:
            returned_url = getpass.getpass("Paste your application's returned callback URL (hidden): ", stream=terminal)
    except OSError:
        raise SystemExit("Run this example in an interactive terminal to paste the callback URL.")
    callback = urlsplit(returned_url.strip())
    expected = urlsplit(config["callback"])
    if (callback.scheme, callback.netloc, callback.path or "/") != (expected.scheme, expected.netloc, expected.path or "/"):
        raise SystemExit("Unexpected callback location")
    query = parse_qs(callback.query)
    if query.get("state") != [state] or len(query.get("code", [])) != 1 or "error" in query:
        raise SystemExit("Authorization failed or state did not match")
    form.update(grant_type="authorization_code", redirect_uri=config["callback"], code=query["code"][0], code_verifier=verifier)
with opener.open(Request(config["tokenEndpoint"], data=urlencode(form).encode(), headers=headers), timeout=15) as response:
    token = json.load(response)
ACCESS_TOKEN = token["access_token"]
if token.get("token_type", "").lower() != "bearer":
    raise SystemExit("This example requires a Bearer token")
# Run apps/examples/basic-example with these public validation values:
print("AUTH360_ISSUER=" + config["issuer"])
print("AUTH360_AUDIENCE=" + config["audience"])
print("AUTH360_REQUIRED_SCOPE=" + config["scope"])
# Tokens, codes, verifiers and credentials remain in memory, never printed.
with opener.open(Request("http://127.0.0.1:4010/hello/Finsnap", headers={"Authorization": "Bearer " + ACCESS_TOKEN}), timeout=15) as response:
    print(response.read(4096).decode())
PY`;
}
