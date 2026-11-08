"""Run with uv run python -m sales_genie (single worker by design)."""

import uvicorn

from .config import ConfigError
from .web import create_app


def main() -> None:
    try:
        app = create_app()
    except ConfigError as error:
        raise SystemExit(str(error)) from None
    # Access logging disabled: OAuth callbacks contain one-use authorization codes.
    uvicorn.run(app, host="0.0.0.0", port=3022, access_log=False)


if __name__ == "__main__":
    main()
