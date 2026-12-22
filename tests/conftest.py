import os
import tempfile
from pathlib import Path
import pytest


@pytest.fixture(scope="session")
def portal():
    temp = tempfile.TemporaryDirectory()
    root = Path(temp.name)
    os.environ["DB_FILE"] = str(root / "test.db")
    os.environ["SECRET_KEY_FILE"] = str(root / "secret")
    os.environ["AUDIT_LOG_FILE"] = str(root / "audit.log")
    os.environ["FLASK_COOKIE_SECURE"] = "false"
    os.environ["DEMO_MODE"] = "true"
    os.environ["ADMIN_PASSWORD"] = "SecureExample#2026!"

    import app
    yield app

    for handler in list(app.audit_logger.handlers):
        app.audit_logger.removeHandler(handler)
        handler.flush()
        handler.close()
    temp.cleanup()