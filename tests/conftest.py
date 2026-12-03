import os
import sys
import tempfile

# Base de donnees jetable pour les tests (definie avant l'import de l'application)
os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="notes-tests-")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))

import pytest  # noqa: E402

import app as notes_app  # noqa: E402


@pytest.fixture
def client():
    notes_app.app.config["TESTING"] = True
    with notes_app.app.test_client() as c:
        yield c
