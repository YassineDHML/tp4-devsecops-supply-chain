import os
import secrets
import sys
import tempfile

# Base de donnees et cle d'API jetables pour les tests (definies avant l'import de
# l'application) : aucune valeur secrete n'est ecrite en dur dans le depot.
os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="notes-tests-")
os.environ["API_KEY"] = secrets.token_hex(16)
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))

import pytest  # noqa: E402

import app as notes_app  # noqa: E402


@pytest.fixture
def client():
    notes_app.app.config["TESTING"] = True
    with notes_app.app.test_client() as c:
        yield c
