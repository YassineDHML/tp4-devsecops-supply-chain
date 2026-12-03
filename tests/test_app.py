import app as notes_app


def test_healthz(client):
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.get_json() == {"status": "ok"}


def test_index_page(client):
    r = client.get("/")
    assert r.status_code == 200
    assert b"Notes" in r.data
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]


def test_create_and_list_notes(client):
    r = client.post("/api/notes", json={"title": "Courses", "content": "Lait, pain"})
    assert r.status_code == 201
    note_id = r.get_json()["id"]
    assert any(n["id"] == note_id for n in client.get("/api/notes").get_json())
    assert client.get(f"/api/notes/{note_id}").get_json()["title"] == "Courses"


def test_create_note_validation(client):
    assert client.post("/api/notes", data="pas du json").status_code == 400
    assert client.post("/api/notes", json={"title": "", "content": "x"}).status_code == 400
    assert client.post("/api/notes", json={"title": "t", "content": 42}).status_code == 400
    assert client.post("/api/notes", json={"title": "t" * 201, "content": "x"}).status_code == 400


def test_get_unknown_note(client):
    assert client.get("/api/notes/999999").status_code == 404


def test_sql_injection_is_inert(client):
    payload = "x'); DROP TABLE notes;--"
    assert client.post("/api/notes", json={"title": payload, "content": "c"}).status_code == 201
    assert client.get("/api/notes").status_code == 200  # la table existe toujours


def test_admin_requires_api_key(client):
    assert client.get("/api/admin/stats").status_code == 401
    assert client.get("/api/admin/stats", headers={"X-API-Key": "mauvaise"}).status_code == 401
    assert client.delete("/api/notes/1").status_code == 401


def test_admin_with_api_key(client):
    key = {"X-API-Key": notes_app.API_KEY}
    note_id = client.post("/api/notes", json={"title": "a", "content": "b"}).get_json()["id"]
    assert client.get("/api/admin/stats", headers=key).get_json()["notes"] >= 1
    assert client.delete(f"/api/notes/{note_id}", headers=key).status_code == 204
    assert client.delete(f"/api/notes/{note_id}", headers=key).status_code == 404


def test_admin_closed_when_no_key_configured(client, monkeypatch):
    # Echec ferme : sans cle configuree, l'administration est indisponible (503)
    monkeypatch.setattr(notes_app, "API_KEY", None)
    assert client.get("/api/admin/stats", headers={"X-API-Key": "x"}).status_code == 503


def test_load_api_key_from_env_and_file(monkeypatch, tmp_path):
    monkeypatch.delenv("API_KEY", raising=False)
    monkeypatch.delenv("API_KEY_FILE", raising=False)
    assert notes_app.load_api_key() is None

    key_file = tmp_path / "API_KEY"
    key_file.write_text("cle-depuis-fichier\n", encoding="utf-8")
    monkeypatch.setenv("API_KEY_FILE", str(key_file))
    assert notes_app.load_api_key() == "cle-depuis-fichier"

    monkeypatch.setenv("API_KEY_FILE", str(tmp_path / "absent"))
    assert notes_app.load_api_key() is None

    monkeypatch.setenv("API_KEY", "cle-depuis-env")
    assert notes_app.load_api_key() == "cle-depuis-env"
