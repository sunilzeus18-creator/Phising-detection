from fastapi.testclient import TestClient

from app import main
from app.auth import CurrentUser


def test_feedback_stores_user_note_for_owned_scan_without_training(monkeypatch):
    user = CurrentUser("user-id", "user@example.test", "user", "token", 0)
    stored = {}
    monkeypatch.setitem(main.app.dependency_overrides, main._user, lambda: user)
    monkeypatch.setattr(main, "get_scan", lambda scan_id, user_id: {"id": scan_id} if user_id == user.id else None)
    monkeypatch.setattr(
        main,
        "save_feedback",
        lambda scan_id, note, user_id: stored.update(
            scan_id=scan_id,
            note=note,
            user_id=user_id,
        ),
    )
    client = TestClient(main.app)

    response = client.post(
        "/api/v1/feedback",
        json={"scan_id": "scan-id", "note": "The brand reference is an unverified seed."},
    )

    assert response.status_code == 200
    assert stored == {
        "scan_id": "scan-id",
        "note": "The brand reference is an unverified seed.",
        "user_id": user.id,
    }
