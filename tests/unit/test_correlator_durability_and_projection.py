from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.collector.app import create_app
from backend.collector.db import Base, Event, Alert, init_db
from backend.correlator.engine import TokenFamilyCorrelator
from backend.database.migrations import run_migrations


def _make_session(db_path):
    engine = create_engine(f"sqlite:///{db_path}")
    Base.metadata.create_all(engine)
    run_migrations(engine)
    return sessionmaker(bind=engine)()


def _revoked_use_events(suffix: str):
    fam = f"fam-rev-{suffix}"
    tok = f"hash_{suffix}_tok001"
    return [
        {
            "event_id": f"evt-{suffix}-1",
            "event_type": "token_issued",
            "time": "2026-08-16T10:00:00Z",
            "user_id": "user-durability",
            "token_hash": tok,
            "token_family": fam,
            "ip_hash": "hash_111111111111",
            "country": "US",
            "device_id": "dev-1",
            "result": "accepted",
        },
        {
            "event_id": f"evt-{suffix}-2",
            "event_type": "logout",
            "time": "2026-08-16T10:02:00Z",
            "user_id": "user-durability",
            "token_hash": tok,
            "token_family": fam,
            "ip_hash": "hash_111111111111",
            "country": "US",
            "device_id": "dev-1",
            "result": "accepted",
        },
        {
            "event_id": f"evt-{suffix}-3",
            "event_type": "token_used",
            "time": "2026-08-16T10:05:00Z",
            "user_id": "user-durability",
            "token_hash": tok,
            "token_family": fam,
            "ip_hash": "hash_222222222222",
            "country": "US",
            "device_id": "dev-2",
            "result": "rejected",
        },
    ]


def _persist_event(db, ev):
    db.add(Event(
        event_id=ev["event_id"],
        event_type=ev["event_type"],
        time=ev["time"],
        user_id=ev["user_id"],
        token_hash=ev.get("token_hash"),
        token_family=ev.get("token_family"),
        parent_token_hash=ev.get("parent_token_hash"),
        ip_hash=ev["ip_hash"],
        country=ev.get("country"),
        device_id=ev["device_id"],
        result=ev["result"],
    ))
    db.commit()


def test_revoked_use_consistent_across_ordered_late_restart_and_workers(tmp_path):
    # 1. Ordered input
    s1 = _make_session(tmp_path / "ordered.db")
    c1 = TokenFamilyCorrelator()
    for ev in _revoked_use_events("ord"):
        _persist_event(s1, ev)
        c1.process_event(ev, db_session=s1, commit=True)
    alerts_ord = s1.query(Alert).filter(Alert.rule_id == "RULE-REVOKED-USE").all()
    assert len(alerts_ord) == 1
    assert "evt-ord-3" in alerts_ord[0].event_refs_json
    s1.close()

    # 2. Late arrival (token_used arrives before logout)
    s2 = _make_session(tmp_path / "late.db")
    c2 = TokenFamilyCorrelator()
    ev_issued, ev_logout, ev_used = _revoked_use_events("late")
    for ev in (ev_issued, ev_used, ev_logout):
        _persist_event(s2, ev)
        c2.process_event(ev, db_session=s2, commit=True)
    alerts_late = s2.query(Alert).filter(Alert.rule_id == "RULE-REVOKED-USE").all()
    assert len(alerts_late) == 1
    assert "evt-late-3" in alerts_late[0].event_refs_json
    s2.close()

    # 3. Restart (new correlator instance after logout)
    db_restart = tmp_path / "restart.db"
    s3a = _make_session(db_restart)
    c3a = TokenFamilyCorrelator()
    ev_i, ev_l, ev_u = _revoked_use_events("rst")
    for ev in (ev_i, ev_l):
        _persist_event(s3a, ev)
        c3a.process_event(ev, db_session=s3a, commit=True)
    s3a.close()

    s3b = _make_session(db_restart)
    c3b = TokenFamilyCorrelator()
    _persist_event(s3b, ev_u)
    c3b.process_event(ev_u, db_session=s3b, commit=True)
    alerts_rst = s3b.query(Alert).filter(Alert.rule_id == "RULE-REVOKED-USE").all()
    assert len(alerts_rst) == 1
    assert "evt-rst-3" in alerts_rst[0].event_refs_json
    s3b.close()

    # 4. Two-worker handoff sharing SQLite file
    db_workers = tmp_path / "workers.db"
    sw1 = _make_session(db_workers)
    sw2 = _make_session(db_workers)
    w1 = TokenFamilyCorrelator()
    w2 = TokenFamilyCorrelator()
    ev_i, ev_l, ev_u = _revoked_use_events("wrk")
    _persist_event(sw1, ev_i)
    w1.process_event(ev_i, db_session=sw1, commit=True)
    _persist_event(sw2, ev_l)
    w2.process_event(ev_l, db_session=sw2, commit=True)
    _persist_event(sw1, ev_u)
    w1.process_event(ev_u, db_session=sw1, commit=True)
    alerts_wrk = sw1.query(Alert).filter(Alert.rule_id == "RULE-REVOKED-USE").all()
    assert len(alerts_wrk) == 1
    assert "evt-wrk-3" in alerts_wrk[0].event_refs_json
    sw1.close()
    sw2.close()


def test_correlator_bounds_usage_history_to_window():
    c = TokenFamilyCorrelator(history_window_seconds=3600)
    tok = "hash_bound_tok"
    for hour in range(12):
        c.process_event({
            "event_id": f"evt-bound-{hour}",
            "event_type": "token_used",
            "time": f"2026-08-16T{hour:02d}:00:00Z",
            "user_id": "user-bound",
            "token_hash": tok,
            "token_family": "fam-bound",
            "ip_hash": "hash_111111111111",
            "country": "US",
            "device_id": "dev-1",
            "result": "accepted",
        })
    assert len(c._token_usages[tok]) <= 2
    assert len(c._user_usages["user-bound"]) <= 2


def test_family_projection_reflects_logout_session_revocation(tmp_path, monkeypatch):
    db_file = tmp_path / "proj.db"
    monkeypatch.setenv("TOKENLINE_ENV", "development")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    app = create_app({"TESTING": True, "DATABASE_URL": f"sqlite:///{db_file}"})
    with app.app_context():
        init_db()
    client = app.test_client()

    events = [
        {
            "event_id": "evt-proj-1",
            "event_type": "token_issued",
            "time": "2026-08-16T10:00:00Z",
            "user_id": "user-proj",
            "token_hash": "hash_aaaa11112222",
            "token_family": "fam-proj-1",
            "ip_hash": "hash_111111111111",
            "device_id": "dev-1",
            "result": "accepted",
        },
        {
            "event_id": "evt-proj-2",
            "event_type": "token_refreshed",
            "time": "2026-08-16T10:01:00Z",
            "user_id": "user-proj",
            "token_hash": "hash_bbbb11112222",
            "parent_token_hash": "hash_aaaa11112222",
            "token_family": "fam-proj-1",
            "ip_hash": "hash_111111111111",
            "device_id": "dev-1",
            "result": "accepted",
        },
        {
            "event_id": "evt-proj-3",
            "event_type": "logout",
            "time": "2026-08-16T10:02:00Z",
            "user_id": "user-proj",
            "token_family": "fam-proj-1",
            "ip_hash": "hash_111111111111",
            "device_id": "dev-1",
            "result": "accepted",
        },
    ]
    for ev in events:
        r = client.post("/events", json=ev, headers={"X-API-Key": "tokenline-ingest-secret"})
        assert r.status_code == 201, r.get_json()

    detail = client.get("/api/families/fam-proj-1", headers={"X-API-Key": "tokenline-read-secret"}).get_json()
    assert detail["session_state"] == "revoked"
    by_hash = {t["token_hash"]: t for t in detail["tokens"]}
    assert by_hash["hash_aaaa11112222"]["status"] == "rotated"
    assert by_hash["hash_bbbb11112222"]["status"] == "revoked"
    assert by_hash["hash_bbbb11112222"]["refresh_token_state"] == "revoked"
    assert by_hash["hash_bbbb11112222"]["session_state"] == "revoked"
