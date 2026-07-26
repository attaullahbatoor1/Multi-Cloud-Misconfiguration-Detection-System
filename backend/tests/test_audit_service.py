import pytest

from app.services import audit_service


class FakeCursor:
    def __init__(self, query):
        self.query = query

    def sort(self, *args, **kwargs):
        return self

    def skip(self, *args, **kwargs):
        return self

    def limit(self, *args, **kwargs):
        return self

    async def to_list(self, limit):
        return []


class FakeDb:
    def __init__(self):
        self.queries = []

    async def count_documents(self, query):
        self.queries.append(query)
        return 0

    def __getitem__(self, name):
        return self

    def find(self, query):
        self.queries.append(query)
        return FakeCursor(query)


@pytest.mark.asyncio
async def test_get_audit_logs_uses_partial_action_filter(monkeypatch):
    fake_db = FakeDb()
    monkeypatch.setattr(audit_service, 'get_db', lambda: fake_db)

    await audit_service.get_audit_logs(user_id='user-1', action='scan', skip=0, limit=10)

    assert fake_db.queries[0]['user_id'] == 'user-1'
    assert fake_db.queries[0]['$or'][0] == {'action': {'$regex': 'SCAN', '$options': 'i'}}
