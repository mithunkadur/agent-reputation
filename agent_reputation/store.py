"""Where reports live. MongoStore for deployments, MemoryStore for tests and local runs."""

import copy

MAX_RECORDS_PER_AGENT = 10_000


class Duplicate(Exception):
    pass


class MemoryStore:
    def __init__(self):
        self._rows = {}

    async def setup(self):
        pass

    async def get(self, reporter_id, transaction_id):
        return copy.deepcopy(self._rows.get((reporter_id, transaction_id)))

    async def insert(self, doc):
        key = (doc["reporter_id"], doc["transaction_id"])
        sig = doc.get("signature_sha256")
        if key in self._rows or (sig and any(r.get("signature_sha256") == sig for r in self._rows.values())):
            raise Duplicate
        self._rows[key] = copy.deepcopy(doc)

    async def replace(self, doc):
        self._rows[(doc["reporter_id"], doc["transaction_id"])] = copy.deepcopy(doc)

    async def for_agent(self, agent_id):
        rows = [copy.deepcopy(r) for r in self._rows.values() if r["agent_id"] == agent_id]
        return rows[:MAX_RECORDS_PER_AGENT]


class MongoStore:
    def __init__(self, url, db_name):
        from motor.motor_asyncio import AsyncIOMotorClient
        self._col = AsyncIOMotorClient(url, tz_aware=True)[db_name]["outcomes"]

    async def setup(self):
        await self._col.create_index([("reporter_id", 1), ("transaction_id", 1)], unique=True)
        await self._col.create_index("signature_sha256", unique=True,
                                     partialFilterExpression={"signature_sha256": {"$type": "string"}})
        await self._col.create_index("agent_id")

    async def get(self, reporter_id, transaction_id):
        return await self._col.find_one({"reporter_id": reporter_id, "transaction_id": transaction_id}, {"_id": 0})

    async def insert(self, doc):
        from pymongo.errors import DuplicateKeyError
        try:
            await self._col.insert_one(dict(doc))
        except DuplicateKeyError as e:
            raise Duplicate from e

    async def replace(self, doc):
        await self._col.replace_one(
            {"reporter_id": doc["reporter_id"], "transaction_id": doc["transaction_id"]}, dict(doc))

    async def for_agent(self, agent_id):
        return await self._col.find({"agent_id": agent_id}, {"_id": 0}).to_list(MAX_RECORDS_PER_AGENT)
