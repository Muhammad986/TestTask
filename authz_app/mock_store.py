import threading

MOCK_LOCK = threading.Lock()
MOCK_STORE = {
    "products": [
        {
            "id": 1,
            "owner_id": 1,
            "payload": {"name": "Laptop X", "price": 1200, "stock": 5},
            "created_at": "2026-02-18T00:00:00+00:00",
            "updated_at": "2026-02-18T00:00:00+00:00",
        },
        {
            "id": 2,
            "owner_id": 2,
            "payload": {"name": "Mouse Pro", "price": 35, "stock": 100},
            "created_at": "2026-02-18T00:00:00+00:00",
            "updated_at": "2026-02-18T00:00:00+00:00",
        },
    ],
    "orders": [
        {
            "id": 1,
            "owner_id": 2,
            "payload": {"product_id": 1, "qty": 1, "status": "new"},
            "created_at": "2026-02-18T00:00:00+00:00",
            "updated_at": "2026-02-18T00:00:00+00:00",
        },
        {
            "id": 2,
            "owner_id": 3,
            "payload": {"product_id": 2, "qty": 2, "status": "new"},
            "created_at": "2026-02-18T00:00:00+00:00",
            "updated_at": "2026-02-18T00:00:00+00:00",
        },
    ],
}
MOCK_NEXT_ID = {
    "products": 3,
    "orders": 3,
}
