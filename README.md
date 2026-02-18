# Custom Auth/AuthZ Backend (Test Task)

Backend-приложение реализует:
- собственную аутентификацию (пароль + сессия с Bearer-токеном);
- собственную авторизацию (RBAC + матрица правил по ресурсам/действиям);
- soft delete пользователя (`is_active = 0` + logout);
- admin API для просмотра и изменения правил доступа;
- mock бизнес-объекты (`products`, `orders`) без отдельных таблиц БД.

Реализация без готовых auth-механизмов фреймворка: используется `python` stdlib (`http.server`, `sqlite3`) и ручная логика аутентификации/авторизации.

## Структура проекта

- `app.py` - точка входа (запуск сервера).
- `authz_app/server.py` - запуск HTTP-сервера и инициализация приложения.
- `authz_app/http_handler.py` - API-эндпоинты и маршрутизация запросов.
- `authz_app/database.py` - подключение к БД, сиды и операции с ролями.
- `authz_app/authentication.py` - извлечение токена и идентификация пользователя по сессии.
- `authz_app/authorization.py` - вычисление и проверка прав доступа (RBAC).
- `authz_app/security.py` - хеширование паролей и токенов.
- `authz_app/mock_store.py` - in-memory mock-данные бизнес-объектов.
- `authz_app/constants.py` - конфигурационные константы.
- `authz_app/time_utils.py` - утилиты работы со временем.

## Запуск

```bash
python3 app.py
```

Сервер: `http://127.0.0.1:8000`

При старте:
- инициализируется `app.db` по `schema.sql`;
- создаются роли/элементы/правила;
- создаются тестовые пользователи.

## Тестовые пользователи

- `admin@example.com` / `admin123` (`admin`)
- `manager@example.com` / `manager123` (`manager`)
- `user@example.com` / `user123` (`user`)

## Схема БД и модель доступа

### Таблицы аутентификации

- `users`
  - профиль, `password_hash`, `is_active`, метки времени
- `sessions`
  - активные сессии: `token_hash`, `expires_at`, `revoked_at`

### Таблицы авторизации

- `roles`
  - роли (`admin`, `manager`, `user`, `guest`)
- `business_elements`
  - ресурсы системы (`users_profile`, `products`, `orders`, `access_rules`)
- `user_roles`
  - связь many-to-many пользователей и ролей
- `access_role_rules`
  - матрица прав роли к ресурсу:
  - `read_permission`, `read_all_permission`
  - `create_permission`
  - `update_permission`, `update_all_permission`
  - `delete_permission`, `delete_all_permission`

### Логика 401/403

- `401 Unauthorized`: пользователь не идентифицирован (нет/невалиден/просрочен токен).
- `403 Forbidden`: пользователь идентифицирован, но недостаточно прав по `access_role_rules`.

## API

## Аутентификация и профиль

- `POST /auth/register`
- `POST /auth/login`
- `POST /auth/logout`
- `GET /users/me`
- `PATCH /users/me`
- `DELETE /users/me` (soft delete + revoke сессий)

После `login` возвращается Bearer токен. Для защищенных endpoint передавать:

```http
Authorization: Bearer <token>
```

## Mock бизнес-ресурсы

- `GET /mock/products`
- `POST /mock/products`
- `GET /mock/products/{id}`
- `PATCH /mock/products/{id}`
- `DELETE /mock/products/{id}`

- `GET /mock/orders`
- `POST /mock/orders`
- `GET /mock/orders/{id}`
- `PATCH /mock/orders/{id}`
- `DELETE /mock/orders/{id}`

Эти endpoint используют матрицу прав. Для прав типа `*_permission` доступ только к своим объектам (`owner_id = current_user.id`), для `*_all_permission` - ко всем.

## Админский API правил доступа

Только для пользователя с ролью `admin`:

- `GET /admin/rules` - получить текущую матрицу правил
- `PATCH /admin/rules` - изменить правило

Пример изменения правила:

```bash
curl -X PATCH http://127.0.0.1:8000/admin/rules \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer <admin_token>' \
  -d '{
    "role": "manager",
    "element": "orders",
    "permissions": {
      "delete_all_permission": true,
      "update_all_permission": true
    }
  }'
```

## Быстрый smoke test (curl)

1. Логин админа:

```bash
curl -X POST http://127.0.0.1:8000/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"admin@example.com","password":"admin123"}'
```

2. Взять `token` из ответа, проверить правила:

```bash
curl http://127.0.0.1:8000/admin/rules \
  -H 'Authorization: Bearer <admin_token>'
```

3. Проверить `403` для обычного пользователя на admin API.

4. Проверить soft delete:
- `DELETE /users/me`
- повторный `POST /auth/login` тем же email должен вернуть `401`.
