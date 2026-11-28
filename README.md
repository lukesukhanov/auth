# auth

OIDC-вход GradeUp и сессии пользователей в Redis. Сервис принимает браузерные запросы только
через nginx и работает на порту `30100`.

## Стек

- Java 25, Spring Boot 4.1.1, Gradle 9.8.1
- Keycloak как OIDC-провайдер
- Redis 8.x (Jedis, Lua, `HSETEX`)
- Error Prone + NullAway, Spotless

## Как устроен вход

1. UI вызывает `POST /api/v1/oidc/login?redirectUrl=...`.
2. Auth создаёт процесс OIDC в Redis и возвращает URL провайдера. На каждый `state` ставится
   отдельная HttpOnly-cookie процесса.
3. Провайдер возвращает браузер на `GET /api/v1/oidc/callback`.
4. Auth атомарно забирает процесс из Redis, обменивает код на токены, проверяет ID token и
   создаёт сессию в Redis. В браузер ставится `userSessionId`.
5. Дальше UI ходит в `web-bff`; BFF читает сессию из Redis и передаёт access token в
   `gradeup-learning`.
6. Токены обновляет только auth. UI при `401` вызывает `/api/v1/oidc/session` и повторяет
   исходный запрос один раз.

## Эндпойнты

Все эндпойнты доступны под `/api/v1/oidc`.

| Метод | Путь | Назначение |
|---|---|---|
| `POST` | `/login?redirectUrl=...` | Создать процесс OIDC и вернуть URL провайдера. |
| `GET` | `/callback?state&code&error` | Завершить вход, создать сессию и вернуть HTML-редирект. |
| `GET` | `/session` | Проверить и при необходимости обновить сессию. |
| `POST` | `/logout` | Закрыть сессию и удалить cookie. |
| `POST` | `/backchannel-logout` | Закрыть сессию по logout token от Keycloak (form `logout_token`). |

Семантика `/session`:

- `204` — сессия жива; токены могли быть обновлены.
- `404` — сессии нет.
- `503` + `Retry-After: 1` — обновление идёт под локом; клиенту стоит повторить запрос.

## Конфигурация

Без dev-профиля `application.yaml` требует переменные окружения:

| Переменная | Назначение |
|---|---|
| `OIDC_PROVIDER_BASE_URL` | Базовый URL провайдера, например `https://gradeup1.ru`. |
| `OIDC_PROVIDER_AUTHORIZATION_ENDPOINT` | Путь authorization endpoint. |
| `OIDC_PROVIDER_TOKEN_ENDPOINT` | Путь token endpoint. |
| `OIDC_PROVIDER_JWKS_ENDPOINT` | Путь JWKS endpoint. |
| `OIDC_PROVIDER_REVOKE_TOKEN_ENDPOINT` | Путь revoke endpoint. |
| `OIDC_PROVIDER_ISSUER` | Ожидаемый issuer токенов. |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | Реквизиты клиента. |
| `OIDC_CLIENT_REDIRECT_URL` | Redirect URI, зарегистрированный у провайдера. |
| `ALLOWED_BASE_URLS_FOR_USER_REDIRECT` | Список разрешённых базовых URL для редиректа после входа. |
| `DEFAULT_USER_REDIRECT_URL` | Fallback-редирект при неизвестном процессе входа. |
| `REDIS_HOST`, `REDIS_PORT`, `REDIS_DB_INDEX`, `REDIS_LOGIN`, `REDIS_PASSWORD` | Подключение к Redis. |
| `SERVER_PORT` | Порт сервиса; в dev/prod задаётся как `30100`. |

## Локальный запуск

Сначала опубликуйте общие артефакты:

```bash
(cd ../shared && ./gradlew publishToMavenLocal)
```

Затем создайте локальный конфиг из sample и подставьте значения:

```bash
cp app/src/main/resources/application-dev.yaml.sample app/src/main/resources/application-dev.yaml
```

Для dev нужен поднятый стек из `../gradeup-devops/dev` и доверие dev-сертификату:

```bash
source ../gradeup-devops/dev/tls/.env
SPRING_PROFILES_ACTIVE=dev ./gradlew --no-daemon :app:bootRun
```

`--no-daemon` важен: уже запущенный Gradle daemon проигнорирует `JAVA_TOOL_OPTIONS`.
Открывать приложение нужно через `https://dev.gradeup1.ru`, а не напрямую на `:30100`:
Secure-cookie и OIDC redirect привязаны к origin.

## Redis-контракт

| Ключ | Содержимое |
|---|---|
| `userSession` | Хеш `id -> JSON UserSession`. BFF читает только `accessToken` и `accessTokenExpiresDate`. |
| `oidcProcess` | Процессы входа по `state`, TTL `login-process-ttl`. |
| `oidcSessionUserSession` | Связка `sid` OIDC-сессии с ID сессии пользователя. |
| `userSessionLock:<id>` | Лок обновления сессии, `SET NX PX`, снятие через Lua только владельцем. |

Redis нужен версии 8.x: используются `HSETEX` и атомарные Lua-скрипты. Константы ключей и имён
cookie лежат в модуле `shared` и общие с `web-bff`.

## Сборка и проверка

```bash
./gradlew build
./gradlew spotlessApply
```

`build` проверяет компиляцию, Error Prone/NullAway и формат. Тестовых исходников и CI в
репозитории нет; проверка — сборка и ручной сценарий входа/обновления/выхода.

## Важные ограничения

- Обновление токенов идёт под локом; при занятом локе запрос получает `503`.
- Нельзя удалять сессию, заменённую новым входом в той же OIDC-сессии, с отзывом токенов: они
  общие с новой сессией.
- Back-channel logout не ждёт лок: провайдер синхронно ждёт ответа.
- `redirectUrl` должен быть `https` и входить в `allowed-base-urls-for-user-redirect`.

## Связанные репозитории

- [`shared`](../shared/README.md)
- [`web-bff`](../web-bff/README.md)
- [`gradeup-ui`](../gradeup-ui/README.md)
- [`gradeup-devops`](../gradeup-devops/README.md)
