# auth

OIDC-сервис: вход через внешнего провайдера и сессии пользователей в Redis. Сервис можно
использовать как общий компонент аутентификации для разных проектов; он не хранит пользователей
и не знает о бизнес-домене.

## Стек

- Java 25, Spring Boot 4.1.1, Gradle 9.8.1
- Внешний OIDC-провайдер (например, Keycloak)
- Redis 8.x (Jedis, Lua, `HSETEX`)
- Error Prone + NullAway, Spotless

## Как устроен вход

1. Клиент вызывает `POST /api/v1/oidc/login?redirectUrl=...`.
2. Auth создаёт процесс OIDC в Redis и возвращает URL провайдера. На каждый `state` ставится
   отдельная HttpOnly-cookie процесса.
3. Провайдер возвращает браузер на `GET /api/v1/oidc/callback`.
4. Auth атомарно забирает процесс из Redis, обменивает код на токены, проверяет ID token и
   создаёт сессию в Redis. В браузер ставится `userSessionId`.
5. Дальше клиент или API-шлюз читает сессию из Redis. Токены обновляет только auth: клиент при
   `401` вызывает `/api/v1/oidc/session` и повторяет исходный запрос один раз.

```text
браузер -> auth -> OIDC provider
браузер -> API-шлюз -> Redis (чтение сессии)
```

## Эндпойнты

Все эндпойнты доступны под `/api/v1/oidc`.

| Метод | Путь | Назначение |
|---|---|---|
| `POST` | `/login?redirectUrl=...` | Создать процесс OIDC и вернуть URL провайдера. |
| `GET` | `/callback?state&code&error` | Завершить вход, создать сессию и вернуть HTML-редирект. |
| `GET` | `/session` | Проверить и при необходимости обновить сессию. |
| `POST` | `/logout` | Закрыть сессию и удалить cookie. |
| `POST` | `/backchannel-logout` | Закрыть сессию по logout token от провайдера (form `logout_token`). |

Семантика `/session`:

- `204` — сессия жива; токены могли быть обновлены.
- `404` — сессии нет.
- `503` + `Retry-After: 1` — обновление идёт под локом; клиенту стоит повторить запрос.

## Конфигурация

Без dev-профиля `application.yaml` требует переменные окружения:

| Переменная | Назначение |
|---|---|
| `OIDC_PROVIDER_BASE_URL` | Базовый URL провайдера, например `https://sso.example.com`. |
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
| `SERVER_PORT` | Порт сервиса. |

## Локальный запуск

Сначала опубликуйте `shared`:

```bash
(cd ../shared && ./gradlew publishToMavenLocal)
```

Создайте локальный конфиг из sample и подставьте значения:

```bash
cp app/src/main/resources/application-dev.yaml.sample app/src/main/resources/application-dev.yaml
```

В sample есть плейсхолдеры `<index>`, `<realm>`, `<site>`, `<projectName_auth>` и `...` —
замените их под своё окружение. Для запуска нужны OIDC-провайдер и Redis.

Если провайдер или reverse proxy использует самоподписанный сертификат, добавьте его в
truststore и запускайте так:

```bash
SPRING_PROFILES_ACTIVE=dev ./gradlew --no-daemon :app:bootRun
```

`--no-daemon` важен: уже запущенный Gradle daemon проигнорирует `JAVA_TOOL_OPTIONS`.
Открывайте приложение через тот же origin, на который настроены redirect URI и Secure-cookie:
прямой порт может ломать OIDC-редирект.

## Redis-контракт

| Ключ | Содержимое |
|---|---|
| `userSession` | Хеш `id -> JSON UserSession`. Потребители сессии обычно читают только `accessToken` и `accessTokenExpiresDate`. |
| `oidcProcess` | Процессы входа по `state`, TTL `login-process-ttl`. |
| `oidcSessionUserSession` | Связка `sid` OIDC-сессии с ID сессии пользователя. |
| `userSessionLock:<id>` | Лок обновления сессии, `SET NX PX`, снятие через Lua только владельцем. |

Redis нужен версии 8.x: используются `HSETEX` и атомарные Lua-скрипты. Константы ключей и имён
cookie лежат в модуле `shared` этого репозитория и должны использоваться потребителями вместо
строковых литералов.

## Как использовать в другом проекте

- Зарегистрируйте OIDC-клиент с Authorization Code + PKCE и redirect URI на `/api/v1/oidc/callback`.
- Настройте `ALLOWED_BASE_URLS_FOR_USER_REDIRECT`: в список должны входить только доверенные
  origin'ы, иначе получится open redirect.
- Сессия — HttpOnly-cookie `userSessionId` с `Path=/api`; клиент не должен хранить токены.
- API-шлюз или сервис читает `userSession` из Redis и проверяет срок действия access token.
- Не добавляйте обновление токенов в клиент или шлюз: это ответственность auth.
- Для нескольких экземпляров auth нужен общий Redis и одинаковый набор OIDC-настроек.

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

## Соседние репозитории

- [`shared`](../shared/README.md) — общие библиотеки и контракты.
- [`web-bff`](../web-bff/README.md) — API-шлюз, который может читать сессию из Redis.
