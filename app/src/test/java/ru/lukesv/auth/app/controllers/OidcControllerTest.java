package ru.lukesv.auth.app.controllers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jwt.JWTClaimsSet;
import java.io.IOException;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.function.UnaryOperator;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.util.UriComponentsBuilder;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.utility.DockerImageName;
import redis.clients.jedis.CommandArguments;
import redis.clients.jedis.Protocol;
import redis.clients.jedis.RedisClient;
import ru.lukesv.login.shared.constants.CookieNames;
import ru.lukesv.login.shared.constants.RedisKeys;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

/**
 * Сквозные тесты эндпойнтов OIDC: настоящий redis в контейнере и {@link FakeOidcProvider} вместо
 * провайдера.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class OidcControllerTest {
  // region Constants

  private static final String REDIS_USER = "test";

  private static final String REDIS_PASSWORD = "test_password";

  private static final String USER_REDIRECT_URL = "https://app.test/after-login?a=1&b=2";

  private static final String DEFAULT_USER_REDIRECT_URL = "https://app.test/";

  /** Обычное время жизни токенов, которые выдаёт провайдер. */
  private static final Duration TOKEN_TTL = Duration.ofMinutes(5);

  /** Время жизни токенов меньше резерва на обновление сессии (30s): сессию нужно обновить сразу. */
  private static final Duration EXPIRING_TOKEN_TTL = Duration.ofSeconds(20);

  /** Предупреждение о том, что токены живут не дольше резерва времени на обновление сессии. */
  private static final String REFRESH_ON_EVERY_REQUEST_WARNING =
      "so session will be refreshed on every request";

  /** ID сессии на провайдере для повторных входов в одном браузере. */
  private static final String OIDC_SESSION_ID = "provider_session_id";

  /**
   * Сессия пользователя в несовместимом формате: дата создания не парсится, а её значение попало бы
   * в сообщение исключения.
   */
  private static final String UNREADABLE_USER_SESSION =
      "{\"accessToken\":\"secret_access_token\",\"createdDate\":\"secret_not_a_date\"}";

  private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

  private static final GenericContainer<?> REDIS =
      new GenericContainer<>(DockerImageName.parse("redis:8.6.3"))
          .withExposedPorts(6379)
          .withCommand(
              "redis-server",
              "--user",
              "default",
              "off",
              "--user",
              REDIS_USER,
              "on",
              ">" + REDIS_PASSWORD,
              "~*",
              "&*",
              "+@all");

  private static final FakeOidcProvider OIDC_PROVIDER = createOidcProvider();

  static {
    REDIS.start();
  }

  // endregion
  // region Fields

  private final HttpClient httpClient = HttpClient.newHttpClient();

  @LocalServerPort private int port;

  @Autowired private RedisClient redisClient;

  // endregion
  // region Configuration

  @DynamicPropertySource
  static void registerProperties(DynamicPropertyRegistry registry) {
    registry.add("ru.lukesv.oidc.provider-base-url", OIDC_PROVIDER::getBaseUrl);
    registry.add(
        "ru.lukesv.oidc.provider-authorization-endpoint",
        () -> FakeOidcProvider.AUTHORIZATION_ENDPOINT);
    registry.add("ru.lukesv.oidc.provider-token-endpoint", () -> FakeOidcProvider.TOKEN_ENDPOINT);
    registry.add("ru.lukesv.oidc.provider-jwks-endpoint", () -> FakeOidcProvider.JWKS_ENDPOINT);
    registry.add(
        "ru.lukesv.oidc.provider-revoke-token-endpoint",
        () -> FakeOidcProvider.REVOKE_TOKEN_ENDPOINT);
    registry.add("ru.lukesv.oidc.provider-issuer", OIDC_PROVIDER::getIssuer);
    registry.add("ru.lukesv.oidc.client-id", () -> FakeOidcProvider.CLIENT_ID);
    registry.add("ru.lukesv.oidc.client-secret", () -> FakeOidcProvider.CLIENT_SECRET);
    registry.add("ru.lukesv.oidc.client-redirect-url", () -> FakeOidcProvider.CLIENT_REDIRECT_URL);
    registry.add(
        "ru.lukesv.oidc.allowed-base-urls-for-user-redirect", () -> "https://app.test:443");
    registry.add("ru.lukesv.oidc.default-user-redirect-url", () -> DEFAULT_USER_REDIRECT_URL);
    // Короче значений по умолчанию, чтобы тесты с занятым локом не ждали долго
    registry.add("ru.lukesv.oidc.user-session-lock-acquire-timeout", () -> "3s");
    registry.add("ru.lukesv.oidc.user-session-lock-ttl", () -> "15s");
    registry.add("ru.lukesv.redis.host", REDIS::getHost);
    registry.add("ru.lukesv.redis.port", () -> REDIS.getMappedPort(6379));
    registry.add("ru.lukesv.redis.database", () -> 0);
    registry.add("ru.lukesv.redis.user", () -> REDIS_USER);
    registry.add("ru.lukesv.redis.password", () -> REDIS_PASSWORD);
  }

  @BeforeEach
  void resetState() {
    this.redisClient.flushDB();
    OIDC_PROVIDER.reset();
  }

  @AfterAll
  static void stopOidcProvider() {
    OIDC_PROVIDER.close();
  }

  // endregion
  // region Test sources

  private static Stream<Arguments> notAllowedRedirectUrls() {
    return Stream.of(
        Arguments.arguments("https://other.test/path", "003.0002"),
        Arguments.arguments("https://app.test:8443/path", "003.0002"),
        Arguments.arguments("http://app.test:443/path", "003.0003"),
        Arguments.arguments("https://app.test:443@evil.test/path", "003.0002"),
        Arguments.arguments("/relative/path", "003.0001"),
        Arguments.arguments("https://app test/path", "003.0001"));
  }

  private static Stream<Arguments> incorrectLogoutTokenClaims() {
    Instant now = Instant.now();
    return Stream.of(
        logoutTokenClaims("другой iss", claims -> claims.issuer("https://other.test")),
        logoutTokenClaims("другой aud", claims -> claims.audience("other_client")),
        logoutTokenClaims(
            "истёкший exp",
            claims ->
                claims
                    .issueTime(Date.from(now.minus(Duration.ofMinutes(10))))
                    .expirationTime(Date.from(now.minus(Duration.ofMinutes(5))))),
        logoutTokenClaims("без iat", claims -> claims.issueTime(null)),
        logoutTokenClaims("без exp", claims -> claims.expirationTime(null)),
        logoutTokenClaims("без jti", claims -> claims.jwtID(null)),
        logoutTokenClaims("без events", claims -> claims.claim("events", null)),
        logoutTokenClaims(
            "events без back-channel logout",
            claims -> claims.claim("events", Map.of("https://other.test/event", Map.of()))),
        logoutTokenClaims("events не объект", claims -> claims.claim("events", "logout")),
        logoutTokenClaims("с nonce", claims -> claims.claim("nonce", "some_nonce")),
        logoutTokenClaims("без sid", claims -> claims.claim("sid", null)),
        logoutTokenClaims("нетекстовый sid", claims -> claims.claim("sid", 42)));
  }

  private static Arguments logoutTokenClaims(
      String description, UnaryOperator<JWTClaimsSet.Builder> claimsCustomizer) {
    return Arguments.argumentSet(description, claimsCustomizer);
  }

  // endregion
  // region Tests
  // region POST /login

  @Test
  @DisplayName("POST /login без сессии создаёт процесс OIDC и ставит куку процесса")
  void login_noSessionCookie_createsOidcProcess() throws Exception {
    HttpResponse<String> response = this.postLogin(USER_REDIRECT_URL, null);

    assertThat(response.statusCode()).isEqualTo(200);
    Map<String, Object> body = readJson(response);
    assertThat(body).containsEntry("status", "OIDC_PROCESS_CREATED");
    String authorizationUrl = (String) body.get("redirectUrlToOidcProvider");
    assertThat(authorizationUrl)
        .startsWith(OIDC_PROVIDER.getBaseUrl() + FakeOidcProvider.AUTHORIZATION_ENDPOINT + "?");
    Map<String, String> params = queryParams(authorizationUrl);
    assertThat(params)
        .containsEntry("response_type", "code")
        .containsEntry("client_id", FakeOidcProvider.CLIENT_ID)
        .containsEntry("redirect_uri", FakeOidcProvider.CLIENT_REDIRECT_URL)
        .containsEntry("scope", "openid offline_access")
        .containsEntry("prompt", "login")
        .containsEntry("code_challenge_method", "S256")
        .containsKeys("state", "nonce", "code_challenge");
    assertThat(this.redisClient.hexists(RedisKeys.OIDC_PROCESS_KEY, params.get("state"))).isTrue();
    assertThat(oidcProcessSetCookie(response))
        .hasValueSatisfying(
            (String cookie) ->
                assertThat(cookie)
                    .contains("Path=/api/v1/oidc/callback", "Max-Age=300", "Secure", "HttpOnly")
                    .contains("SameSite=Lax"));
    assertThat(setCookie(response, CookieNames.USER_SESSION_ID)).isEmpty();
  }

  @ParameterizedTest
  @MethodSource("notAllowedRedirectUrls")
  @DisplayName("POST /login с недопустимым URL для редиректа возвращает 400 с кодом ошибки")
  void login_notAllowedRedirectUrl_returns400(String redirectUrl, String expectedErrorCode)
      throws Exception {
    HttpResponse<String> response = this.postLogin(redirectUrl, null);

    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(readJson(response)).containsEntry("errorCode", expectedErrorCode);
    assertThat(this.redisClient.hlen(RedisKeys.OIDC_PROCESS_KEY)).isZero();
  }

  @Test
  @DisplayName("POST /login с действующей сессией продолжает её без создания процесса OIDC")
  void login_activeSession_continuesSessionWithoutRefresh() throws Exception {
    String userSessionId = this.logIn();

    HttpResponse<String> response = this.postLogin(USER_REDIRECT_URL, userSessionId);

    assertThat(response.statusCode()).isEqualTo(200);
    Map<String, Object> body = readJson(response);
    assertThat(body)
        .containsEntry("status", "SESSION_CONTINUES_WITHOUT_REFRESH")
        .containsEntry("redirectUrlToOidcProvider", null);
    assertThat(Instant.parse((String) body.get("nextRefreshSessionDate"))).isAfter(Instant.now());
    assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
    assertThat(this.redisClient.hlen(RedisKeys.OIDC_PROCESS_KEY)).isZero();
  }

  @Test
  @DisplayName("POST /login с истекающей сессией обновляет её и переотправляет куку сессии")
  void login_expiringSession_refreshesSession() throws Exception {
    OIDC_PROVIDER.setTokenTtl(EXPIRING_TOKEN_TTL);
    String userSessionId = this.logIn();
    OIDC_PROVIDER.setTokenTtl(TOKEN_TTL);

    HttpResponse<String> response = this.postLogin(USER_REDIRECT_URL, userSessionId);

    assertThat(response.statusCode()).isEqualTo(200);
    assertThat(readJson(response)).containsEntry("status", "SESSION_CONTINUES_AFTER_REFRESH");
    assertThat(setCookie(response, CookieNames.USER_SESSION_ID))
        .hasValueSatisfying(
            (String cookie) -> assertThat(cookieValue(cookie)).isEqualTo(userSessionId));
    assertThat(OIDC_PROVIDER.getTokenRequests("refresh_token")).hasSize(1);
  }

  @Test
  @DisplayName("POST /login с закрытой сессией создаёт процесс OIDC, не трогая куку сессии")
  void login_closedSession_createsOidcProcessWithoutTouchingSessionCookie() throws Exception {
    HttpResponse<String> response = this.postLogin(USER_REDIRECT_URL, "unknown_session_id");

    assertThat(response.statusCode()).isEqualTo(200);
    assertThat(readJson(response)).containsEntry("status", "OIDC_PROCESS_CREATED");
    assertThat(setCookie(response, CookieNames.USER_SESSION_ID)).isEmpty();
    assertThat(oidcProcessSetCookie(response)).isPresent();
  }

  @Test
  @DisplayName("POST /login с заменённой сессией создаёт процесс OIDC, не трогая куку сессии")
  void login_replacedSession_createsOidcProcessWithoutDeletingSessionCookie() throws Exception {
    OIDC_PROVIDER.setTokenTtl(EXPIRING_TOKEN_TTL);
    String userSessionId = this.logIn();
    String sid = OIDC_PROVIDER.getLastIssuedTokens().sid();
    this.redisClient.hset(RedisKeys.OIDC_SESSION_USER_SESSION_KEY, sid, "newer_user_session_id");

    HttpResponse<String> response = this.postLogin(USER_REDIRECT_URL, userSessionId);

    assertThat(response.statusCode()).isEqualTo(200);
    assertThat(readJson(response)).containsEntry("status", "OIDC_PROCESS_CREATED");
    assertThat(setCookie(response, CookieNames.USER_SESSION_ID)).isEmpty();
    assertThat(oidcProcessSetCookie(response)).isPresent();
    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, userSessionId)).isFalse();
  }

  @Test
  @DisplayName(
      "POST /login с сессией старше максимального времени жизни закрывает её и создаёт процесс")
  void login_sessionPastMaxLifetime_closesSessionAndCreatesOidcProcess() throws Exception {
    String userSessionId = this.logIn();
    this.setCreatedDate(userSessionId, Instant.now().minus(Duration.ofDays(31)));

    HttpResponse<String> response = this.postLogin(USER_REDIRECT_URL, userSessionId);

    assertThat(response.statusCode()).isEqualTo(200);
    assertThat(readJson(response)).containsEntry("status", "OIDC_PROCESS_CREATED");
    assertThat(setCookie(response, CookieNames.USER_SESSION_ID)).isEmpty();
    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, userSessionId)).isFalse();
  }

  @Test
  @DisplayName("POST /login с нечитаемой сессией создаёт процесс OIDC, не трогая куку сессии")
  void login_unreadableSession_createsOidcProcess() throws Exception {
    this.redisClient.hset(RedisKeys.USER_SESSION_KEY, "user_session_id", UNREADABLE_USER_SESSION);

    HttpResponse<String> response = this.postLogin(USER_REDIRECT_URL, "user_session_id");

    assertThat(response.statusCode()).isEqualTo(200);
    assertThat(readJson(response)).containsEntry("status", "OIDC_PROCESS_CREATED");
    assertThat(setCookie(response, CookieNames.USER_SESSION_ID)).isEmpty();
    assertThat(oidcProcessSetCookie(response)).isPresent();
  }

  // endregion
  // region GET /callback

  @Test
  @DisplayName("GET /callback с корректным кодом создаёт сессию и редиректит пользователя")
  void processCallback_validCodeAndCookie_createsSessionAndRedirects() throws Exception {
    StartedLogin startedLogin = this.startLogin();
    FakeOidcProvider.AuthorizationResponse authorization =
        OIDC_PROVIDER.authorize(startedLogin.authorizationUrl());

    HttpResponse<String> response =
        this.getCallback(
            "state=" + authorization.state() + "&code=" + authorization.code(),
            startedLogin.oidcProcessCookie());

    assertThat(response.statusCode()).isEqualTo(200);
    assertThat(response.body())
        .contains(
            "<meta http-equiv=\"refresh\" content=\"0; url=https://app.test/after-login?a=1&amp;b=2\"");
    String sessionCookie = setCookie(response, CookieNames.USER_SESSION_ID).orElseThrow();
    assertThat(sessionCookie)
        .contains("Path=/api", "Max-Age=604800", "Secure", "HttpOnly", "SameSite=Strict");
    assertThat(oidcProcessSetCookie(response))
        .hasValueSatisfying(
            (String cookie) ->
                assertThat(cookie).contains("Path=/api/v1/oidc/callback", "Max-Age=0"));
    String userSessionId = cookieValue(sessionCookie);
    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, userSessionId)).isTrue();
    assertThat(
            this.redisClient.hget(
                RedisKeys.OIDC_SESSION_USER_SESSION_KEY, OIDC_PROVIDER.getLastIssuedTokens().sid()))
        .isEqualTo(userSessionId);
    assertThat(this.redisClient.hexists(RedisKeys.OIDC_PROCESS_KEY, authorization.state()))
        .isFalse();
    assertThat(OIDC_PROVIDER.getTokenRequests("authorization_code"))
        .singleElement()
        .satisfies(
            (Map<String, String> request) ->
                assertThat(request)
                    .containsEntry("code", authorization.code())
                    .containsKey("code_verifier"));
  }

  @Test
  @DisplayName(
      "GET /callback без куки процесса отправляет пользователя на URL по умолчанию с unknown_login")
  void processCallback_noOidcProcessCookie_redirectsWithUnknownLogin() throws Exception {
    StartedLogin startedLogin = this.startLogin();
    FakeOidcProvider.AuthorizationResponse authorization =
        OIDC_PROVIDER.authorize(startedLogin.authorizationUrl());

    HttpResponse<String> response =
        this.getCallback("state=" + authorization.state() + "&code=" + authorization.code(), null);

    assertNoSessionCreated(response, DEFAULT_USER_REDIRECT_URL, "unknown_login");
    assertThat(OIDC_PROVIDER.getTokenRequests()).isEmpty();
  }

  @Test
  @DisplayName(
      "GET /callback с кукой чужого процесса (login CSRF) не создаёт сессию и сообщает unknown_login")
  void processCallback_foreignOidcProcessCookie_redirectsWithUnknownLogin() throws Exception {
    StartedLogin attackerLogin = this.startLogin();
    FakeOidcProvider.AuthorizationResponse attackerAuthorization =
        OIDC_PROVIDER.authorize(attackerLogin.authorizationUrl());
    StartedLogin victimLogin = this.startLogin();

    HttpResponse<String> response =
        this.getCallback(
            "state=" + attackerAuthorization.state() + "&code=" + attackerAuthorization.code(),
            victimLogin.oidcProcessCookie());

    assertNoSessionCreated(response, DEFAULT_USER_REDIRECT_URL, "unknown_login");
    assertThat(OIDC_PROVIDER.getTokenRequests()).isEmpty();
  }

  @Test
  @DisplayName("GET /callback с неизвестным state отправляет пользователя на URL по умолчанию")
  void processCallback_unknownState_redirectsWithUnknownLogin() throws Exception {
    StartedLogin startedLogin = this.startLogin();
    FakeOidcProvider.AuthorizationResponse authorization =
        OIDC_PROVIDER.authorize(startedLogin.authorizationUrl());

    HttpResponse<String> response =
        this.getCallback(
            "state=unknown_state&code=" + authorization.code(), startedLogin.oidcProcessCookie());

    assertNoSessionCreated(response, DEFAULT_USER_REDIRECT_URL, "unknown_login");
  }

  @Test
  @DisplayName("GET /callback с отказом пользователя удаляет процесс OIDC и сообщает access_denied")
  void processCallback_providerError_deletesOidcProcess() throws Exception {
    StartedLogin startedLogin = this.startLogin();
    String state = queryParams(startedLogin.authorizationUrl()).get("state");

    HttpResponse<String> response =
        this.getCallback(
            "state=" + state + "&error=access_denied", startedLogin.oidcProcessCookie());

    assertNoSessionCreated(response, USER_REDIRECT_URL, "access_denied");
    assertThat(this.redisClient.hexists(RedisKeys.OIDC_PROCESS_KEY, state)).isFalse();
  }

  @Test
  @DisplayName(
      "GET /callback с другой ошибкой от провайдера отправляет пользователя с provider_error")
  void processCallback_otherProviderError_redirectsWithProviderError() throws Exception {
    StartedLogin startedLogin = this.startLogin();
    String state = queryParams(startedLogin.authorizationUrl()).get("state");

    HttpResponse<String> response =
        this.getCallback(
            "state=" + state + "&error=temporarily_unavailable", startedLogin.oidcProcessCookie());

    assertNoSessionCreated(response, USER_REDIRECT_URL, "provider_error");
    assertThat(this.redisClient.hexists(RedisKeys.OIDC_PROCESS_KEY, state)).isFalse();
  }

  @Test
  @DisplayName("GET /callback для двух входов в одном браузере создаёт обе сессии")
  void processCallback_twoLoginsInSameBrowser_createsBothSessions() throws Exception {
    StartedLogin firstLogin = this.startLogin();
    StartedLogin secondLogin = this.startLogin();
    assertThat(cookieName(firstLogin.oidcProcessCookie()))
        .isNotEqualTo(cookieName(secondLogin.oidcProcessCookie()));
    FakeOidcProvider.AuthorizationResponse firstAuthorization =
        OIDC_PROVIDER.authorize(firstLogin.authorizationUrl());
    FakeOidcProvider.AuthorizationResponse secondAuthorization =
        OIDC_PROVIDER.authorize(secondLogin.authorizationUrl());

    // Браузер отправляет на колбек куки обоих процессов
    HttpResponse<String> firstResponse =
        this.getCallback(
            "state=" + firstAuthorization.state() + "&code=" + firstAuthorization.code(),
            firstLogin.oidcProcessCookie() + "; " + secondLogin.oidcProcessCookie());
    HttpResponse<String> secondResponse =
        this.getCallback(
            "state=" + secondAuthorization.state() + "&code=" + secondAuthorization.code(),
            secondLogin.oidcProcessCookie());

    assertThat(firstResponse.statusCode()).isEqualTo(200);
    assertThat(setCookie(firstResponse, CookieNames.USER_SESSION_ID)).isPresent();
    assertThat(firstResponse.headers().allValues("Set-Cookie"))
        .filteredOn((String cookie) -> cookie.startsWith(CookieNames.OIDC_PROCESS_ID_PREFIX))
        .singleElement()
        .satisfies(
            (String cookie) ->
                assertThat(cookie)
                    .startsWith(cookieName(firstLogin.oidcProcessCookie()) + "=")
                    .contains("Max-Age=0"));
    assertThat(secondResponse.statusCode()).isEqualTo(200);
    assertThat(setCookie(secondResponse, CookieNames.USER_SESSION_ID)).isPresent();
    assertThat(this.redisClient.hlen(RedisKeys.USER_SESSION_KEY)).isEqualTo(2);
  }

  @Test
  @DisplayName("GET /callback с ошибкой не удаляет куку другого входа в том же браузере")
  void processCallback_failedLoginInOtherTab_keepsOtherOidcProcessCookie() throws Exception {
    StartedLogin failedLogin = this.startLogin();
    StartedLogin otherLogin = this.startLogin();
    String failedState = queryParams(failedLogin.authorizationUrl()).get("state");
    FakeOidcProvider.AuthorizationResponse otherAuthorization =
        OIDC_PROVIDER.authorize(otherLogin.authorizationUrl());

    HttpResponse<String> failedResponse =
        this.getCallback(
            "state=" + failedState + "&error=access_denied",
            failedLogin.oidcProcessCookie() + "; " + otherLogin.oidcProcessCookie());

    assertNoSessionCreated(failedResponse, USER_REDIRECT_URL, "access_denied");
    assertThat(failedResponse.headers().allValues("Set-Cookie"))
        .noneMatch(
            (String cookie) -> cookie.startsWith(cookieName(otherLogin.oidcProcessCookie()) + "="));

    // Вход в другой вкладке завершается со своей кукой
    HttpResponse<String> otherResponse =
        this.getCallback(
            "state=" + otherAuthorization.state() + "&code=" + otherAuthorization.code(),
            otherLogin.oidcProcessCookie());

    assertThat(otherResponse.statusCode()).isEqualTo(200);
    assertThat(setCookie(otherResponse, CookieNames.USER_SESSION_ID)).isPresent();
  }

  @Test
  @DisplayName("GET /callback заменяет параметр loginError, уже бывший в URL для редиректа")
  void processCallback_redirectUrlWithLoginError_replacesLoginError() throws Exception {
    HttpResponse<String> loginResponse =
        this.postLogin("https://app.test/page?loginError=login_failed#section", null);
    String oidcProcessCookie = cookiePair(oidcProcessSetCookie(loginResponse).orElseThrow());
    String state =
        queryParams((String) readJson(loginResponse).get("redirectUrlToOidcProvider")).get("state");

    HttpResponse<String> response =
        this.getCallback("state=" + state + "&error=access_denied", oidcProcessCookie);

    assertThat(response.body())
        .contains(
            "<meta http-equiv=\"refresh\" content=\"0; "
                + "url=https://app.test/page?loginError=access_denied#section\"");
  }

  @Test
  @DisplayName("GET /callback с ошибкой от провайдера без куки процесса не удаляет процесс OIDC")
  void processCallback_providerErrorWithoutOidcProcessCookie_keepsOidcProcess() throws Exception {
    StartedLogin startedLogin = this.startLogin();
    String state = queryParams(startedLogin.authorizationUrl()).get("state");

    HttpResponse<String> response =
        this.getCallback("state=" + state + "&error=access_denied", null);

    assertNoSessionCreated(response, DEFAULT_USER_REDIRECT_URL, "unknown_login");
    assertThat(this.redisClient.hexists(RedisKeys.OIDC_PROCESS_KEY, state)).isTrue();
  }

  @Test
  @DisplayName("GET /callback с ошибкой от провайдера и кукой чужого процесса не удаляет процесс")
  void processCallback_providerErrorWithForeignOidcProcessCookie_keepsOidcProcess()
      throws Exception {
    StartedLogin victimLogin = this.startLogin();
    String victimState = queryParams(victimLogin.authorizationUrl()).get("state");
    StartedLogin attackerLogin = this.startLogin();

    HttpResponse<String> response =
        this.getCallback(
            "state=" + victimState + "&error=access_denied", attackerLogin.oidcProcessCookie());

    assertNoSessionCreated(response, DEFAULT_USER_REDIRECT_URL, "unknown_login");
    assertThat(this.redisClient.hexists(RedisKeys.OIDC_PROCESS_KEY, victimState)).isTrue();
  }

  @Test
  @DisplayName(
      "GET /callback без state отправляет пользователя на URL по умолчанию с unknown_login")
  void processCallback_noState_redirectsWithUnknownLogin() throws Exception {
    StartedLogin startedLogin = this.startLogin();
    String state = queryParams(startedLogin.authorizationUrl()).get("state");

    HttpResponse<String> response =
        this.getCallback("code=some_code", startedLogin.oidcProcessCookie());

    assertThat(response.statusCode()).isEqualTo(200);
    assertThat(response.body())
        .contains(
            "<meta http-equiv=\"refresh\" content=\"0; url=https://app.test/?loginError=unknown_login\"");
    assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
    assertThat(this.redisClient.hexists(RedisKeys.OIDC_PROCESS_KEY, state)).isTrue();
    assertThat(OIDC_PROVIDER.getTokenRequests()).isEmpty();
  }

  @Test
  @DisplayName("GET /callback при недоступном redis отправляет на URL по умолчанию с server_error")
  void processCallback_oidcProcessReadFails_redirectsWithServerError() throws Exception {
    StartedLogin startedLogin = this.startLogin();
    FakeOidcProvider.AuthorizationResponse authorization =
        OIDC_PROVIDER.authorize(startedLogin.authorizationUrl());
    HttpResponse<String> response;
    this.setRedisCommandAllowed("hget", false);

    try {
      response =
          this.getCallback(
              "state=" + authorization.state() + "&code=" + authorization.code(),
              startedLogin.oidcProcessCookie());
    } finally {
      this.setRedisCommandAllowed("hget", true);
    }

    assertNoSessionCreated(response, DEFAULT_USER_REDIRECT_URL, "server_error");
    assertThat(OIDC_PROVIDER.getTokenRequests()).isEmpty();
  }

  @Test
  @DisplayName("GET /callback без кода и ошибки удаляет процесс OIDC и сообщает provider_error")
  void processCallback_neitherCodeNorError_redirectsWithProviderError() throws Exception {
    StartedLogin startedLogin = this.startLogin();
    String state = queryParams(startedLogin.authorizationUrl()).get("state");

    HttpResponse<String> response =
        this.getCallback("state=" + state, startedLogin.oidcProcessCookie());

    assertNoSessionCreated(response, USER_REDIRECT_URL, "provider_error");
    assertThat(this.redisClient.hexists(RedisKeys.OIDC_PROCESS_KEY, state)).isFalse();
  }

  @Test
  @DisplayName("GET /callback с кодом и ошибкой одновременно обрабатывает ошибку, не обменивая код")
  void processCallback_bothCodeAndError_handlesError() throws Exception {
    StartedLogin startedLogin = this.startLogin();
    FakeOidcProvider.AuthorizationResponse authorization =
        OIDC_PROVIDER.authorize(startedLogin.authorizationUrl());

    HttpResponse<String> response =
        this.getCallback(
            "state="
                + authorization.state()
                + "&code="
                + authorization.code()
                + "&error=access_denied",
            startedLogin.oidcProcessCookie());

    assertNoSessionCreated(response, USER_REDIRECT_URL, "access_denied");
    assertThat(OIDC_PROVIDER.getTokenRequests()).isEmpty();
  }

  @Test
  @DisplayName("GET /callback при отказе провайдера обменять код сообщает login_failed")
  void processCallback_tokenEndpointRejectsCode_redirectsWithLoginFailed() throws Exception {
    StartedLogin startedLogin = this.startLogin();
    FakeOidcProvider.AuthorizationResponse authorization =
        OIDC_PROVIDER.authorize(startedLogin.authorizationUrl());
    OIDC_PROVIDER.setTokenEndpointStatus(400);

    HttpResponse<String> response =
        this.getCallback(
            "state=" + authorization.state() + "&code=" + authorization.code(),
            startedLogin.oidcProcessCookie());

    assertNoSessionCreated(response, USER_REDIRECT_URL, "login_failed");
    assertThat(this.redisClient.hexists(RedisKeys.OIDC_PROCESS_KEY, authorization.state()))
        .isFalse();
  }

  @Test
  @DisplayName(
      "GET /callback при ошибке сервера провайдера сообщает server_error и удаляет процесс")
  void processCallback_tokenEndpointServerError_redirectsWithServerError() throws Exception {
    StartedLogin startedLogin = this.startLogin();
    FakeOidcProvider.AuthorizationResponse authorization =
        OIDC_PROVIDER.authorize(startedLogin.authorizationUrl());
    OIDC_PROVIDER.setTokenEndpointStatus(503);

    HttpResponse<String> response =
        this.getCallback(
            "state=" + authorization.state() + "&code=" + authorization.code(),
            startedLogin.oidcProcessCookie());

    assertNoSessionCreated(response, USER_REDIRECT_URL, "server_error");
    assertThat(this.redisClient.hexists(RedisKeys.OIDC_PROCESS_KEY, authorization.state()))
        .isFalse();
  }

  @ParameterizedTest
  @ValueSource(strings = {"nonce", "iss", "aud"})
  @DisplayName("GET /callback с некорректным клеймом ID токена не создаёт сессию")
  void processCallback_idTokenWithIncorrectClaim_redirectsWithLoginFailed(String claim)
      throws Exception {
    StartedLogin startedLogin = this.startLogin();
    FakeOidcProvider.AuthorizationResponse authorization =
        OIDC_PROVIDER.authorize(startedLogin.authorizationUrl());
    OIDC_PROVIDER.setIdTokenCustomizer(claims -> claims.claim(claim, "incorrect_value"));

    HttpResponse<String> response =
        this.getCallback(
            "state=" + authorization.state() + "&code=" + authorization.code(),
            startedLogin.oidcProcessCookie());

    assertNoSessionCreated(response, USER_REDIRECT_URL, "login_failed");
  }

  @ParameterizedTest
  @ValueSource(strings = {"nonce", "sid"})
  @DisplayName("GET /callback с ID токеном без клейма не создаёт сессию")
  void processCallback_idTokenWithoutClaim_redirectsWithLoginFailed(String claim) throws Exception {
    StartedLogin startedLogin = this.startLogin();
    FakeOidcProvider.AuthorizationResponse authorization =
        OIDC_PROVIDER.authorize(startedLogin.authorizationUrl());
    OIDC_PROVIDER.setIdTokenCustomizer(claims -> claims.claim(claim, null));

    HttpResponse<String> response =
        this.getCallback(
            "state=" + authorization.state() + "&code=" + authorization.code(),
            startedLogin.oidcProcessCookie());

    assertNoSessionCreated(response, USER_REDIRECT_URL, "login_failed");
    assertThat(this.redisClient.hexists(RedisKeys.OIDC_PROCESS_KEY, authorization.state()))
        .isFalse();
    assertThat(this.redisClient.hlen(RedisKeys.OIDC_SESSION_USER_SESSION_KEY)).isZero();
  }

  @ParameterizedTest
  @ValueSource(strings = {"nonce", "sid"})
  @DisplayName("GET /callback с нетекстовым клеймом ID токена не создаёт сессию")
  void processCallback_idTokenWithNonStringClaim_redirectsWithLoginFailed(String claim)
      throws Exception {
    StartedLogin startedLogin = this.startLogin();
    FakeOidcProvider.AuthorizationResponse authorization =
        OIDC_PROVIDER.authorize(startedLogin.authorizationUrl());
    OIDC_PROVIDER.setIdTokenCustomizer(claims -> claims.claim(claim, 42));

    HttpResponse<String> response =
        this.getCallback(
            "state=" + authorization.state() + "&code=" + authorization.code(),
            startedLogin.oidcProcessCookie());

    assertNoSessionCreated(response, USER_REDIRECT_URL, "login_failed");
    assertThat(this.redisClient.hexists(RedisKeys.OIDC_PROCESS_KEY, authorization.state()))
        .isFalse();
    assertThat(this.redisClient.hlen(RedisKeys.OIDC_SESSION_USER_SESSION_KEY)).isZero();
  }

  @Test
  @DisplayName("GET /callback с некорректным ID токеном отзывает выданные провайдером токены")
  void processCallback_invalidIdToken_revokesIssuedTokens() throws Exception {
    StartedLogin startedLogin = this.startLogin();
    FakeOidcProvider.AuthorizationResponse authorization =
        OIDC_PROVIDER.authorize(startedLogin.authorizationUrl());
    OIDC_PROVIDER.setIdTokenCustomizer(claims -> claims.claim("nonce", "incorrect_value"));

    HttpResponse<String> response =
        this.getCallback(
            "state=" + authorization.state() + "&code=" + authorization.code(),
            startedLogin.oidcProcessCookie());

    assertNoSessionCreated(response, USER_REDIRECT_URL, "login_failed");
    assertTokensRevoked(OIDC_PROVIDER.getLastIssuedTokens());
  }

  @Test
  @DisplayName(
      "GET /callback при ошибке записи сессии в redis сообщает server_error и отзывает токены")
  void processCallback_userSessionWriteFails_redirectsWithServerErrorAndRevokesTokens()
      throws Exception {
    StartedLogin startedLogin = this.startLogin();
    FakeOidcProvider.AuthorizationResponse authorization =
        OIDC_PROVIDER.authorize(startedLogin.authorizationUrl());
    HttpResponse<String> response;
    this.setRedisCommandAllowed("hsetex", false);

    try {
      response =
          this.getCallback(
              "state=" + authorization.state() + "&code=" + authorization.code(),
              startedLogin.oidcProcessCookie());
    } finally {
      this.setRedisCommandAllowed("hsetex", true);
    }

    assertNoSessionCreated(response, USER_REDIRECT_URL, "server_error");
    assertTokensRevoked(OIDC_PROVIDER.getLastIssuedTokens());
  }

  @Test
  @DisplayName(
      "GET /callback в той же сессии провайдера перепривязывает её и закрывает прежнюю сессию")
  void processCallback_sameOidcSession_replacesPreviousSession() throws Exception {
    String previousUserSessionId = this.logIn(OIDC_SESSION_ID);

    String userSessionId = this.logIn(OIDC_SESSION_ID);

    assertThat(this.redisClient.hget(RedisKeys.OIDC_SESSION_USER_SESSION_KEY, OIDC_SESSION_ID))
        .isEqualTo(userSessionId);
    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, previousUserSessionId))
        .isFalse();
    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, userSessionId)).isTrue();
    assertThat(OIDC_PROVIDER.getRevokeRequests()).isEmpty();
    assertThat(this.getSession(previousUserSessionId).statusCode()).isEqualTo(404);
    assertThat(this.getSession(userSessionId).statusCode()).isEqualTo(200);
  }

  @Test
  @DisplayName(
      "Незакрытая заменённая сессия закрывается при обновлении, не трогая куку и новую сессию")
  void processCallback_replacedSessionLockHeld_replacedSessionClosesOnRefresh() throws Exception {
    OIDC_PROVIDER.setTokenTtl(EXPIRING_TOKEN_TTL);
    String previousUserSessionId = this.logIn(OIDC_SESSION_ID);
    OIDC_PROVIDER.setTokenTtl(TOKEN_TTL);
    String previousUserSessionLockKey =
        RedisKeys.USER_SESSION_LOCK_KEY_PREFIX + previousUserSessionId;
    // Чужой лок дольше таймаута (3s): колбек не сможет закрыть заменённую сессию
    this.redisClient.set(previousUserSessionLockKey, "other_lock_owner");
    String userSessionId = this.logIn(OIDC_SESSION_ID);
    this.redisClient.del(previousUserSessionLockKey);
    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, previousUserSessionId))
        .isTrue();

    HttpResponse<String> sessionResponse = this.getSession(previousUserSessionId);

    assertThat(sessionResponse.statusCode()).isEqualTo(404);
    assertThat(sessionResponse.headers().allValues("Set-Cookie")).isEmpty();
    assertThat(OIDC_PROVIDER.getTokenRequests("refresh_token")).isEmpty();
    assertThat(OIDC_PROVIDER.getRevokeRequests()).isEmpty();
    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, previousUserSessionId))
        .isFalse();
    assertThat(this.redisClient.hget(RedisKeys.OIDC_SESSION_USER_SESSION_KEY, OIDC_SESSION_ID))
        .isEqualTo(userSessionId);
    assertThat(this.getSession(userSessionId).statusCode()).isEqualTo(200);
  }

  @Test
  @DisplayName("GET /callback в той же сессии провайдера удаляет нечитаемую прежнюю сессию")
  void processCallback_sameOidcSessionUnreadablePreviousSession_deletesPreviousSession()
      throws Exception {
    String previousUserSessionId = this.logIn(OIDC_SESSION_ID);
    this.redisClient.hset(
        RedisKeys.USER_SESSION_KEY, previousUserSessionId, UNREADABLE_USER_SESSION);

    String userSessionId = this.logIn(OIDC_SESSION_ID);

    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, previousUserSessionId))
        .isFalse();
    assertThat(this.redisClient.hget(RedisKeys.OIDC_SESSION_USER_SESSION_KEY, OIDC_SESSION_ID))
        .isEqualTo(userSessionId);
    assertThat(this.getSession(userSessionId).statusCode()).isEqualTo(200);
  }

  @Test
  @DisplayName("GET /callback при параллельных повторах обменивает код один раз")
  void processCallback_concurrentDuplicateCallbacks_exchangesCodeOnce() throws Exception {
    StartedLogin startedLogin = this.startLogin();
    FakeOidcProvider.AuthorizationResponse authorization =
        OIDC_PROVIDER.authorize(startedLogin.authorizationUrl());
    // Задержка обмена кода: второй колбек приходит, пока первый ещё ждёт токены
    OIDC_PROVIDER.setTokenResponseDelay(Duration.ofMillis(500));
    HttpRequest callbackRequest =
        this.request(
                "/api/v1/oidc/callback?state="
                    + authorization.state()
                    + "&code="
                    + authorization.code(),
                startedLogin.oidcProcessCookie(),
                false)
            .GET()
            .build();

    List<HttpResponse<String>> responses =
        Stream.of(
                this.httpClient.sendAsync(callbackRequest, HttpResponse.BodyHandlers.ofString()),
                this.httpClient.sendAsync(callbackRequest, HttpResponse.BodyHandlers.ofString()))
            .map(CompletableFuture::join)
            .toList();

    assertThat(OIDC_PROVIDER.getTokenRequests("authorization_code")).hasSize(1);
    assertThat(responses)
        .extracting((HttpResponse<String> response) -> response.statusCode())
        .containsOnly(200);
    assertThat(responses)
        .filteredOn(
            (HttpResponse<String> response) ->
                setCookie(response, CookieNames.USER_SESSION_ID).isPresent())
        .singleElement()
        .satisfies(
            (HttpResponse<String> response) ->
                assertThat(response.body())
                    .contains("url=" + USER_REDIRECT_URL.replace("&", "&amp;")));
    assertThat(responses)
        .filteredOn(
            (HttpResponse<String> response) ->
                setCookie(response, CookieNames.USER_SESSION_ID).isEmpty())
        .singleElement()
        .satisfies(
            (HttpResponse<String> response) ->
                assertThat(response.body())
                    .contains("url=" + DEFAULT_USER_REDIRECT_URL + "?loginError=unknown_login"));
    assertThat(this.redisClient.hlen(RedisKeys.USER_SESSION_KEY)).isEqualTo(1);
    assertThat(this.redisClient.hexists(RedisKeys.OIDC_PROCESS_KEY, authorization.state()))
        .isFalse();
    assertThat(OIDC_PROVIDER.getRevokeRequests()).isEmpty();
  }

  // endregion
  // region GET /session

  @Test
  @DisplayName("GET /session без куки возвращает 404 без установки кук")
  void getSession_noCookie_returns404() throws Exception {
    HttpResponse<String> response = this.getSession(null);

    assertThat(response.statusCode()).isEqualTo(404);
    assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
  }

  @Test
  @DisplayName("GET /session с неизвестной сессией возвращает 404, не трогая куку сессии")
  void getSession_unknownSession_returns404WithoutTouchingCookie() throws Exception {
    HttpResponse<String> response = this.getSession("unknown_session_id");

    assertThat(response.statusCode()).isEqualTo(404);
    assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
  }

  @Test
  @DisplayName("GET /session со свежей сессией возвращает дату обновления без обновления токенов")
  void getSession_freshSession_returnsNextRefreshDate() throws Exception {
    String userSessionId = this.logIn();
    OIDC_PROVIDER.reset();

    HttpResponse<String> response = this.getSession(userSessionId);

    assertThat(response.statusCode()).isEqualTo(200);
    Instant nextRefreshSessionDate =
        Instant.parse((String) readJson(response).get("nextRefreshSessionDate"));
    assertThat(nextRefreshSessionDate)
        .isBetween(
            Instant.now().plus(Duration.ofMinutes(4)), Instant.now().plus(Duration.ofMinutes(5)));
    assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
    assertThat(OIDC_PROVIDER.getTokenRequests()).isEmpty();
  }

  @Test
  @ExtendWith(OutputCaptureExtension.class)
  @DisplayName("GET /session с истекающей сессией обновляет токены и переотправляет куку")
  void getSession_expiringSession_refreshesTokens(CapturedOutput output) throws Exception {
    OIDC_PROVIDER.setTokenTtl(EXPIRING_TOKEN_TTL);
    String userSessionId = this.logIn();
    String refreshToken = OIDC_PROVIDER.getLastIssuedTokens().refreshToken();
    OIDC_PROVIDER.setTokenTtl(TOKEN_TTL);

    HttpResponse<String> response = this.getSession(userSessionId);

    assertThat(response.statusCode()).isEqualTo(200);
    assertThat(Instant.parse((String) readJson(response).get("nextRefreshSessionDate")))
        .isAfter(Instant.now().plus(Duration.ofMinutes(4)));
    assertThat(setCookie(response, CookieNames.USER_SESSION_ID))
        .hasValueSatisfying(
            (String cookie) ->
                assertThat(cookie).contains(userSessionId, "Max-Age=604800", "SameSite=Strict"));
    assertThat(OIDC_PROVIDER.getTokenRequests("refresh_token"))
        .singleElement()
        .satisfies(
            (Map<String, String> request) ->
                assertThat(request).containsEntry("refresh_token", refreshToken));
    assertThat(this.redisClient.hget(RedisKeys.USER_SESSION_KEY, userSessionId))
        .contains(OIDC_PROVIDER.getLastIssuedTokens().refreshToken());
    assertThat(output).doesNotContain(REFRESH_ON_EVERY_REQUEST_WARNING);
  }

  @Test
  @DisplayName("GET /session с пропавшей связкой OIDC сессии закрывает сессию, не трогая куку")
  void getSession_oidcSessionBindingMissing_closesSessionWithoutDeletingCookie() throws Exception {
    OIDC_PROVIDER.setTokenTtl(EXPIRING_TOKEN_TTL);
    String userSessionId = this.logIn();
    String sid = OIDC_PROVIDER.getLastIssuedTokens().sid();
    // Связку удалила заменившая сессия той же OIDC сессии при выходе
    this.redisClient.hdel(RedisKeys.OIDC_SESSION_USER_SESSION_KEY, sid);

    HttpResponse<String> response = this.getSession(userSessionId);

    assertThat(response.statusCode()).isEqualTo(404);
    assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
    assertThat(OIDC_PROVIDER.getTokenRequests("refresh_token")).isEmpty();
    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, userSessionId)).isFalse();
    assertThat(this.redisClient.hexists(RedisKeys.OIDC_SESSION_USER_SESSION_KEY, sid)).isFalse();
  }

  @Test
  @DisplayName("GET /session закрывает сессию, которую заменили во время обновления её токенов")
  void getSession_replacedDuringRefresh_closesSessionWithoutDeletingCookie() throws Exception {
    OIDC_PROVIDER.setTokenTtl(EXPIRING_TOKEN_TTL);
    String userSessionId = this.logIn();
    String sid = OIDC_PROVIDER.getLastIssuedTokens().sid();
    OIDC_PROVIDER.setTokenTtl(TOKEN_TTL);
    OIDC_PROVIDER.setTokenResponseDelay(Duration.ofSeconds(1));
    CompletableFuture<HttpResponse<String>> sessionResponse =
        this.httpClient.sendAsync(
            this.sessionRequest(userSessionId), HttpResponse.BodyHandlers.ofString());
    awaitRefreshRequest();
    // Колбек новой сессии той же OIDC сессии перепривязал связку
    this.redisClient.hset(RedisKeys.OIDC_SESSION_USER_SESSION_KEY, sid, "newer_user_session_id");

    HttpResponse<String> response = sessionResponse.join();

    assertThat(response.statusCode()).isEqualTo(404);
    assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
    assertThat(OIDC_PROVIDER.getRevokeRequests()).isEmpty();
    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, userSessionId)).isFalse();
    assertThat(this.redisClient.hget(RedisKeys.OIDC_SESSION_USER_SESSION_KEY, sid))
        .isEqualTo("newer_user_session_id");
  }

  @Test
  @ExtendWith(OutputCaptureExtension.class)
  @DisplayName(
      "GET /session предупреждает в логе, если новые токены истекают в пределах резерва на "
          + "обновление")
  void getSession_refreshedTokensExpireWithinReservedTime_logsWarning(CapturedOutput output)
      throws Exception {
    OIDC_PROVIDER.setTokenTtl(EXPIRING_TOKEN_TTL);
    String userSessionId = this.logIn();

    HttpResponse<String> response = this.getSession(userSessionId);

    assertThat(response.statusCode()).isEqualTo(200);
    assertThat(OIDC_PROVIDER.getTokenRequests("refresh_token")).hasSize(1);
    assertThat(output).contains(REFRESH_ON_EVERY_REQUEST_WARNING);
  }

  @Test
  @DisplayName("GET /session при отказе провайдера обновить токены закрывает сессию")
  void getSession_refreshRejected_closesSession() throws Exception {
    OIDC_PROVIDER.setTokenTtl(EXPIRING_TOKEN_TTL);
    String userSessionId = this.logIn();
    String sid = OIDC_PROVIDER.getLastIssuedTokens().sid();
    OIDC_PROVIDER.setTokenEndpointStatus(400);

    HttpResponse<String> response = this.getSession(userSessionId);

    assertSessionClosed(response, userSessionId, sid);
  }

  @ParameterizedTest
  @ValueSource(strings = {"sub", "sid", "nonce"})
  @DisplayName("GET /session закрывает сессию, если клейм нового ID токена не совпадает с исходным")
  void getSession_refreshedIdTokenWithOtherClaim_closesSession(String claim) throws Exception {
    OIDC_PROVIDER.setTokenTtl(EXPIRING_TOKEN_TTL);
    String userSessionId = this.logIn();
    String sid = OIDC_PROVIDER.getLastIssuedTokens().sid();
    OIDC_PROVIDER.setIdTokenCustomizer(claims -> claims.claim(claim, "other_value"));

    HttpResponse<String> response = this.getSession(userSessionId);

    assertSessionClosed(response, userSessionId, sid);
  }

  @Test
  @DisplayName("GET /session принимает новый ID токен без клейма nonce")
  void getSession_refreshedIdTokenWithoutNonce_keepsSession() throws Exception {
    OIDC_PROVIDER.setTokenTtl(EXPIRING_TOKEN_TTL);
    String userSessionId = this.logIn();
    OIDC_PROVIDER.setIdTokenCustomizer(claims -> claims.claim("nonce", null));

    HttpResponse<String> response = this.getSession(userSessionId);

    assertThat(response.statusCode()).isEqualTo(200);
    assertThat(setCookie(response, CookieNames.USER_SESSION_ID)).isPresent();
  }

  @Test
  @DisplayName("GET /session при ошибке сервера провайдера возвращает 500 и сохраняет сессию")
  void getSession_refreshServerError_returns500AndKeepsSession() throws Exception {
    OIDC_PROVIDER.setTokenTtl(EXPIRING_TOKEN_TTL);
    String userSessionId = this.logIn();
    OIDC_PROVIDER.setTokenEndpointStatus(503);

    HttpResponse<String> response = this.getSession(userSessionId);

    assertThat(response.statusCode()).isEqualTo(500);
    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, userSessionId)).isTrue();
    assertThat(this.redisClient.exists(RedisKeys.USER_SESSION_LOCK_KEY_PREFIX + userSessionId))
        .isFalse();
  }

  @Test
  @DisplayName("GET /session с некорректным новым ID токеном отзывает выданные провайдером токены")
  void getSession_refreshedIdTokenInvalid_revokesIssuedTokens() throws Exception {
    OIDC_PROVIDER.setTokenTtl(EXPIRING_TOKEN_TTL);
    String userSessionId = this.logIn();
    String sid = OIDC_PROVIDER.getLastIssuedTokens().sid();
    OIDC_PROVIDER.setIdTokenCustomizer(claims -> claims.claim("sub", "other_value"));

    HttpResponse<String> response = this.getSession(userSessionId);

    assertSessionClosed(response, userSessionId, sid);
    assertTokensRevoked(OIDC_PROVIDER.getLastIssuedTokens());
  }

  @Test
  @DisplayName(
      "GET /session при ошибке записи обновлённой сессии в redis возвращает 500 и отзывает новые"
          + " токены")
  void getSession_refreshedSessionWriteFails_returns500AndRevokesNewTokens() throws Exception {
    OIDC_PROVIDER.setTokenTtl(EXPIRING_TOKEN_TTL);
    String userSessionId = this.logIn();
    String initialRefreshToken = OIDC_PROVIDER.getLastIssuedTokens().refreshToken();
    HttpResponse<String> response;
    this.setRedisCommandAllowed("hsetex", false);

    try {
      response = this.getSession(userSessionId);
    } finally {
      this.setRedisCommandAllowed("hsetex", true);
    }

    assertThat(response.statusCode()).isEqualTo(500);
    FakeOidcProvider.IssuedTokens refreshedTokens = OIDC_PROVIDER.getLastIssuedTokens();
    assertThat(refreshedTokens.refreshToken()).isNotEqualTo(initialRefreshToken);
    assertTokensRevoked(refreshedTokens);
    assertThat(this.redisClient.exists(RedisKeys.USER_SESSION_LOCK_KEY_PREFIX + userSessionId))
        .isFalse();
  }

  @Test
  @DisplayName("GET /session при параллельных запросах обновляет токены один раз")
  void getSession_concurrentRequests_refreshesTokensOnce() throws Exception {
    OIDC_PROVIDER.setTokenTtl(EXPIRING_TOKEN_TTL);
    String userSessionId = this.logIn();
    OIDC_PROVIDER.setTokenTtl(TOKEN_TTL);
    OIDC_PROVIDER.setTokenResponseDelay(Duration.ofMillis(500));

    List<CompletableFuture<HttpResponse<String>>> responses =
        IntStream.range(0, 5)
            .mapToObj(
                (int i) ->
                    this.httpClient.sendAsync(
                        this.sessionRequest(userSessionId), HttpResponse.BodyHandlers.ofString()))
            .toList();

    assertThat(responses)
        .allSatisfy(
            (CompletableFuture<HttpResponse<String>> response) ->
                assertThat(response.join().statusCode()).isEqualTo(200));
    assertThat(OIDC_PROVIDER.getTokenRequests("refresh_token")).hasSize(1);
    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, userSessionId)).isTrue();
  }

  @Test
  @DisplayName("GET /session при чужом локе дольше таймаута возвращает 503 с Retry-After")
  void getSession_refreshLockHeldByOther_returns503WithRetryAfter() throws Exception {
    OIDC_PROVIDER.setTokenTtl(EXPIRING_TOKEN_TTL);
    String userSessionId = this.logIn();
    this.redisClient.set(
        RedisKeys.USER_SESSION_LOCK_KEY_PREFIX + userSessionId, "other_lock_owner");

    HttpResponse<String> response = this.getSession(userSessionId);

    assertThat(response.statusCode()).isEqualTo(503);
    assertThat(response.headers().firstValue("Retry-After")).hasValue("1");
    assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
    assertThat(OIDC_PROVIDER.getTokenRequests("refresh_token")).isEmpty();
    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, userSessionId)).isTrue();
    assertThat(this.redisClient.get(RedisKeys.USER_SESSION_LOCK_KEY_PREFIX + userSessionId))
        .isEqualTo("other_lock_owner");
  }

  @Test
  @DisplayName("POST /login при чужом локе дольше таймаута возвращает 503, не создавая процесс")
  void login_refreshLockHeldByOther_returns503WithoutOidcProcess() throws Exception {
    OIDC_PROVIDER.setTokenTtl(EXPIRING_TOKEN_TTL);
    String userSessionId = this.logIn();
    this.redisClient.set(
        RedisKeys.USER_SESSION_LOCK_KEY_PREFIX + userSessionId, "other_lock_owner");

    HttpResponse<String> response = this.postLogin(USER_REDIRECT_URL, userSessionId);

    assertThat(response.statusCode()).isEqualTo(503);
    assertThat(response.headers().firstValue("Retry-After")).hasValue("1");
    assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
    assertThat(this.redisClient.hlen(RedisKeys.OIDC_PROCESS_KEY)).isZero();
    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, userSessionId)).isTrue();
  }

  @Test
  @DisplayName(
      "GET /session с сессией старше максимального времени жизни закрывает её и отзывает токены")
  void getSession_sessionPastMaxLifetime_closesSessionAndRevokesTokens() throws Exception {
    String userSessionId = this.logIn();
    FakeOidcProvider.IssuedTokens tokens = OIDC_PROVIDER.getLastIssuedTokens();
    this.setCreatedDate(
        userSessionId, Instant.now().minus(Duration.ofDays(30)).minus(Duration.ofMinutes(1)));

    HttpResponse<String> response = this.getSession(userSessionId);

    assertSessionClosed(response, userSessionId, tokens.sid());
    assertThat(OIDC_PROVIDER.getTokenRequests("refresh_token")).isEmpty();
    assertTokensRevoked(tokens);
  }

  @Test
  @DisplayName("GET /session с сессией моложе максимального времени жизни продолжает её")
  void getSession_sessionWithinMaxLifetime_continuesSession() throws Exception {
    String userSessionId = this.logIn();
    this.setCreatedDate(
        userSessionId, Instant.now().minus(Duration.ofDays(30)).plus(Duration.ofMinutes(1)));

    HttpResponse<String> response = this.getSession(userSessionId);

    assertThat(response.statusCode()).isEqualTo(200);
    assertThat(OIDC_PROVIDER.getRevokeRequests()).isEmpty();
  }

  @Test
  @DisplayName("GET /session при обновлении токенов сохраняет дату создания сессии")
  void getSession_refresh_keepsCreatedDate() throws Exception {
    OIDC_PROVIDER.setTokenTtl(EXPIRING_TOKEN_TTL);
    String userSessionId = this.logIn();
    Object createdDate = this.readUserSession(userSessionId).get("createdDate");
    assertThat(createdDate).isNotNull();

    HttpResponse<String> response = this.getSession(userSessionId);

    assertThat(response.statusCode()).isEqualTo(200);
    assertThat(OIDC_PROVIDER.getTokenRequests("refresh_token")).hasSize(1);
    assertThat(this.readUserSession(userSessionId)).containsEntry("createdDate", createdDate);
  }

  @Test
  @DisplayName(
      "GET /session с сессией старше максимального времени жизни при чужом локе возвращает 503")
  void getSession_sessionPastMaxLifetimeLockHeldByOther_returns503() throws Exception {
    String userSessionId = this.logIn();
    this.setCreatedDate(userSessionId, Instant.now().minus(Duration.ofDays(31)));
    this.redisClient.set(
        RedisKeys.USER_SESSION_LOCK_KEY_PREFIX + userSessionId, "other_lock_owner");

    HttpResponse<String> response = this.getSession(userSessionId);

    assertThat(response.statusCode()).isEqualTo(503);
    assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
  }

  @Test
  @DisplayName(
      "GET /session с заменённой сессией старше максимального времени жизни не отзывает токены")
  void getSession_replacedSessionPastMaxLifetime_closesSessionWithoutRevokingTokens()
      throws Exception {
    String previousUserSessionId = this.logIn(OIDC_SESSION_ID);
    String previousUserSessionLockKey =
        RedisKeys.USER_SESSION_LOCK_KEY_PREFIX + previousUserSessionId;
    // Чужой лок дольше таймаута (3s): колбек не сможет закрыть заменённую сессию
    this.redisClient.set(previousUserSessionLockKey, "other_lock_owner");
    String userSessionId = this.logIn(OIDC_SESSION_ID);
    this.redisClient.del(previousUserSessionLockKey);
    this.setCreatedDate(previousUserSessionId, Instant.now().minus(Duration.ofDays(31)));

    HttpResponse<String> response = this.getSession(previousUserSessionId);

    assertThat(response.statusCode()).isEqualTo(404);
    assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, previousUserSessionId))
        .isFalse();
    assertThat(OIDC_PROVIDER.getRevokeRequests()).isEmpty();
    assertThat(this.redisClient.hget(RedisKeys.OIDC_SESSION_USER_SESSION_KEY, OIDC_SESSION_ID))
        .isEqualTo(userSessionId);
    assertThat(this.getSession(userSessionId).statusCode()).isEqualTo(200);
  }

  @Test
  @DisplayName(
      "GET /session с сессией старше максимального времени жизни без связки отзывает токены")
  void getSession_sessionPastMaxLifetimeBindingMissing_revokesTokens() throws Exception {
    String userSessionId = this.logIn();
    FakeOidcProvider.IssuedTokens tokens = OIDC_PROVIDER.getLastIssuedTokens();
    this.redisClient.hdel(RedisKeys.OIDC_SESSION_USER_SESSION_KEY, tokens.sid());
    this.setCreatedDate(userSessionId, Instant.now().minus(Duration.ofDays(31)));

    HttpResponse<String> response = this.getSession(userSessionId);

    assertSessionClosed(response, userSessionId, tokens.sid());
    assertTokensRevoked(tokens);
  }

  @Test
  @ExtendWith(OutputCaptureExtension.class)
  @DisplayName("GET /session с нечитаемой сессией возвращает 404, не удаляя запись и не логируя её")
  void getSession_unreadableSession_returns404KeepingEntry(CapturedOutput output) throws Exception {
    this.redisClient.hset(RedisKeys.USER_SESSION_KEY, "user_session_id", UNREADABLE_USER_SESSION);

    HttpResponse<String> response = this.getSession("user_session_id");

    assertThat(response.statusCode()).isEqualTo(404);
    assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
    assertThat(this.redisClient.hget(RedisKeys.USER_SESSION_KEY, "user_session_id"))
        .isEqualTo(UNREADABLE_USER_SESSION);
    assertThat(output).contains("Failed to read user session").doesNotContain("secret_");
  }

  // endregion
  // region POST /logout

  @Test
  @DisplayName("POST /logout удаляет сессию, куку сессии и отзывает токены")
  void logout_activeSession_deletesSessionAndRevokesTokens() throws Exception {
    String userSessionId = this.logIn();
    FakeOidcProvider.IssuedTokens tokens = OIDC_PROVIDER.getLastIssuedTokens();

    HttpResponse<String> response = this.postLogout(userSessionId);

    assertThat(response.statusCode()).isEqualTo(204);
    assertThat(setCookie(response, CookieNames.USER_SESSION_ID))
        .hasValueSatisfying((String cookie) -> assertThat(cookie).contains("Max-Age=0"));
    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, userSessionId)).isFalse();
    assertThat(this.redisClient.hexists(RedisKeys.OIDC_SESSION_USER_SESSION_KEY, tokens.sid()))
        .isFalse();
    assertThat(OIDC_PROVIDER.getRevokeRequests())
        .extracting(
            (Map<String, String> request) -> request.get("token_type_hint"),
            (Map<String, String> request) -> request.get("token"))
        .containsExactly(
            tuple("refresh_token", tokens.refreshToken()),
            tuple("access_token", tokens.accessToken()));
    assertThat(this.getSession(userSessionId).statusCode()).isEqualTo(404);
  }

  @Test
  @DisplayName("POST /logout заменённой сессии удаляет её, не отзывая токены и не трогая новую")
  void logout_replacedSession_deletesSessionWithoutRevokingTokens() throws Exception {
    String previousUserSessionId = this.logIn(OIDC_SESSION_ID);
    String previousUserSessionLockKey =
        RedisKeys.USER_SESSION_LOCK_KEY_PREFIX + previousUserSessionId;
    // Чужой лок дольше таймаута (3s): колбек не сможет закрыть заменённую сессию
    this.redisClient.set(previousUserSessionLockKey, "other_lock_owner");
    String userSessionId = this.logIn(OIDC_SESSION_ID);
    this.redisClient.del(previousUserSessionLockKey);

    HttpResponse<String> response = this.postLogout(previousUserSessionId);

    assertThat(response.statusCode()).isEqualTo(204);
    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, previousUserSessionId))
        .isFalse();
    assertThat(OIDC_PROVIDER.getRevokeRequests()).isEmpty();
    assertThat(this.redisClient.hget(RedisKeys.OIDC_SESSION_USER_SESSION_KEY, OIDC_SESSION_ID))
        .isEqualTo(userSessionId);
    assertThat(this.getSession(userSessionId).statusCode()).isEqualTo(200);
  }

  @Test
  @DisplayName("POST /logout сессии без связки OIDC сессии отзывает её токены")
  void logout_oidcSessionBindingMissing_revokesTokens() throws Exception {
    String userSessionId = this.logIn();
    FakeOidcProvider.IssuedTokens tokens = OIDC_PROVIDER.getLastIssuedTokens();
    this.redisClient.hdel(RedisKeys.OIDC_SESSION_USER_SESSION_KEY, tokens.sid());

    HttpResponse<String> response = this.postLogout(userSessionId);

    assertThat(response.statusCode()).isEqualTo(204);
    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, userSessionId)).isFalse();
    assertTokensRevoked(tokens);
  }

  @Test
  @DisplayName("POST /logout без куки возвращает 204 без установки кук")
  void logout_noCookie_returns204() throws Exception {
    HttpResponse<String> response = this.postLogout(null);

    assertThat(response.statusCode()).isEqualTo(204);
    assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
    assertThat(OIDC_PROVIDER.getRevokeRequests()).isEmpty();
  }

  @Test
  @DisplayName("POST /logout с неизвестной сессией возвращает 204 и удаляет куку сессии")
  void logout_unknownSession_returns204AndDeletesCookie() throws Exception {
    HttpResponse<String> response = this.postLogout("unknown_session_id");

    assertThat(response.statusCode()).isEqualTo(204);
    assertThat(setCookie(response, CookieNames.USER_SESSION_ID))
        .hasValueSatisfying((String cookie) -> assertThat(cookie).contains("Max-Age=0"));
    assertThat(OIDC_PROVIDER.getRevokeRequests()).isEmpty();
  }

  @Test
  @DisplayName(
      "POST /logout при ошибке отзыва токенов всё равно закрывает сессию и пытается отозвать оба")
  void logout_revocationFails_closesSessionAndTriesToRevokeBothTokens() throws Exception {
    String userSessionId = this.logIn();
    FakeOidcProvider.IssuedTokens tokens = OIDC_PROVIDER.getLastIssuedTokens();
    OIDC_PROVIDER.setRevokeTokenEndpointStatus(503);

    HttpResponse<String> response = this.postLogout(userSessionId);

    assertThat(response.statusCode()).isEqualTo(204);
    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, userSessionId)).isFalse();
    assertThat(this.redisClient.hexists(RedisKeys.OIDC_SESSION_USER_SESSION_KEY, tokens.sid()))
        .isFalse();
    assertThat(OIDC_PROVIDER.getRevokeRequests())
        .extracting(
            (Map<String, String> request) -> request.get("token_type_hint"),
            (Map<String, String> request) -> request.get("token"))
        .containsExactly(
            tuple("refresh_token", tokens.refreshToken()),
            tuple("access_token", tokens.accessToken()));
  }

  @Test
  @DisplayName("POST /logout во время обновления токенов дожидается его и отзывает новые токены")
  void logout_duringRefresh_waitsForRefreshAndRevokesNewTokens() throws Exception {
    OIDC_PROVIDER.setTokenTtl(EXPIRING_TOKEN_TTL);
    String userSessionId = this.logIn();
    String sid = OIDC_PROVIDER.getLastIssuedTokens().sid();
    OIDC_PROVIDER.setTokenTtl(TOKEN_TTL);
    // Меньше таймаута взятия лока (3s): выход дождётся окончания обновления
    OIDC_PROVIDER.setTokenResponseDelay(Duration.ofSeconds(1));
    CompletableFuture<HttpResponse<String>> sessionResponse =
        this.httpClient.sendAsync(
            this.sessionRequest(userSessionId), HttpResponse.BodyHandlers.ofString());
    awaitRefreshRequest();

    HttpResponse<String> logoutResponse = this.postLogout(userSessionId);

    FakeOidcProvider.IssuedTokens refreshedTokens = OIDC_PROVIDER.getLastIssuedTokens();
    assertThat(sessionResponse.join().statusCode()).isEqualTo(200);
    assertThat(logoutResponse.statusCode()).isEqualTo(204);
    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, userSessionId)).isFalse();
    assertThat(this.redisClient.hexists(RedisKeys.OIDC_SESSION_USER_SESSION_KEY, sid)).isFalse();
    assertThat(OIDC_PROVIDER.getRevokeRequests())
        .extracting(
            (Map<String, String> request) -> request.get("token_type_hint"),
            (Map<String, String> request) -> request.get("token"))
        .containsExactly(
            tuple("refresh_token", refreshedTokens.refreshToken()),
            tuple("access_token", refreshedTokens.accessToken()));
  }

  @Test
  @DisplayName("POST /logout во время долгого обновления токенов не даёт обновлению вернуть сессию")
  void logout_duringLongRefresh_refreshDoesNotRestoreSession() throws Exception {
    OIDC_PROVIDER.setTokenTtl(EXPIRING_TOKEN_TTL);
    String userSessionId = this.logIn();
    FakeOidcProvider.IssuedTokens initialTokens = OIDC_PROVIDER.getLastIssuedTokens();
    OIDC_PROVIDER.setTokenTtl(TOKEN_TTL);
    // Больше таймаута взятия лока (3s): выход закроет сессию, не дождавшись обновления
    OIDC_PROVIDER.setTokenResponseDelay(Duration.ofSeconds(4));
    CompletableFuture<HttpResponse<String>> sessionResponse =
        this.httpClient.sendAsync(
            this.sessionRequest(userSessionId), HttpResponse.BodyHandlers.ofString());
    awaitRefreshRequest();

    HttpResponse<String> logoutResponse = this.postLogout(userSessionId);

    assertThat(logoutResponse.statusCode()).isEqualTo(204);
    assertSessionClosed(sessionResponse.join(), userSessionId, initialTokens.sid());
    FakeOidcProvider.IssuedTokens refreshedTokens = OIDC_PROVIDER.getLastIssuedTokens();
    assertThat(OIDC_PROVIDER.getRevokeRequests())
        .extracting(
            (Map<String, String> request) -> request.get("token_type_hint"),
            (Map<String, String> request) -> request.get("token"))
        .containsExactly(
            tuple("refresh_token", initialTokens.refreshToken()),
            tuple("access_token", initialTokens.accessToken()),
            tuple("refresh_token", refreshedTokens.refreshToken()),
            tuple("access_token", refreshedTokens.accessToken()));
  }

  @Test
  @DisplayName("POST /logout с нечитаемой сессией возвращает 204 и удаляет куку сессии")
  void logout_unreadableSession_deletesCookie() throws Exception {
    this.redisClient.hset(RedisKeys.USER_SESSION_KEY, "user_session_id", UNREADABLE_USER_SESSION);

    HttpResponse<String> response = this.postLogout("user_session_id");

    assertThat(response.statusCode()).isEqualTo(204);
    assertThat(setCookie(response, CookieNames.USER_SESSION_ID))
        .hasValueSatisfying((String cookie) -> assertThat(cookie).contains("Max-Age=0"));
    assertThat(OIDC_PROVIDER.getRevokeRequests()).isEmpty();
  }

  // endregion
  // region POST /backchannel-logout

  @ParameterizedTest
  @ValueSource(strings = {"logout+jwt", "JWT"})
  @DisplayName("POST /backchannel-logout закрывает связанную с sid сессию и отзывает её токены")
  void backchannelLogout_boundSession_closesSessionAndRevokesTokens(String type) throws Exception {
    String userSessionId = this.logIn();
    FakeOidcProvider.IssuedTokens tokens = OIDC_PROVIDER.getLastIssuedTokens();
    String logoutToken =
        OIDC_PROVIDER.createLogoutToken(
            tokens.sid(), new JOSEObjectType(type), UnaryOperator.identity());

    HttpResponse<String> response = this.postBackchannelLogout(logoutToken);

    assertThat(response.statusCode()).isEqualTo(200);
    assertThat(response.headers().firstValue("Cache-Control")).hasValue("no-store");
    assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, userSessionId)).isFalse();
    assertThat(this.redisClient.hexists(RedisKeys.OIDC_SESSION_USER_SESSION_KEY, tokens.sid()))
        .isFalse();
    assertTokensRevoked(tokens);
    assertThat(this.getSession(userSessionId).statusCode()).isEqualTo(404);
  }

  @Test
  @DisplayName("POST /backchannel-logout при чужом локе закрывает сессию, не дожидаясь лока")
  void backchannelLogout_lockHeldByOther_closesSessionWithoutWaiting() throws Exception {
    String userSessionId = this.logIn();
    FakeOidcProvider.IssuedTokens tokens = OIDC_PROVIDER.getLastIssuedTokens();
    this.redisClient.set(
        RedisKeys.USER_SESSION_LOCK_KEY_PREFIX + userSessionId, "other_lock_owner");
    String logoutToken =
        OIDC_PROVIDER.createLogoutToken(
            tokens.sid(), new JOSEObjectType("logout+jwt"), UnaryOperator.identity());
    Instant start = Instant.now();

    HttpResponse<String> response = this.postBackchannelLogout(logoutToken);

    // Меньше таймаута взятия лока (3s): выход его не ждал
    assertThat(Duration.between(start, Instant.now())).isLessThan(Duration.ofSeconds(2));
    assertThat(response.statusCode()).isEqualTo(200);
    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, userSessionId)).isFalse();
    assertTokensRevoked(tokens);
  }

  @Test
  @DisplayName(
      "POST /backchannel-logout во время обновления токенов не даёт обновлению вернуть сессию")
  void backchannelLogout_duringRefresh_refreshDoesNotRestoreSession() throws Exception {
    OIDC_PROVIDER.setTokenTtl(EXPIRING_TOKEN_TTL);
    String userSessionId = this.logIn();
    FakeOidcProvider.IssuedTokens initialTokens = OIDC_PROVIDER.getLastIssuedTokens();
    OIDC_PROVIDER.setTokenTtl(TOKEN_TTL);
    OIDC_PROVIDER.setTokenResponseDelay(Duration.ofSeconds(1));
    CompletableFuture<HttpResponse<String>> sessionResponse =
        this.httpClient.sendAsync(
            this.sessionRequest(userSessionId), HttpResponse.BodyHandlers.ofString());
    awaitRefreshRequest();
    String logoutToken =
        OIDC_PROVIDER.createLogoutToken(
            initialTokens.sid(), new JOSEObjectType("logout+jwt"), UnaryOperator.identity());

    HttpResponse<String> logoutResponse = this.postBackchannelLogout(logoutToken);

    assertThat(logoutResponse.statusCode()).isEqualTo(200);
    assertSessionClosed(sessionResponse.join(), userSessionId, initialTokens.sid());
    FakeOidcProvider.IssuedTokens refreshedTokens = OIDC_PROVIDER.getLastIssuedTokens();
    assertThat(OIDC_PROVIDER.getRevokeRequests())
        .extracting(
            (Map<String, String> request) -> request.get("token_type_hint"),
            (Map<String, String> request) -> request.get("token"))
        .containsExactly(
            tuple("refresh_token", initialTokens.refreshToken()),
            tuple("access_token", initialTokens.accessToken()),
            tuple("refresh_token", refreshedTokens.refreshToken()),
            tuple("access_token", refreshedTokens.accessToken()));
  }

  @Test
  @DisplayName("POST /backchannel-logout с sid без связанной сессии возвращает 200")
  void backchannelLogout_unboundSid_returns200() throws Exception {
    String userSessionId = this.logIn();
    String logoutToken =
        OIDC_PROVIDER.createLogoutToken(
            "other_sid", new JOSEObjectType("logout+jwt"), UnaryOperator.identity());

    HttpResponse<String> response = this.postBackchannelLogout(logoutToken);

    assertThat(response.statusCode()).isEqualTo(200);
    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, userSessionId)).isTrue();
    assertThat(OIDC_PROVIDER.getRevokeRequests()).isEmpty();
  }

  @ParameterizedTest
  @MethodSource("incorrectLogoutTokenClaims")
  @DisplayName("POST /backchannel-logout с некорректными клеймами logout token возвращает 400")
  void backchannelLogout_incorrectClaims_returns400(
      UnaryOperator<JWTClaimsSet.Builder> claimsCustomizer) throws Exception {
    String userSessionId = this.logIn();
    String logoutToken =
        OIDC_PROVIDER.createLogoutToken(
            OIDC_PROVIDER.getLastIssuedTokens().sid(),
            new JOSEObjectType("logout+jwt"),
            claimsCustomizer);

    HttpResponse<String> response = this.postBackchannelLogout(logoutToken);

    assertIncorrectLogoutToken(response, userSessionId);
  }

  @Test
  @DisplayName("POST /backchannel-logout с неподходящим типом в заголовке возвращает 400")
  void backchannelLogout_incorrectType_returns400() throws Exception {
    String userSessionId = this.logIn();
    String logoutToken =
        OIDC_PROVIDER.createLogoutToken(
            OIDC_PROVIDER.getLastIssuedTokens().sid(),
            new JOSEObjectType("at+jwt"),
            UnaryOperator.identity());

    HttpResponse<String> response = this.postBackchannelLogout(logoutToken);

    assertIncorrectLogoutToken(response, userSessionId);
  }

  @Test
  @DisplayName("POST /backchannel-logout с некорректной подписью возвращает 400")
  void backchannelLogout_incorrectSignature_returns400() throws Exception {
    String userSessionId = this.logIn();
    String logoutToken =
        OIDC_PROVIDER.createLogoutToken(
            OIDC_PROVIDER.getLastIssuedTokens().sid(),
            new JOSEObjectType("logout+jwt"),
            UnaryOperator.identity());
    int signatureStart = logoutToken.lastIndexOf('.') + 1;
    char replacedChar = logoutToken.charAt(signatureStart + 10) == 'A' ? 'B' : 'A';
    String tamperedLogoutToken =
        logoutToken.substring(0, signatureStart + 10)
            + replacedChar
            + logoutToken.substring(signatureStart + 11);

    HttpResponse<String> response = this.postBackchannelLogout(tamperedLogoutToken);

    assertIncorrectLogoutToken(response, userSessionId);
  }

  @Test
  @DisplayName("POST /backchannel-logout без logout token возвращает 400")
  void backchannelLogout_noLogoutToken_returns400() throws Exception {
    HttpResponse<String> response = this.postBackchannelLogout(null);

    assertThat(response.statusCode()).isEqualTo(400);
  }

  // endregion
  // endregion
  // region Private

  /** Проходит вход целиком и возвращает ID созданной сессии пользователя. */
  private String logIn() throws IOException, InterruptedException {
    StartedLogin startedLogin = this.startLogin();
    return this.completeLogIn(
        startedLogin, OIDC_PROVIDER.authorize(startedLogin.authorizationUrl()));
  }

  /**
   * Проходит вход целиком в указанной сессии провайдера и возвращает ID созданной сессии
   * пользователя.
   */
  private String logIn(String oidcSessionId) throws IOException, InterruptedException {
    StartedLogin startedLogin = this.startLogin();
    return this.completeLogIn(
        startedLogin, OIDC_PROVIDER.authorize(startedLogin.authorizationUrl(), oidcSessionId));
  }

  /** Вызывает колбек для начатого входа и возвращает ID созданной сессии пользователя. */
  private String completeLogIn(
      StartedLogin startedLogin, FakeOidcProvider.AuthorizationResponse authorization)
      throws IOException, InterruptedException {
    HttpResponse<String> response =
        this.getCallback(
            "state=" + authorization.state() + "&code=" + authorization.code(),
            startedLogin.oidcProcessCookie());
    assertThat(response.statusCode()).isEqualTo(200);
    return cookieValue(setCookie(response, CookieNames.USER_SESSION_ID).orElseThrow());
  }

  /** Вызывает POST /login без сессии и возвращает URL провайдера и куку процесса. */
  private StartedLogin startLogin() throws IOException, InterruptedException {
    HttpResponse<String> response = this.postLogin(USER_REDIRECT_URL, null);
    assertThat(response.statusCode()).isEqualTo(200);
    return new StartedLogin(
        (String) readJson(response).get("redirectUrlToOidcProvider"),
        cookiePair(oidcProcessSetCookie(response).orElseThrow()));
  }

  private HttpResponse<String> postLogin(String redirectUrl, @Nullable String userSessionId)
      throws IOException, InterruptedException {
    String path =
        "/api/v1/oidc/login?redirectUrl=" + URLEncoder.encode(redirectUrl, StandardCharsets.UTF_8);
    return this.send(
        this.request(path, CookieNames.USER_SESSION_ID, userSessionId, true)
            .POST(HttpRequest.BodyPublishers.noBody())
            .build());
  }

  /**
   * Вызывает колбек.
   *
   * @param oidcProcessCookies Куки процессов OIDC в формате заголовка Cookie ({@code name=value},
   *     через {@code ; }).
   */
  private HttpResponse<String> getCallback(String query, @Nullable String oidcProcessCookies)
      throws IOException, InterruptedException {
    return this.getCallback(query, oidcProcessCookies, false);
  }

  private HttpResponse<String> getCallback(
      String query, @Nullable String oidcProcessCookies, boolean acceptJson)
      throws IOException, InterruptedException {
    return this.send(
        this.request("/api/v1/oidc/callback?" + query, oidcProcessCookies, acceptJson)
            .GET()
            .build());
  }

  private HttpResponse<String> getSession(@Nullable String userSessionId)
      throws IOException, InterruptedException {
    return this.send(this.sessionRequest(userSessionId));
  }

  private HttpRequest sessionRequest(@Nullable String userSessionId) {
    return this.request("/api/v1/oidc/session", CookieNames.USER_SESSION_ID, userSessionId, true)
        .GET()
        .build();
  }

  private HttpResponse<String> postLogout(@Nullable String userSessionId)
      throws IOException, InterruptedException {
    return this.send(
        this.request("/api/v1/oidc/logout", CookieNames.USER_SESSION_ID, userSessionId, true)
            .POST(HttpRequest.BodyPublishers.noBody())
            .build());
  }

  private HttpRequest.Builder request(
      String path, String cookieName, @Nullable String cookieValue, boolean acceptJson) {
    return this.request(
        path, cookieValue != null ? cookieName + "=" + cookieValue : null, acceptJson);
  }

  private HttpRequest.Builder request(String path, @Nullable String cookies, boolean acceptJson) {
    HttpRequest.Builder builder =
        HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + this.port + path));

    if (acceptJson) {
      builder.header("Accept", "application/json");
    }

    if (cookies != null) {
      builder.header("Cookie", cookies);
    }

    return builder;
  }

  private HttpResponse<String> send(HttpRequest request) throws IOException, InterruptedException {
    return this.httpClient.send(request, HttpResponse.BodyHandlers.ofString());
  }

  /**
   * Проверяет, что колбек не создал сессию и отправил пользователя на указанный URL с ошибкой
   * входа.
   */
  private void assertNoSessionCreated(
      HttpResponse<String> response, String expectedRedirectUrl, String expectedLoginError) {
    String redirectUrl =
        expectedRedirectUrl
            + (expectedRedirectUrl.contains("?") ? "&" : "?")
            + "loginError="
            + expectedLoginError;
    assertThat(response.statusCode()).isEqualTo(200);
    assertThat(response.body())
        .contains(
            "<meta http-equiv=\"refresh\" content=\"0; url=%s\""
                .formatted(redirectUrl.replace("&", "&amp;")));
    assertThat(setCookie(response, CookieNames.USER_SESSION_ID)).isEmpty();
    assertThat(oidcProcessSetCookie(response))
        .hasValueSatisfying((String cookie) -> assertThat(cookie).contains("Max-Age=0"));
    assertThat(this.redisClient.hlen(RedisKeys.USER_SESSION_KEY)).isZero();
  }

  private void assertSessionClosed(
      HttpResponse<String> response, String userSessionId, String sid) {
    assertThat(response.statusCode()).isEqualTo(404);
    assertThat(setCookie(response, CookieNames.USER_SESSION_ID)).isEmpty();
    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, userSessionId)).isFalse();
    assertThat(this.redisClient.hexists(RedisKeys.OIDC_SESSION_USER_SESSION_KEY, sid)).isFalse();
  }

  /** Проверяет, что некорректный logout token отклонён с ошибкой 003.0004 и сессия цела. */
  private void assertIncorrectLogoutToken(HttpResponse<String> response, String userSessionId) {
    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(readJson(response)).containsEntry("errorCode", "003.0004");
    assertThat(this.redisClient.hexists(RedisKeys.USER_SESSION_KEY, userSessionId)).isTrue();
    assertThat(OIDC_PROVIDER.getRevokeRequests()).isEmpty();
  }

  private HttpResponse<String> postBackchannelLogout(@Nullable String logoutToken)
      throws IOException, InterruptedException {
    String body =
        logoutToken == null
            ? ""
            : "logout_token=" + URLEncoder.encode(logoutToken, StandardCharsets.UTF_8);
    return this.send(
        HttpRequest.newBuilder(
                URI.create("http://127.0.0.1:" + this.port + "/api/v1/oidc/backchannel-logout"))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Accept", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(body))
            .build());
  }

  /** Читает сессию пользователя из redis как JSON. */
  private Map<String, Object> readUserSession(String userSessionId) {
    String userSession = this.redisClient.hget(RedisKeys.USER_SESSION_KEY, userSessionId);
    assertThat(userSession).isNotNull();
    return OBJECT_MAPPER.readValue(userSession, new TypeReference<Map<String, Object>>() {});
  }

  /** Подменяет дату создания сохранённой сессии пользователя. */
  private void setCreatedDate(String userSessionId, Instant createdDate) {
    Map<String, Object> userSession = new LinkedHashMap<>(this.readUserSession(userSessionId));
    userSession.put("createdDate", createdDate.toString());
    this.redisClient.hset(
        RedisKeys.USER_SESSION_KEY, userSessionId, OBJECT_MAPPER.writeValueAsString(userSession));
  }

  /** Проверяет, что сервис отозвал указанные токены: сначала refresh, затем access токен. */
  private static void assertTokensRevoked(FakeOidcProvider.IssuedTokens tokens) {
    assertThat(OIDC_PROVIDER.getRevokeRequests())
        .extracting(
            (Map<String, String> request) -> request.get("token_type_hint"),
            (Map<String, String> request) -> request.get("token"))
        .containsExactly(
            tuple("refresh_token", tokens.refreshToken()),
            tuple("access_token", tokens.accessToken()));
  }

  /**
   * Разрешает или запрещает пользователю redis, под которым работает сервис, указанную команду, в
   * том числе из Lua-скриптов.
   */
  private void setRedisCommandAllowed(String command, boolean allowed) {
    this.redisClient.executeCommand(
        new CommandArguments(Protocol.Command.ACL)
            .add("SETUSER")
            .add(REDIS_USER)
            .add((allowed ? "+" : "-") + command));
  }

  /**
   * Ждёт, пока провайдер получит запрос на обновление токенов: к этому моменту сессия уже прочитана
   * под локом.
   */
  private static void awaitRefreshRequest() throws InterruptedException {
    Instant deadline = Instant.now().plusSeconds(5);

    while (OIDC_PROVIDER.getTokenRequests("refresh_token").isEmpty()) {
      assertThat(Instant.now()).as("refresh request deadline").isBefore(deadline);
      Thread.sleep(10);
    }
  }

  private static FakeOidcProvider createOidcProvider() {
    try {
      return new FakeOidcProvider();
    } catch (IOException | JOSEException e) {
      throw new IllegalStateException(e);
    }
  }

  private static Optional<String> setCookie(HttpResponse<?> response, String cookieName) {
    return response.headers().allValues("Set-Cookie").stream()
        .filter((String cookie) -> cookie.startsWith(cookieName + "="))
        .findFirst();
  }

  private static Optional<String> oidcProcessSetCookie(HttpResponse<?> response) {
    return response.headers().allValues("Set-Cookie").stream()
        .filter((String cookie) -> cookie.startsWith(CookieNames.OIDC_PROCESS_ID_PREFIX))
        .findFirst();
  }

  /** Возвращает из заголовка Set-Cookie пару {@code name=value}. */
  private static String cookiePair(String setCookie) {
    int pairEnd = setCookie.indexOf(';');
    return setCookie.substring(0, pairEnd == -1 ? setCookie.length() : pairEnd);
  }

  /** Возвращает из заголовка Set-Cookie название куки. */
  private static String cookieName(String setCookie) {
    return setCookie.substring(0, setCookie.indexOf('='));
  }

  private static String cookieValue(String setCookie) {
    int valueStart = setCookie.indexOf('=') + 1;
    int valueEnd = setCookie.indexOf(';');
    return setCookie.substring(valueStart, valueEnd == -1 ? setCookie.length() : valueEnd);
  }

  private static Map<String, Object> readJson(HttpResponse<String> response) {
    return OBJECT_MAPPER.readValue(response.body(), new TypeReference<Map<String, Object>>() {});
  }

  private static Map<String, String> queryParams(String url) {
    return UriComponentsBuilder.fromUriString(url)
        .build()
        .getQueryParams()
        .toSingleValueMap()
        .entrySet()
        .stream()
        .collect(
            Collectors.toMap(
                Map.Entry::getKey,
                (Map.Entry<String, String> entry) ->
                    URLDecoder.decode(entry.getValue(), StandardCharsets.UTF_8)));
  }

  // endregion
  // region Types

  /** Начатый вход: URL для редиректа на провайдера и кука процесса OIDC в формате name=value. */
  private record StartedLogin(String authorizationUrl, String oidcProcessCookie) {}

  // endregion
}
