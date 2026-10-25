package ru.lukesv.auth.app.controllers;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.function.UnaryOperator;
import org.springframework.util.StringUtils;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.databind.ObjectMapper;

/**
 * Фейковый OIDC провайдер для тестов.
 *
 * <p>Поднимает HTTP сервер на случайном loopback порту с эндпойнтами JWKS, токенов и отзыва
 * токенов. Аутентификация пользователя эмулируется методом {@link #authorize(String)}, который
 * выдаёт код авторизации для URL, сформированного сервисом. Код одноразовый и проверяется вместе с
 * PKCE, refresh токены ротируются при каждом обновлении. Поведение эндпойнтов настраивается
 * сеттерами и сбрасывается методом {@link #reset()}.
 */
final class FakeOidcProvider implements AutoCloseable {
  // region Constants

  static final String AUTHORIZATION_ENDPOINT = "/auth";

  static final String CLIENT_ID = "login";

  static final String CLIENT_REDIRECT_URL = "https://login.test/api/v1/oidc/callback";

  static final String CLIENT_SECRET = "client_secret";

  static final String JWKS_ENDPOINT = "/certs";

  static final String REVOKE_TOKEN_ENDPOINT = "/revoke";

  static final String TOKEN_ENDPOINT = "/token";

  static final String SUBJECT = "user_subject";

  private static final Duration DEFAULT_TOKEN_TTL = Duration.ofMinutes(5);

  private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

  // endregion
  // region Fields

  private final HttpServer server;

  private final RSAKey signingKey;

  /** Выданные, но ещё не обменянные коды авторизации. */
  private final Map<String, AuthorizationGrant> authorizationGrants = new ConcurrentHashMap<>();

  /** Действующие refresh токены. */
  private final Map<String, ProviderSession> refreshTokenSessions = new ConcurrentHashMap<>();

  private final List<Map<String, String>> tokenRequests = new CopyOnWriteArrayList<>();

  private final List<Map<String, String>> revokeRequests = new CopyOnWriteArrayList<>();

  private final List<IssuedTokens> issuedTokens = new CopyOnWriteArrayList<>();

  private volatile Duration tokenTtl = DEFAULT_TOKEN_TTL;

  private volatile Duration tokenResponseDelay = Duration.ZERO;

  private volatile int tokenEndpointStatus = 200;

  private volatile int revokeTokenEndpointStatus = 200;

  private volatile UnaryOperator<JWTClaimsSet.Builder> idTokenCustomizer = UnaryOperator.identity();

  // endregion
  // region Constructors

  FakeOidcProvider() throws IOException, JOSEException {
    this.signingKey = new RSAKeyGenerator(2048).keyID("test_signing_key").generate();
    this.server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    this.server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
    this.server.createContext(JWKS_ENDPOINT, this::handleJwks);
    this.server.createContext(TOKEN_ENDPOINT, this::handleToken);
    this.server.createContext(REVOKE_TOKEN_ENDPOINT, this::handleRevokeToken);
    this.server.start();
  }

  // endregion
  // region Methods

  /** Базовый URL провайдера. */
  String getBaseUrl() {
    InetSocketAddress address = this.server.getAddress();
    return "http://%s:%d".formatted(address.getHostString(), address.getPort());
  }

  /** Издатель токенов. */
  String getIssuer() {
    return this.getBaseUrl() + "/realm";
  }

  /**
   * Эмулирует успешную аутентификацию пользователя на провайдере.
   *
   * @param authorizationUrl URL для редиректа пользователя на провайдера, сформированный сервисом.
   * @return Параметры, с которыми провайдер редиректит пользователя на колбек сервиса.
   */
  AuthorizationResponse authorize(String authorizationUrl) {
    return this.authorize(authorizationUrl, UUID.randomUUID().toString());
  }

  /**
   * Эмулирует успешную аутентификацию пользователя на провайдере в существующей сессии провайдера
   * (повторный вход в том же браузере).
   *
   * @param authorizationUrl URL для редиректа пользователя на провайдера, сформированный сервисом.
   * @param sid ID сессии на провайдере (клейм sid).
   * @return Параметры, с которыми провайдер редиректит пользователя на колбек сервиса.
   */
  AuthorizationResponse authorize(String authorizationUrl, String sid) {
    Map<String, String> params =
        UriComponentsBuilder.fromUriString(authorizationUrl)
            .build()
            .getQueryParams()
            .toSingleValueMap();
    String code = UUID.randomUUID().toString();
    ProviderSession session = new ProviderSession(SUBJECT, sid, decode(params.get("nonce")));
    this.authorizationGrants.put(
        code, new AuthorizationGrant(decode(params.get("code_challenge")), session));
    return new AuthorizationResponse(code, decode(params.get("state")));
  }

  /** Запросы к эндпойнту токенов (параметры формы) в порядке поступления. */
  List<Map<String, String>> getTokenRequests() {
    return List.copyOf(this.tokenRequests);
  }

  /** Запросы к эндпойнту токенов с указанным grant_type. */
  List<Map<String, String>> getTokenRequests(String grantType) {
    return this.tokenRequests.stream()
        .filter((Map<String, String> request) -> grantType.equals(request.get("grant_type")))
        .toList();
  }

  /** Запросы к эндпойнту отзыва токенов (параметры формы) в порядке поступления. */
  List<Map<String, String>> getRevokeRequests() {
    return List.copyOf(this.revokeRequests);
  }

  /** Последние выданные токены. */
  IssuedTokens getLastIssuedTokens() {
    return this.issuedTokens.getLast();
  }

  /** Задаёт время жизни выдаваемых access и ID токенов. */
  void setTokenTtl(Duration tokenTtl) {
    this.tokenTtl = tokenTtl;
  }

  /** Задаёт задержку ответа эндпойнта токенов. */
  void setTokenResponseDelay(Duration tokenResponseDelay) {
    this.tokenResponseDelay = tokenResponseDelay;
  }

  /** Заставляет эндпойнт токенов отвечать ошибкой с указанным статусом. */
  void setTokenEndpointStatus(int tokenEndpointStatus) {
    this.tokenEndpointStatus = tokenEndpointStatus;
  }

  /** Заставляет эндпойнт отзыва токенов отвечать ошибкой с указанным статусом. */
  void setRevokeTokenEndpointStatus(int revokeTokenEndpointStatus) {
    this.revokeTokenEndpointStatus = revokeTokenEndpointStatus;
  }

  /** Задаёт модификацию клеймов выдаваемых ID токенов. */
  void setIdTokenCustomizer(UnaryOperator<JWTClaimsSet.Builder> idTokenCustomizer) {
    this.idTokenCustomizer = idTokenCustomizer;
  }

  /**
   * Создаёт logout token для back-channel logout указанной сессии провайдера, подписанный ключом
   * провайдера.
   *
   * @param sid ID сессии на провайдере (клейм sid).
   * @param type Тип JWT в заголовке.
   * @param claimsCustomizer Модификация клеймов.
   * @return Logout token.
   */
  String createLogoutToken(
      String sid, JOSEObjectType type, UnaryOperator<JWTClaimsSet.Builder> claimsCustomizer) {
    Instant now = Instant.now();
    JWTClaimsSet.Builder claims =
        new JWTClaimsSet.Builder()
            .issuer(this.getIssuer())
            .audience(CLIENT_ID)
            .subject(SUBJECT)
            .issueTime(Date.from(now))
            .expirationTime(Date.from(now.plus(Duration.ofMinutes(2))))
            .jwtID(UUID.randomUUID().toString())
            .claim("sid", sid)
            .claim(
                "events", Map.of("http://schemas.openid.net/event/backchannel-logout", Map.of()));
    return this.sign(
        new JWSHeader.Builder(JWSAlgorithm.RS256)
            .keyID(this.signingKey.getKeyID())
            .type(type)
            .build(),
        claimsCustomizer.apply(claims).build());
  }

  /** Сбрасывает настройки и состояние провайдера. */
  void reset() {
    this.authorizationGrants.clear();
    this.refreshTokenSessions.clear();
    this.tokenRequests.clear();
    this.revokeRequests.clear();
    this.issuedTokens.clear();
    this.tokenTtl = DEFAULT_TOKEN_TTL;
    this.tokenResponseDelay = Duration.ZERO;
    this.tokenEndpointStatus = 200;
    this.revokeTokenEndpointStatus = 200;
    this.idTokenCustomizer = UnaryOperator.identity();
  }

  @Override
  public void close() {
    this.server.stop(0);
  }

  // endregion
  // region Handlers

  private void handleJwks(HttpExchange exchange) throws IOException {
    respond(exchange, 200, new JWKSet(this.signingKey.toPublicJWK()).toString());
  }

  private void handleToken(HttpExchange exchange) throws IOException {
    Map<String, String> form = readForm(exchange);
    this.tokenRequests.add(form);
    sleep(this.tokenResponseDelay);

    if (this.tokenEndpointStatus != 200) {
      respondError(exchange, this.tokenEndpointStatus, "server_error");
      return;
    }

    if (!CLIENT_ID.equals(form.get("client_id"))
        || !CLIENT_SECRET.equals(form.get("client_secret"))) {
      respondError(exchange, 401, "invalid_client");
      return;
    }

    switch (Objects.requireNonNullElse(form.get("grant_type"), "")) {
      case "authorization_code" -> this.exchangeAuthorizationCode(exchange, form);
      case "refresh_token" -> this.refreshTokens(exchange, form);
      default -> respondError(exchange, 400, "unsupported_grant_type");
    }
  }

  private void handleRevokeToken(HttpExchange exchange) throws IOException {
    this.revokeRequests.add(readForm(exchange));

    if (this.revokeTokenEndpointStatus != 200) {
      respondError(exchange, this.revokeTokenEndpointStatus, "server_error");
      return;
    }

    exchange.sendResponseHeaders(200, -1);
    exchange.close();
  }

  private void exchangeAuthorizationCode(HttpExchange exchange, Map<String, String> form)
      throws IOException {
    AuthorizationGrant grant =
        this.authorizationGrants.remove(Objects.requireNonNullElse(form.get("code"), ""));

    if (grant == null
        || !grant.codeChallenge().equals(createCodeChallenge(form.get("code_verifier")))
        || !CLIENT_REDIRECT_URL.equals(form.get("redirect_uri"))) {
      respondError(exchange, 400, "invalid_grant");
      return;
    }

    this.issueTokens(exchange, grant.session());
  }

  private void refreshTokens(HttpExchange exchange, Map<String, String> form) throws IOException {
    ProviderSession session =
        this.refreshTokenSessions.remove(Objects.requireNonNullElse(form.get("refresh_token"), ""));

    if (session == null) {
      respondError(exchange, 400, "invalid_grant");
      return;
    }

    this.issueTokens(exchange, session);
  }

  private void issueTokens(HttpExchange exchange, ProviderSession session) throws IOException {
    String accessToken = UUID.randomUUID().toString();
    String refreshToken = UUID.randomUUID().toString();
    String idToken = this.createIdToken(session);
    this.refreshTokenSessions.put(refreshToken, session);
    this.issuedTokens.add(new IssuedTokens(accessToken, refreshToken, idToken, session.sid()));
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("access_token", accessToken);
    body.put("token_type", "Bearer");
    body.put("expires_in", this.tokenTtl.toSeconds());
    body.put("refresh_token", refreshToken);
    body.put("id_token", idToken);
    respond(exchange, 200, OBJECT_MAPPER.writeValueAsString(body));
  }

  // endregion
  // region Private

  private String createIdToken(ProviderSession session) {
    Instant now = Instant.now();
    JWTClaimsSet.Builder claims =
        new JWTClaimsSet.Builder()
            .issuer(this.getIssuer())
            .audience(CLIENT_ID)
            .subject(session.subject())
            .issueTime(Date.from(now))
            .expirationTime(Date.from(now.plus(this.tokenTtl)))
            .claim("sid", session.sid())
            .claim("nonce", session.nonce());
    return this.sign(
        new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(this.signingKey.getKeyID()).build(),
        this.idTokenCustomizer.apply(claims).build());
  }

  private String sign(JWSHeader header, JWTClaimsSet claims) {
    SignedJWT jwt = new SignedJWT(header, claims);

    try {
      jwt.sign(new RSASSASigner(this.signingKey));
    } catch (JOSEException e) {
      throw new IllegalStateException(e);
    }

    return jwt.serialize();
  }

  private static String createCodeChallenge(String codeVerifier) {
    if (codeVerifier == null) {
      return "";
    }

    try {
      byte[] hash =
          MessageDigest.getInstance("SHA-256")
              .digest(codeVerifier.getBytes(StandardCharsets.US_ASCII));
      return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  private static Map<String, String> readForm(HttpExchange exchange) throws IOException {
    String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
    Map<String, String> form = new LinkedHashMap<>();

    for (String pair : StringUtils.delimitedListToStringArray(body, "&")) {
      int separatorIndex = pair.indexOf('=');

      if (separatorIndex > 0) {
        form.put(
            decode(pair.substring(0, separatorIndex)), decode(pair.substring(separatorIndex + 1)));
      }
    }

    return form;
  }

  private static String decode(String value) {
    return URLDecoder.decode(value, StandardCharsets.UTF_8);
  }

  private static void respondError(HttpExchange exchange, int status, String error)
      throws IOException {
    respond(exchange, status, OBJECT_MAPPER.writeValueAsString(Map.of("error", error)));
  }

  private static void respond(HttpExchange exchange, int status, String body) throws IOException {
    byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().set("Content-Type", "application/json");
    exchange.sendResponseHeaders(status, bytes.length);

    try (OutputStream out = exchange.getResponseBody()) {
      out.write(bytes);
    }
  }

  private static void sleep(Duration duration) {
    if (duration.isZero()) {
      return;
    }

    try {
      Thread.sleep(duration);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new UncheckedIOException(new IOException(e));
    }
  }

  // endregion
  // region Types

  /** Параметры редиректа пользователя на колбек сервиса после аутентификации. */
  record AuthorizationResponse(String code, String state) {}

  /** Токены, выданные провайдером. */
  record IssuedTokens(String accessToken, String refreshToken, String idToken, String sid) {}

  /** Сессия пользователя на провайдере. */
  private record ProviderSession(String subject, String sid, String nonce) {}

  /** Выданный код авторизации. */
  private record AuthorizationGrant(String codeChallenge, ProviderSession session) {}

  // endregion
}
