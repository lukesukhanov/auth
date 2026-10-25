package ru.lukesv.auth.app.controllers;

import jakarta.servlet.http.HttpServletRequest;
import java.util.Objects;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.web.server.Cookie;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.WebUtils;
import ru.lukesv.login.app.constants.OidcConstants;
import ru.lukesv.login.app.dtos.response.GetSessionStateResponseDTO;
import ru.lukesv.login.app.dtos.response.OidcLoginResponseDTO;
import ru.lukesv.login.app.dtos.results.OidcActualizeSessionResultDTO;
import ru.lukesv.login.app.dtos.results.OidcCallbackResultDTO;
import ru.lukesv.login.app.dtos.results.OidcLoginResultDTO;
import ru.lukesv.login.app.managers.OidcBackchannelLogoutManager;
import ru.lukesv.login.app.managers.OidcCallbackManager;
import ru.lukesv.login.app.managers.OidcGetSessionManager;
import ru.lukesv.login.app.managers.OidcLoginManager;
import ru.lukesv.login.app.managers.OidcLogoutManager;
import ru.lukesv.login.app.properties.OidcProperties;
import ru.lukesv.login.app.validators.request.OidcBackchannelLogoutRequestValidator;
import ru.lukesv.login.app.validators.request.OidcLoginRequestValidator;
import ru.lukesv.login.shared.constants.CookieNames;
import ru.lukesv.shared.utils.HashUtils;
import ru.lukesv.shared.utils.RedirectUtils;

/** Контроллер для аутентификации пользователя через OIDC. */
@RestController
@Validated
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
class OidcController {
  // region Constants

  /**
   * Через сколько секунд клиенту стоит повторить запрос, если сессию нужно обновить, но её лок
   * занят.
   */
  private static final String SESSION_REFRESH_RETRY_AFTER_SECONDS = "1";

  /** Длина части хеша {@code state} в названии куки процесса OIDC. */
  private static final int OIDC_PROCESS_COOKIE_NAME_HASH_LENGTH = 16;

  // endregion
  // region Dependencies

  private final OidcBackchannelLogoutManager oidcBackchannelLogoutManager;

  private final OidcBackchannelLogoutRequestValidator oidcBackchannelLogoutRequestValidator;

  private final OidcCallbackManager oidcCallbackManager;

  private final OidcGetSessionManager oidcGetSessionManager;

  private final OidcLoginManager oidcLoginManager;

  private final OidcLoginRequestValidator oidcLoginRequestValidator;

  private final OidcLogoutManager oidcLogoutManager;

  private final OidcProperties oidcProperties;

  // endregion
  // region Private static

  /**
   * Получает название куки процесса OIDC с указанным {@code state}.
   *
   * <p>Название дополняется началом SHA-256 хеша {@code state}: оно короче самого {@code state}, а
   * уникальность нужна только среди процессов одного браузера.
   *
   * @param state Строка, связывающая OIDC процесс и колбек от OIDC провайдера.
   * @return Название куки процесса OIDC.
   */
  private static String getOidcProcessCookieName(String state) {
    return CookieNames.OIDC_PROCESS_ID_PREFIX
        + HashUtils.getSha256HashBase64UrlWithoutPadding(state)
            .substring(0, OIDC_PROCESS_COOKIE_NAME_HASH_LENGTH);
  }

  // endregion
  // region API

  /**
   * Создаёт новый процесс OIDC или обновляет существующую сессию пользователя.
   *
   * @param userSessionId ID сессии пользователя.
   * @param redirectUrl URL для редиректа пользователя после завершения процесса OIDC.
   * @return Тело ответа.
   */
  @PostMapping("/api/v1/oidc/login")
  ResponseEntity<?> login(
      @CookieValue(name = CookieNames.USER_SESSION_ID, required = false)
          @Nullable String userSessionId,
      @RequestParam String redirectUrl) {
    OidcLoginRequestValidator.Result validationResult =
        this.oidcLoginRequestValidator.validate(redirectUrl);
    OidcLoginResultDTO oidcLoginResult =
        this.oidcLoginManager.login(userSessionId, validationResult.getRedirectUrl());
    if (oidcLoginResult.sessionRefreshIsUnavailable()) {
      return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
          .header(HttpHeaders.RETRY_AFTER, SESSION_REFRESH_RETRY_AFTER_SECONDS)
          .build();
    }

    OidcLoginResponseDTO responseBody = OidcLoginResponseDTO.of(oidcLoginResult);

    if (!oidcLoginResult.oidcProcessIsCreated()) {
      ResponseEntity.BodyBuilder responseBuilder = ResponseEntity.ok();

      if (oidcLoginResult.sessionIsRefreshed()) {
        ResponseCookie sessionCookie =
            ResponseCookie.from(CookieNames.USER_SESSION_ID, userSessionId)
                .path("/api")
                .secure(true)
                .sameSite(Cookie.SameSite.STRICT.attributeValue())
                .httpOnly(true)
                .maxAge(this.oidcProperties.getUserSessionTtl())
                .build();
        responseBuilder = responseBuilder.header(HttpHeaders.SET_COOKIE, sessionCookie.toString());
      }

      return responseBuilder.body(responseBody);
    }

    ResponseEntity.BodyBuilder responseBuilder = ResponseEntity.ok();

    if (oidcLoginResult.oidcProcessIsCreated()) {
      ResponseCookie oidcProcessIdCookie =
          ResponseCookie.from(
                  getOidcProcessCookieName(
                      Objects.requireNonNull(
                          oidcLoginResult.getOidcProcessState(), "oidcProcessState")),
                  oidcLoginResult.getOidcProcessId())
              .path("/api/v1/oidc/callback")
              .secure(true)
              .sameSite(Cookie.SameSite.LAX.attributeValue())
              .httpOnly(true)
              .maxAge(this.oidcProperties.getLoginProcessTtl())
              .build();
      responseBuilder =
          responseBuilder.header(HttpHeaders.SET_COOKIE, oidcProcessIdCookie.toString());
    }

    return responseBuilder.body(responseBody);
  }

  /**
   * Обрабатывает колбек от OIDC провайдера.
   *
   * <p>Читает и удаляет только куку процесса OIDC с указанным {@code state}: куки других процессов
   * того же браузера остаются нетронутыми.
   *
   * @param request Запрос.
   * @param state Строка, связывающая OIDC процесс и колбек от OIDC провайдера.
   * @param code Код авторизации.
   * @param error Ошибка.
   * @return Тело ответа.
   */
  @GetMapping("/api/v1/oidc/callback")
  ResponseEntity<?> processCallback(
      HttpServletRequest request,
      @RequestParam(required = false) @Nullable String state,
      @RequestParam(required = false) @Nullable String code,
      @RequestParam(required = false) @Nullable String error) {
    String oidcProcessCookieName = state != null ? getOidcProcessCookieName(state) : null;
    jakarta.servlet.http.Cookie oidcProcessCookie =
        oidcProcessCookieName != null ? WebUtils.getCookie(request, oidcProcessCookieName) : null;
    String oidcProcessId = oidcProcessCookie != null ? oidcProcessCookie.getValue() : null;
    OidcCallbackResultDTO oidcCallbackResult =
        this.oidcCallbackManager.processCallback(state, oidcProcessId, code, error);
    String htmlForRedirect = RedirectUtils.getHtmlForRedirect(oidcCallbackResult.getRedirectUrl());
    ResponseEntity.BodyBuilder responseBuilder = ResponseEntity.ok();

    if (oidcProcessCookieName != null) {
      ResponseCookie deleteOidcProcessIdCookie =
          ResponseCookie.from(oidcProcessCookieName, null)
              .path("/api/v1/oidc/callback")
              .secure(true)
              .sameSite(Cookie.SameSite.LAX.attributeValue())
              .httpOnly(true)
              .maxAge(0)
              .build();
      responseBuilder =
          responseBuilder.header(HttpHeaders.SET_COOKIE, deleteOidcProcessIdCookie.toString());
    }

    if (oidcCallbackResult.sessionIsCreated()) {
      ResponseCookie sessionCookie =
          ResponseCookie.from(
                  CookieNames.USER_SESSION_ID, oidcCallbackResult.getCreatedUserSessionId())
              .path("/api")
              .secure(true)
              .sameSite(Cookie.SameSite.STRICT.attributeValue())
              .httpOnly(true)
              .maxAge(this.oidcProperties.getUserSessionTtl())
              .build();
      responseBuilder = responseBuilder.header(HttpHeaders.SET_COOKIE, sessionCookie.toString());
    }

    return responseBuilder.body(htmlForRedirect);
  }

  /**
   * Получает текущую сессию пользователя, при необходимости её обновляя.
   *
   * @param userSessionId ID сессии пользователя.
   * @return Тело ответа.
   */
  @GetMapping("/api/v1/oidc/session")
  ResponseEntity<?> getSession(
      @CookieValue(name = CookieNames.USER_SESSION_ID, required = false)
          @Nullable String userSessionId) {
    OidcActualizeSessionResultDTO oidcActualizeSessionResult =
        this.oidcGetSessionManager.getSession(userSessionId);

    if (oidcActualizeSessionResult.sessionRefreshIsUnavailable()) {
      return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
          .header(HttpHeaders.RETRY_AFTER, SESSION_REFRESH_RETRY_AFTER_SECONDS)
          .build();
    }

    if (oidcActualizeSessionResult.sessionExists()) {
      ResponseEntity.BodyBuilder responseBuilder = ResponseEntity.ok();

      if (oidcActualizeSessionResult.sessionIsRefreshed()) {
        ResponseCookie sessionCookie =
            ResponseCookie.from(CookieNames.USER_SESSION_ID, userSessionId)
                .path("/api")
                .secure(true)
                .sameSite(Cookie.SameSite.STRICT.attributeValue())
                .httpOnly(true)
                .maxAge(this.oidcProperties.getUserSessionTtl())
                .build();
        responseBuilder = responseBuilder.header(HttpHeaders.SET_COOKIE, sessionCookie.toString());
      }

      GetSessionStateResponseDTO responseBody =
          GetSessionStateResponseDTO.of(
              Objects.requireNonNull(
                  oidcActualizeSessionResult.getNextRefreshSessionDate(),
                  "nextRefreshSessionDate"));
      return responseBuilder.body(responseBody);
    }

    return ResponseEntity.notFound().build();
  }

  /**
   * Выходит из системы.
   *
   * @param userSessionId ID сессии пользователя.
   * @return Тело ответа.
   */
  @PostMapping("/api/v1/oidc/logout")
  ResponseEntity<?> logout(
      @CookieValue(name = CookieNames.USER_SESSION_ID, required = false)
          @Nullable String userSessionId) {
    ResponseEntity.HeadersBuilder<?> responseBuilder = ResponseEntity.noContent();

    if (userSessionId != null) {
      this.oidcLogoutManager.logout(userSessionId);
      ResponseCookie deleteSessionCookie =
          ResponseCookie.from(CookieNames.USER_SESSION_ID, null)
              .path("/api")
              .secure(true)
              .sameSite(Cookie.SameSite.STRICT.attributeValue())
              .httpOnly(true)
              .maxAge(0)
              .build();
      responseBuilder =
          responseBuilder.header(HttpHeaders.SET_COOKIE, deleteSessionCookie.toString());
    }

    return responseBuilder.build();
  }

  /**
   * Закрывает сессию пользователя по запросу OIDC провайдера (back-channel logout).
   *
   * @param logoutToken Logout token.
   * @return Тело ответа.
   */
  @PostMapping(
      path = "/api/v1/oidc/backchannel-logout",
      consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
  ResponseEntity<?> backchannelLogout(
      @RequestParam(OidcConstants.LOGOUT_TOKEN) String logoutToken) {
    OidcBackchannelLogoutRequestValidator.Result validationResult =
        this.oidcBackchannelLogoutRequestValidator.validate(logoutToken);
    this.oidcBackchannelLogoutManager.logout(validationResult.getOidcSessionId());
    return ResponseEntity.ok().cacheControl(CacheControl.noStore()).build();
  }

  // endregion
}
