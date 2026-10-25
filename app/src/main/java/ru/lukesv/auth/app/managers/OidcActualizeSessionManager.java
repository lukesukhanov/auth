package ru.lukesv.auth.app.managers;

import java.time.Instant;
import java.util.Optional;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.ObjectUtils;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.stereotype.Service;
import org.springframework.web.client.HttpClientErrorException;
import ru.lukesv.login.app.clients.OidcProviderClient;
import ru.lukesv.login.app.clients.validators.RefreshTokensResponseValidator;
import ru.lukesv.login.app.dtos.response.GetTokensResponseDTO;
import ru.lukesv.login.app.dtos.results.OidcActualizeSessionResultDTO;
import ru.lukesv.login.app.dtos.service.OidcTokensDTO;
import ru.lukesv.login.app.models.redis.UserSession;
import ru.lukesv.login.app.properties.OidcProperties;
import ru.lukesv.login.app.services.OidcSessionUserSessionService;
import ru.lukesv.login.app.services.UserSessionLockService;
import ru.lukesv.login.app.services.UserSessionService;
import ru.lukesv.shared.exceptions.HttpClientResponseValidationException;
import ru.lukesv.shared.utils.SecretUtils;

/** Менеджер для актуализации сессии пользователя. */
@Service
@Slf4j
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
public class OidcActualizeSessionManager {
  // region Dependencies

  private final OidcProperties oidcProperties;

  private final OidcProviderClient oidcProviderClient;

  private final OidcSessionUserSessionService oidcSessionUserSessionService;

  private final RefreshTokensResponseValidator refreshTokensResponseValidator;

  private final UserSessionLockService userSessionLockService;

  private final UserSessionService userSessionService;

  // endregion
  // region Public

  /**
   * Актуализирует указанную сессию пользователя.
   *
   * <p>Без лока проверяется только, нужно ли обновить сессию или закрыть её по максимальному
   * времени жизни. Связка с OIDC сессией проверяется лишь под локом перед обновлением токенов,
   * поэтому сессия, которую заменила новая сессия той же OIDC сессии (если колбек не смог закрыть
   * её сам), остаётся действующей до ближайшего обновления, то есть не дольше времени жизни access
   * токена. Закрывать её без лока нельзя: идущее параллельно обновление, не найдя сессию, отозвало
   * бы токены, общие с новой сессией. Её кука в браузере уже перезаписана, так что воспользоваться
   * ею можно только запросом, отправленным до замены, или заранее украденной кукой.
   *
   * @param userSessionId ID сессии пользователя.
   * @return Результат актуализации сессии пользователя.
   */
  public OidcActualizeSessionResultDTO actualizeUserSession(String userSessionId) {
    Optional<UserSession> userSessionOpt = this.userSessionService.get(userSessionId);

    if (userSessionOpt.isEmpty()) {
      return OidcActualizeSessionResultDTO.forClosedSession();
    }

    UserSession userSession = userSessionOpt.get();
    Instant nextRefreshSessionDate = this.getNextRefreshSessionDate(userSession);
    boolean needToRefreshSession = nextRefreshSessionDate.isBefore(Instant.now());

    if (!needToRefreshSession && !this.isExpired(userSession)) {
      return OidcActualizeSessionResultDTO.forNotRefreshedSession(nextRefreshSessionDate);
    }

    return this.actualizeUserSessionWithLock(userSessionId);
  }

  // endregion
  // region Private

  /**
   * Актуализирует указанную сессию пользователя с локом.
   *
   * @param userSessionId ID сессии пользователя.
   * @return Результат актуализации сессии пользователя.
   */
  private OidcActualizeSessionResultDTO actualizeUserSessionWithLock(String userSessionId) {
    String lockOwnerToken = SecretUtils.createSecret();
    boolean lockIsAcquired = this.userSessionLockService.acquire(userSessionId, lockOwnerToken);

    if (!lockIsAcquired) {
      return this.actualizeUserSessionWithoutRefresh(userSessionId);
    }

    try {
      return this.actualizeUserSessionWithoutLock(userSessionId);
    } finally {
      this.userSessionLockService.release(userSessionId, lockOwnerToken);
    }
  }

  /**
   * Актуализирует указанную сессию пользователя, не взяв её лок, то есть без обновления.
   *
   * @param userSessionId ID сессии пользователя.
   * @return Результат актуализации сессии пользователя.
   */
  private OidcActualizeSessionResultDTO actualizeUserSessionWithoutRefresh(String userSessionId) {
    Optional<UserSession> userSessionOpt = this.userSessionService.get(userSessionId);

    if (userSessionOpt.isEmpty()) {
      return OidcActualizeSessionResultDTO.forClosedSession();
    }

    UserSession userSession = userSessionOpt.get();
    Instant nextRefreshSessionDate = this.getNextRefreshSessionDate(userSession);

    if (nextRefreshSessionDate.isBefore(Instant.now()) || this.isExpired(userSession)) {
      LOGGER.warn("Failed to acquire user session lock to refresh session");
      return OidcActualizeSessionResultDTO.forUnavailableRefresh();
    }

    return OidcActualizeSessionResultDTO.forNotRefreshedSession(nextRefreshSessionDate);
  }

  /**
   * Актуализирует указанную сессию пользователя без лока.
   *
   * @param userSessionId ID сессии пользователя.
   * @return Результат актуализации сессии пользователя.
   */
  private OidcActualizeSessionResultDTO actualizeUserSessionWithoutLock(String userSessionId) {
    Optional<UserSession> userSessionOpt = this.userSessionService.get(userSessionId);

    if (userSessionOpt.isEmpty()) {
      return OidcActualizeSessionResultDTO.forClosedSession();
    }

    UserSession userSession = userSessionOpt.get();

    if (this.isExpired(userSession)) {
      LOGGER.info("User session reached max lifetime, closing it");
      return this.closeExpiredUserSession(userSessionId, userSession);
    }

    Instant nextRefreshSessionDate = this.getNextRefreshSessionDate(userSession);
    boolean needToRefreshSession = nextRefreshSessionDate.isBefore(Instant.now());

    if (!needToRefreshSession) {
      return OidcActualizeSessionResultDTO.forNotRefreshedSession(nextRefreshSessionDate);
    }

    return this.refreshUserSession(userSessionId, userSession);
  }

  /**
   * Обновляет указанную сессию пользователя.
   *
   * @param userSessionId ID сессии пользователя.
   * @param userSession Сессия пользователя.
   * @return Результат актуализации сессии пользователя.
   */
  private OidcActualizeSessionResultDTO refreshUserSession(
      String userSessionId, UserSession userSession) {
    String oidcSessionId = userSession.getOidcProviderSessionId();

    if (!this.oidcSessionUserSessionService.isBound(oidcSessionId, userSessionId)) {
      LOGGER.warn("User session was replaced by another session, closing it");
      return this.closeReplacedUserSession(userSessionId);
    }

    GetTokensResponseDTO getTokensResponse;

    try {
      getTokensResponse = this.oidcProviderClient.refreshTokens(userSession.getRefreshToken());
    } catch (HttpClientErrorException e) {
      LOGGER.warn("Failed to exchange refresh token on new tokens", e);

      if (HttpStatusCode.valueOf(HttpStatus.BAD_REQUEST.value()).equals(e.getStatusCode())) {
        this.userSessionService.delete(userSessionId);
        this.oidcSessionUserSessionService.deleteIfBound(oidcSessionId, userSessionId);
        return OidcActualizeSessionResultDTO.forClosedSession();
      }

      throw e;
    }

    UserSession refreshedUserSession;
    Instant sessionExpirationDate = Instant.now().plus(this.oidcProperties.getUserSessionTtl());

    try {
      RefreshTokensResponseValidator.Result refreshTokensResponseValidationResult =
          this.refreshTokensResponseValidator.validate(
              getTokensResponse, userSession.getIdToken(), oidcSessionId, userSession.getNonce());
      OidcTokensDTO tokens = OidcTokensDTO.of(refreshTokensResponseValidationResult);
      refreshedUserSession =
          UserSession.of(
              oidcSessionId, tokens, userSession.getNonce(), userSession.getCreatedDate());
      boolean userSessionIsUpdated =
          this.userSessionService.updateIfExists(
              userSessionId, refreshedUserSession, sessionExpirationDate);

      if (!userSessionIsUpdated) {
        LOGGER.warn("User session was closed while its tokens were being refreshed");
        this.revokeTokensQuietly(getTokensResponse);
        return OidcActualizeSessionResultDTO.forClosedSession();
      }
    } catch (HttpClientResponseValidationException e) {
      LOGGER.warn(e.getMessage());
      this.revokeTokensQuietly(getTokensResponse);
      this.userSessionService.delete(userSessionId);
      this.oidcSessionUserSessionService.deleteIfBound(oidcSessionId, userSessionId);
      return OidcActualizeSessionResultDTO.forClosedSession();
    } catch (RuntimeException e) {
      this.revokeTokensQuietly(getTokensResponse);
      throw e;
    }

    boolean oidcSessionBindingIsUpdated =
        this.oidcSessionUserSessionService.updateIfBound(
            oidcSessionId, userSessionId, sessionExpirationDate);

    if (!oidcSessionBindingIsUpdated) {
      LOGGER.warn("User session was replaced while its tokens were being refreshed, closing it");
      return this.closeReplacedUserSession(userSessionId);
    }

    Instant nextDateForTokensRefreshing = this.getNextRefreshSessionDate(refreshedUserSession);

    if (!nextDateForTokensRefreshing.isAfter(Instant.now())) {
      LOGGER.warn(
          "Refreshed tokens expire within reserved time for session refresh ({}), "
              + "so session will be refreshed on every request",
          this.oidcProperties.getReservedTimeForSessionRefresh());
    }

    return OidcActualizeSessionResultDTO.forRefreshedSession(nextDateForTokensRefreshing);
  }

  /**
   * Закрывает сессию пользователя, достигшую максимального времени жизни.
   *
   * <p>Вызывается под локом сессии. Токены сессии отзываются: иначе offline токен остался бы
   * действующим у провайдера.<br>
   * Если OIDC сессия связана с другой сессией пользователя, значит, эту сессию заменила новая
   * сессия той же OIDC сессии: она закрывается как заменённая, без отзыва токенов, потому что они
   * выданы той же сессии клиента на провайдере, что и токены новой сессии, и их отзыв завершил бы и
   * её. Отсутствующая связка, как и при выходе, не мешает отзыву.
   *
   * @param userSessionId ID сессии пользователя.
   * @param userSession Сессия пользователя.
   * @return Результат актуализации сессии пользователя.
   */
  private OidcActualizeSessionResultDTO closeExpiredUserSession(
      String userSessionId, UserSession userSession) {
    String oidcSessionId = userSession.getOidcProviderSessionId();
    boolean userSessionIsReplaced =
        this.oidcSessionUserSessionService
            .getUserSessionId(oidcSessionId)
            .filter((String boundUserSessionId) -> !boundUserSessionId.equals(userSessionId))
            .isPresent();

    if (userSessionIsReplaced) {
      LOGGER.info("User session reached max lifetime and was replaced, keeping its tokens");
      return this.closeReplacedUserSession(userSessionId);
    }

    this.userSessionService.delete(userSessionId);
    this.oidcSessionUserSessionService.deleteIfBound(oidcSessionId, userSessionId);
    this.oidcProviderClient.revokeTokensQuietly(
        userSession.getRefreshToken(), userSession.getAccessToken());
    return OidcActualizeSessionResultDTO.forClosedSession();
  }

  /**
   * Закрывает сессию пользователя, которую заменила другая сессия той же OIDC сессии.
   *
   * <p>Вызывается под локом сессии. Токены не отзываются: они выданы той же сессии клиента на
   * провайдере, что и токены заменившей сессии, и их отзыв может завершить и её.
   *
   * @param userSessionId ID сессии пользователя.
   * @return Результат актуализации сессии пользователя.
   */
  private OidcActualizeSessionResultDTO closeReplacedUserSession(String userSessionId) {
    this.userSessionService.delete(userSessionId);
    return OidcActualizeSessionResultDTO.forClosedSession();
  }

  /**
   * Отзывает токены из ответа провайдера, логируя ошибки вместо их выброса.
   *
   * @param getTokensResponse Ответ провайдера на запрос на обновление токенов.
   */
  private void revokeTokensQuietly(GetTokensResponseDTO getTokensResponse) {
    this.oidcProviderClient.revokeTokensQuietly(
        getTokensResponse.getRefreshToken(), getTokensResponse.getAccessToken());
  }

  /**
   * Проверяет, достигла ли сессия пользователя максимального времени жизни.
   *
   * @param userSession Сессия пользователя.
   * @return Достигла ли сессия максимального времени жизни?
   */
  private boolean isExpired(UserSession userSession) {
    Instant maxExpirationDate =
        userSession.getCreatedDate().plus(this.oidcProperties.getUserSessionMaxLifetime());
    return !maxExpirationDate.isAfter(Instant.now());
  }

  /**
   * Получает дату, когда нужно обновить сессию.
   *
   * @param userSession Сессия пользователя.
   * @return Дата, когда нужно обновить сессию.
   */
  private Instant getNextRefreshSessionDate(UserSession userSession) {
    Instant minTokenExpiresDate =
        ObjectUtils.min(
            userSession.getAccessTokenExpiresDate(), userSession.getIdTokenExpiresDate());
    return minTokenExpiresDate.minus(this.oidcProperties.getReservedTimeForSessionRefresh());
  }

  // endregion
}
