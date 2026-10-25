package ru.lukesv.auth.app.managers;

import java.time.Instant;
import java.util.Optional;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.stereotype.Service;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.util.UriComponentsBuilder;
import ru.lukesv.login.app.clients.OidcProviderClient;
import ru.lukesv.login.app.clients.validators.GetTokensByAuthorizationCodeResponseValidator;
import ru.lukesv.login.app.dtos.response.GetTokensResponseDTO;
import ru.lukesv.login.app.dtos.results.OidcCallbackResultDTO;
import ru.lukesv.login.app.dtos.service.OidcTokensDTO;
import ru.lukesv.login.app.enums.OidcCallbackError;
import ru.lukesv.login.app.models.redis.OidcProcess;
import ru.lukesv.login.app.models.redis.UserSession;
import ru.lukesv.login.app.properties.OidcProperties;
import ru.lukesv.login.app.services.OidcProcessService;
import ru.lukesv.login.app.services.OidcSessionUserSessionService;
import ru.lukesv.login.app.services.UserSessionLockService;
import ru.lukesv.login.app.services.UserSessionService;
import ru.lukesv.shared.exceptions.HttpClientResponseValidationException;
import ru.lukesv.shared.utils.SecretUtils;

/** Менеджер для обработки колбека от OIDC провайдера. */
@Service
@Slf4j
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
public class OidcCallbackManager {
  // region Dependencies

  private final GetTokensByAuthorizationCodeResponseValidator
      getTokensByAuthorizationCodeResponseValidator;

  private final OidcProcessService oidcProcessService;

  private final OidcProperties oidcProperties;

  private final OidcProviderClient oidcProviderClient;

  private final OidcSessionUserSessionService oidcSessionUserSessionService;

  private final UserSessionLockService userSessionLockService;

  private final UserSessionService userSessionService;

  // endregion
  // region Public

  /**
   * Обрабатывает колбек от OIDC провайдера.
   *
   * <p>Колбек без {@code state}, с неизвестным {@code state} или без куки процесса OIDC, которым он
   * начат, ничего не меняет: так колбек из чужого браузера, в том числе с ошибкой, не может
   * прервать легитимный вход.<br>
   * Иначе процесс OIDC забирается из хранилища (атомарно читается и удаляется) до обмена кода
   * авторизации, при любом исходе: повторный колбек с тем же {@code state} (например, параллельный)
   * его уже не найдёт и не обменяет код второй раз.<br>
   * Если сессия не создана, пользователь отправляется на исходный URL для редиректа (или, если
   * процесс OIDC не найден или чужой, на URL для редиректа по умолчанию) с ошибкой входа в
   * параметре запроса {@link OidcCallbackError#QUERY_PARAM}. Это касается и непредвиденных сбоев:
   * они логируются, а пользователь получает {@link OidcCallbackError#SERVER_ERROR} вместо ответа
   * 500.
   *
   * @param state Строка, связывающая OIDC процесс и колбек от OIDC провайдера.
   * @param oidcProcessIdFromCookie ID процесса OIDC, переданный в куке.
   * @param authorizationCode Код авторизации.
   * @param error Ошибка.
   * @return Результат обработки колбека от OIDC провайдера.
   */
  public OidcCallbackResultDTO processCallback(
      @Nullable String state,
      @Nullable String oidcProcessIdFromCookie,
      @Nullable String authorizationCode,
      @Nullable String error) {
    if (state == null) {
      return this.forNotCreatedSession(
          this.oidcProperties.getDefaultUserRedirectUrl(), OidcCallbackError.UNKNOWN_LOGIN);
    }

    if (oidcProcessIdFromCookie == null) {
      return this.forNotCreatedSession(
          this.oidcProperties.getDefaultUserRedirectUrl(), OidcCallbackError.UNKNOWN_LOGIN);
    }

    Optional<OidcProcess> oidcProcessOpt;

    try {
      oidcProcessOpt = this.oidcProcessService.getAndDelete(state, oidcProcessIdFromCookie);
    } catch (RuntimeException e) {
      LOGGER.error("Failed to process OIDC callback", e);
      return this.forNotCreatedSession(
          this.oidcProperties.getDefaultUserRedirectUrl(), OidcCallbackError.SERVER_ERROR);
    }

    if (oidcProcessOpt.isEmpty()) {
      return this.forNotCreatedSession(
          this.oidcProperties.getDefaultUserRedirectUrl(), OidcCallbackError.UNKNOWN_LOGIN);
    }

    OidcProcess oidcProcess = oidcProcessOpt.get();

    try {
      return this.processCallbackOfOidcProcess(authorizationCode, error, oidcProcess);
    } catch (RuntimeException e) {
      LOGGER.error("Failed to process OIDC callback", e);
      return this.forNotCreatedSession(
          oidcProcess.getRedirectUrl(), OidcCallbackError.SERVER_ERROR);
    }
  }

  // endregion
  // region Private

  /**
   * Обрабатывает колбек от OIDC провайдера для забранного процесса OIDC этого браузера.
   *
   * @param authorizationCode Код авторизации.
   * @param error Ошибка.
   * @param oidcProcess Процесс OIDC.
   * @return Результат обработки колбека от OIDC провайдера.
   */
  private OidcCallbackResultDTO processCallbackOfOidcProcess(
      @Nullable String authorizationCode, @Nullable String error, OidcProcess oidcProcess) {
    if (error != null) {
      return this.forNotCreatedSession(
          oidcProcess.getRedirectUrl(), OidcCallbackError.ofProviderError(error));
    }

    if (authorizationCode == null) {
      LOGGER.warn("OIDC provider callback contains neither authorization code nor error");
      return this.forNotCreatedSession(
          oidcProcess.getRedirectUrl(), OidcCallbackError.PROVIDER_ERROR);
    }

    return this.processPositiveCallback(authorizationCode, oidcProcess);
  }

  /**
   * Обрабатывает положительный колбек от OIDC провайдера.
   *
   * @param authorizationCode Код авторизации.
   * @param oidcProcess Процесс OIDC.
   * @return Результат обработки колбека от OIDC провайдера.
   */
  private OidcCallbackResultDTO processPositiveCallback(
      String authorizationCode, OidcProcess oidcProcess) {
    GetTokensResponseDTO getTokensResponse;

    try {
      getTokensResponse =
          this.oidcProviderClient.getTokensByAuthorizationCode(
              authorizationCode, oidcProcess.getCodeVerifier());
    } catch (HttpClientErrorException e) {
      LOGGER.warn("Failed to exchange authorization code on tokens", e);

      if (HttpStatusCode.valueOf(HttpStatus.BAD_REQUEST.value()).equals(e.getStatusCode())) {
        return this.forNotCreatedSession(
            oidcProcess.getRedirectUrl(), OidcCallbackError.LOGIN_FAILED);
      }

      throw e;
    }

    try {
      return this.createUserSessionByTokensResponse(oidcProcess, getTokensResponse);
    } catch (HttpClientResponseValidationException e) {
      LOGGER.warn(e.getMessage());
      this.revokeTokensQuietly(getTokensResponse);
      return this.forNotCreatedSession(
          oidcProcess.getRedirectUrl(), OidcCallbackError.LOGIN_FAILED);
    } catch (RuntimeException e) {
      this.revokeTokensQuietly(getTokensResponse);
      throw e;
    }
  }

  /**
   * Создаёт сессию пользователя по ответу провайдера на обмен кода авторизации на токены.
   *
   * @param oidcProcess Процесс OIDC.
   * @param getTokensResponse Ответ провайдера на запрос на обмен кода авторизации на токены.
   * @return Результат обработки колбека от OIDC провайдера.
   * @throws HttpClientResponseValidationException Если ответ провайдера не прошёл валидацию.
   */
  private OidcCallbackResultDTO createUserSessionByTokensResponse(
      OidcProcess oidcProcess, GetTokensResponseDTO getTokensResponse)
      throws HttpClientResponseValidationException {
    GetTokensByAuthorizationCodeResponseValidator.Result
        getTokensByAuthorizationCodeValidationResult =
            this.getTokensByAuthorizationCodeResponseValidator.validate(
                getTokensResponse, oidcProcess.getNonce());
    OidcTokensDTO tokens = OidcTokensDTO.of(getTokensByAuthorizationCodeValidationResult);
    String userSessionId =
        this.createUserSession(
            tokens,
            getTokensByAuthorizationCodeValidationResult.getOidcSessionId(),
            oidcProcess.getNonce());
    return OidcCallbackResultDTO.forCreatedSession(userSessionId, oidcProcess.getRedirectUrl());
  }

  /**
   * Создаёт сессию пользователя.
   *
   * <p>Закрывается только прежняя сессия той же OIDC сессии (найденная по связке). Прежнюю сессию с
   * другой OIDC сессией в том же браузере (например, вход другим пользователем в соседней вкладке)
   * колбек не видит: кука сессии пользователя с {@code SameSite=Strict} в межсайтовый колбек от
   * провайдера не приходит. Её кука перезаписывается новой, а сама она остаётся без владельца и
   * истекает сама: в redis по скользящему времени жизни, у провайдера по его лимитам offline
   * сессии, а если её завершат на провайдере раньше — по back-channel logout. Использовать её можно
   * только с заранее украденной кукой и не дольше максимального времени жизни сессии.<br>
   * Записи связки и сессии не атомарны. Если после замены связки запись не удалась, токены нового
   * входа отзываются, а прежняя сессия той же OIDC сессии тоже теряется: связка уже указывает не на
   * неё, а её токены выданы той же сессии клиента на провайдере, что и отозванные, так что она
   * закроется на ближайшем обновлении. Это возможно только при входе в двух вкладках и сбое
   * хранилища в момент колбека; пользователю достаточно войти заново, токены при этом не утекают.
   *
   * @param tokens Токены.
   * @param oidcSessionId ID OIDC сессии.
   * @param nonce Строка, связывающая исходный процесс OIDC с ID токеном.
   * @return ID созданной сессии пользователя.
   */
  private String createUserSession(OidcTokensDTO tokens, String oidcSessionId, String nonce) {
    String userSessionId = SecretUtils.createSecret();
    Instant now = Instant.now();
    Instant sessionExpirationDate = now.plus(this.oidcProperties.getUserSessionTtl());
    UserSession userSession = UserSession.of(oidcSessionId, tokens, nonce, now);
    Optional<String> replacedUserSessionId =
        this.oidcSessionUserSessionService.replace(
            oidcSessionId, userSessionId, sessionExpirationDate);
    this.userSessionService.create(userSessionId, userSession, sessionExpirationDate);
    replacedUserSessionId.ifPresent(this::closeReplacedUserSession);
    return userSessionId;
  }

  /**
   * Закрывает сессию пользователя, которую заменила новая сессия той же OIDC сессии.
   *
   * <p>OIDC сессия живёт в куке провайдера в одном браузере, а новая кука сессии пользователя в том
   * же браузере перезаписала куку заменённой сессии, поэтому заменённой сессией больше никто не
   * пользуется.<br>
   * Токены заменённой сессии не отзываются: они выданы той же сессии клиента на провайдере, и их
   * отзыв может завершить и новую сессию.<br>
   * Берёт лок заменённой сессии, чтобы дождаться идущего обновления её токенов: иначе обновление,
   * не найдя сессию, отзовёт новые токены. Если лок взять не удалось, заменённая сессия закроется
   * сама при ближайшем обновлении токенов, увидев, что связка указывает на другую сессию.
   *
   * @param replacedUserSessionId ID заменённой сессии пользователя.
   */
  private void closeReplacedUserSession(String replacedUserSessionId) {
    String lockOwnerToken = SecretUtils.createSecret();
    boolean lockIsAcquired =
        this.userSessionLockService.acquire(replacedUserSessionId, lockOwnerToken);

    if (!lockIsAcquired) {
      LOGGER.warn(
          "Failed to acquire lock of replaced user session, leaving it to close on refresh");
      return;
    }

    try {
      this.userSessionService.delete(replacedUserSessionId);
    } finally {
      this.userSessionLockService.release(replacedUserSessionId, lockOwnerToken);
    }
  }

  /**
   * Создаёт результат обработки колбека, при котором сессия пользователя не создана.
   *
   * @param redirectUrl URL для редиректа пользователя.
   * @param error Ошибка входа.
   * @return Результат обработки колбека от OIDC провайдера.
   */
  private OidcCallbackResultDTO forNotCreatedSession(String redirectUrl, OidcCallbackError error) {
    String redirectUrlWithError =
        UriComponentsBuilder.fromUriString(redirectUrl)
            .replaceQueryParam(OidcCallbackError.QUERY_PARAM, error.getCode())
            .build()
            .toUriString();
    return OidcCallbackResultDTO.forNotCreatedSession(redirectUrlWithError);
  }

  /**
   * Отзывает токены из ответа провайдера, логируя ошибки вместо их выброса.
   *
   * @param getTokensResponse Ответ провайдера на запрос на обмен кода авторизации на токены.
   */
  private void revokeTokensQuietly(GetTokensResponseDTO getTokensResponse) {
    this.oidcProviderClient.revokeTokensQuietly(
        getTokensResponse.getRefreshToken(), getTokensResponse.getAccessToken());
  }

  // endregion
}
