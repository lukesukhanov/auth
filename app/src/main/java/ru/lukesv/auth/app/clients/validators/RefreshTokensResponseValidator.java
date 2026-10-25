package ru.lukesv.auth.app.clients.validators;

import com.nimbusds.jwt.JWTClaimsSet;
import java.text.ParseException;
import java.time.Duration;
import java.util.Objects;
import java.util.Optional;
import lombok.AccessLevel;
import lombok.Builder;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import ru.lukesv.login.app.dtos.response.GetTokensResponseDTO;
import ru.lukesv.login.app.dtos.results.ValidateIdTokenResultDTO;
import ru.lukesv.shared.constants.JwtClaims;
import ru.lukesv.shared.exceptions.HttpClientResponseValidationException;
import ru.lukesv.shared.utils.JwtUtils;

/** Валидатор ответа OIDC провайдера на запрос на обмен refresh токена на новые токены. */
@Service
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
public class RefreshTokensResponseValidator {
  // region Dependencies

  private final IdTokenValidator idTokenValidator;

  // endregion
  // region Public

  /**
   * Валидирует ответ OIDC провайдера на запрос на обмен refresh токена на новые токены.
   *
   * <ul>
   *   <li>В теле ответа указан access токен.
   *   <li>В теле ответа указано время жизни в секундах access токена.
   *   <li>В теле ответа указан refresh токен.
   *   <li>В теле ответа указан корректный ID токен.
   * </ul>
   *
   * @param responseBody Тело ответа.
   * @param previousIdToken Предыдущий ID токен.
   * @param oidcSessionId ID OIDC сессии (клейм sid), сохранённый в сессии пользователя.
   * @param nonce Строка, связывающая исходный процесс OIDC с ID токеном.
   * @return Результат валидации.
   * @throws HttpClientResponseValidationException В случае ошибки валидации.
   */
  public Result validate(
      GetTokensResponseDTO responseBody, String previousIdToken, String oidcSessionId, String nonce)
      throws HttpClientResponseValidationException {
    String accessToken = this.requireAccessTokenSpecified(responseBody);
    Duration accessTokenTtl = this.requireAccessTokenTtlSpecified(responseBody);
    String refreshToken = this.requireRefreshTokenSpecified(responseBody);
    String newIdToken =
        this.requireCorrectIdToken(responseBody, previousIdToken, oidcSessionId, nonce);
    return Result.of(accessToken, accessTokenTtl, newIdToken, refreshToken);
  }

  // endregion
  // region Private

  /**
   * Проверяет, что в теле ответа указан access токен.
   *
   * @param responseBody Тело ответа.
   * @return Access токен.
   * @throws HttpClientResponseValidationException В случае ошибки валидации.
   */
  private String requireAccessTokenSpecified(GetTokensResponseDTO responseBody)
      throws HttpClientResponseValidationException {

    if (responseBody.getAccessToken() == null) {
      throw new HttpClientResponseValidationException(
          "Access token is not specified by OIDC provider in response body "
              + "for refresh tokens request");
    }

    return responseBody.getAccessToken();
  }

  /**
   * Проверяет, что в теле ответа указано время жизни в секундах access токена.
   *
   * @param responseBody Тело ответа.
   * @return Время жизни access токена.
   * @throws HttpClientResponseValidationException В случае ошибки валидации.
   */
  private Duration requireAccessTokenTtlSpecified(GetTokensResponseDTO responseBody)
      throws HttpClientResponseValidationException {

    if (responseBody.getAccessTokenTtlInSeconds() == null) {
      throw new HttpClientResponseValidationException(
          "Access token TTL is not specified by OIDC provider in response body "
              + "for refresh tokens request");
    }

    return Duration.ofSeconds(responseBody.getAccessTokenTtlInSeconds());
  }

  /**
   * Проверяет, что в теле ответа указан ID токен.
   *
   * @param responseBody Тело ответа.
   * @return ID токен.
   * @throws HttpClientResponseValidationException В случае ошибки валидации.
   */
  private String requireIdTokenSpecified(GetTokensResponseDTO responseBody)
      throws HttpClientResponseValidationException {

    if (responseBody.getIdToken() == null) {
      throw new HttpClientResponseValidationException(
          "ID token is not specified by OIDC provider in response body "
              + "for refresh tokens request");
    }

    return responseBody.getIdToken();
  }

  /**
   * Проверяет, что в теле ответа указан refresh токен.
   *
   * @param responseBody Тело ответа.
   * @return Refresh токен.
   * @throws HttpClientResponseValidationException В случае ошибки валидации.
   */
  private String requireRefreshTokenSpecified(GetTokensResponseDTO responseBody)
      throws HttpClientResponseValidationException {

    if (responseBody.getRefreshToken() == null) {
      throw new HttpClientResponseValidationException(
          "Refresh token is not specified by OIDC provider in response body "
              + "for refresh tokens request");
    }

    return responseBody.getRefreshToken();
  }

  /**
   * Проверяет корректность ID токена.
   *
   * <ul>
   *   <li>В теле ответа указан ID токен.
   *   <li>Подпись и содержимое ID токена корректны.
   *   <li>В ID токене указан корректный клейм sub.
   *   <li>В ID токене указан клейм sid, совпадающий с сохранённым в сессии пользователя.
   *   <li>В ID токене указан корректный клейм nonce.
   * </ul>
   *
   * @param responseBody Тело ответа.
   * @param previousIdToken Предыдущий ID токен.
   * @param oidcSessionId ID OIDC сессии (клейм sid), сохранённый в сессии пользователя.
   * @param nonce Строка, связывающая исходный процесс OIDC с ID токеном.
   * @return Новый ID токен.
   * @throws HttpClientResponseValidationException В случае ошибки валидации.
   */
  private String requireCorrectIdToken(
      GetTokensResponseDTO responseBody, String previousIdToken, String oidcSessionId, String nonce)
      throws HttpClientResponseValidationException {
    String newIdToken = this.requireIdTokenSpecified(responseBody);
    JWTClaimsSet newIdTokenClaims = this.requireCorrectIdTokenSignatureAndContent(newIdToken);
    JWTClaimsSet previousIdTokenClaims = JwtUtils.parseJwtUnverified(previousIdToken);
    this.requireCorrectSubInNewIdToken(newIdTokenClaims, previousIdTokenClaims);
    this.requireCorrectSidInNewIdToken(newIdTokenClaims, oidcSessionId);
    this.requireCorrectNonceInNewIdToken(newIdTokenClaims, nonce);
    return newIdToken;
  }

  /**
   * Проверяет корректность подписи и содержимого ID токена.
   *
   * @param idToken ID токен.
   * @return Клеймы ID токена.
   * @throws HttpClientResponseValidationException В случае ошибки валидации.
   */
  private JWTClaimsSet requireCorrectIdTokenSignatureAndContent(String idToken)
      throws HttpClientResponseValidationException {
    ValidateIdTokenResultDTO validateIdTokenResult = this.idTokenValidator.validate(idToken);

    if (validateIdTokenResult.validationFailed()) {
      throw new HttpClientResponseValidationException("Incorrect ID token signature or content");
    }

    return Objects.requireNonNull(validateIdTokenResult.getClaims(), "idTokenClaims");
  }

  /**
   * Проверяет корректность клейма sub в новом ID токене.
   *
   * <ul>
   *   <li>В новом ID токене указан клейм sub.
   *   <li>В новом и предыдущем ID токенах указано одно и то же значение клейма sub.
   * </ul>
   *
   * @param newIdTokenClaims Клеймы нового ID токена.
   * @param previousIdTokenClaims Клеймы предыдущего ID токена.
   * @throws HttpClientResponseValidationException В случае ошибки валидации.
   */
  private void requireCorrectSubInNewIdToken(
      JWTClaimsSet newIdTokenClaims, JWTClaimsSet previousIdTokenClaims)
      throws HttpClientResponseValidationException {
    String newSub = this.requireSubSpecifiedInIdToken(newIdTokenClaims);
    this.requireSameSubInNewAndPreviousIdTokens(newSub, previousIdTokenClaims);
  }

  /**
   * Проверяет, что в ID токене указан клейм sub.
   *
   * @param idTokenClaims Клеймы ID токена.
   * @return Значение клейма sub.
   * @throws HttpClientResponseValidationException В случае ошибки валидации.
   */
  private String requireSubSpecifiedInIdToken(JWTClaimsSet idTokenClaims)
      throws HttpClientResponseValidationException {
    String sub = idTokenClaims.getSubject();

    if (sub == null) {
      throw new HttpClientResponseValidationException("ID token doesn't contain claim 'sub'");
    }

    return sub;
  }

  /**
   * Проверяет, что в новом и предыдущем ID токенах указано одно и то же значение клейма sub.
   *
   * @param newIdTokenSub Значение клейма sub в новом ID токене.
   * @param previousIdTokenClaims Клеймы предыдущего ID токена.
   * @throws HttpClientResponseValidationException В случае ошибки валидации.
   */
  private void requireSameSubInNewAndPreviousIdTokens(
      String newIdTokenSub, JWTClaimsSet previousIdTokenClaims)
      throws HttpClientResponseValidationException {
    if (!newIdTokenSub.equals(previousIdTokenClaims.getSubject())) {
      throw new HttpClientResponseValidationException(
          "New and previous ID tokens have different values for claim 'sub'");
    }
  }

  /**
   * Проверяет корректность клейма sid в новом ID токене.
   *
   * <ul>
   *   <li>В новом ID токене указан текстовый клейм sid.
   *   <li>Значение клейма sid совпадает с сохранённым в сессии пользователя.
   * </ul>
   *
   * @param newIdTokenClaims Клеймы нового ID токена.
   * @param oidcSessionId ID OIDC сессии (клейм sid), сохранённый в сессии пользователя.
   * @throws HttpClientResponseValidationException В случае ошибки валидации.
   */
  private void requireCorrectSidInNewIdToken(JWTClaimsSet newIdTokenClaims, String oidcSessionId)
      throws HttpClientResponseValidationException {
    String newSid = this.requireSidSpecifiedInIdToken(newIdTokenClaims);

    if (!newSid.equals(oidcSessionId)) {
      throw new HttpClientResponseValidationException(
          "New ID token and user session have different values for claim 'sid'");
    }
  }

  /**
   * Проверяет, что в ID токене указан текстовый клейм sid.
   *
   * @param idTokenClaims Клеймы ID токена.
   * @return Значение клейма sid.
   * @throws HttpClientResponseValidationException В случае ошибки валидации.
   */
  private String requireSidSpecifiedInIdToken(JWTClaimsSet idTokenClaims)
      throws HttpClientResponseValidationException {
    String sid;

    try {
      sid = idTokenClaims.getStringClaim(JwtClaims.SID);
    } catch (ParseException e) {
      throw new HttpClientResponseValidationException(
          "ID token has non-string value for claim 'sid'");
    }

    if (sid == null) {
      throw new HttpClientResponseValidationException("ID token doesn't contain claim 'sid'");
    }

    return sid;
  }

  /**
   * Проверяет, что если в новом ID токене указан клейм nonce, то он совпадает с исходным значением
   * nonce.
   *
   * @param newIdTokenClaims Клеймы нового ID токена.
   * @param nonce Строка, связывающая исходный процесс OIDC с ID токеном.
   * @throws HttpClientResponseValidationException В случае ошибки валидации.
   */
  private void requireCorrectNonceInNewIdToken(JWTClaimsSet newIdTokenClaims, String nonce)
      throws HttpClientResponseValidationException {
    Optional<String> newIdTokenNonce = JwtUtils.parseStringClaim(newIdTokenClaims, JwtClaims.NONCE);

    if (newIdTokenNonce.isEmpty()) {
      return;
    }

    if (!newIdTokenNonce.get().equals(nonce)) {
      throw new HttpClientResponseValidationException(
          "ID token has incorrect value for claim 'nonce'");
    }
  }

  // endregion
  // region Types

  /**
   * Результат валидации ответа OIDC провайдера на запрос на обмен refresh токена на новые токены.
   */
  @RequiredArgsConstructor(access = AccessLevel.PRIVATE)
  @Builder(access = AccessLevel.PRIVATE)
  @Getter
  public static final class Result {
    // region Fields

    /** Access токен. */
    private final String accessToken;

    /** Время жизни access токена. */
    private final Duration accessTokenTtl;

    /** ID токен. */
    private final String idToken;

    /** Refresh токен. */
    private final String refreshToken;

    // endregion
    // region Factories

    private static Result of(
        String accessToken, Duration accessTokenTtl, String idToken, String refreshToken) {
      return Result.builder()
          .accessToken(accessToken)
          .accessTokenTtl(accessTokenTtl)
          .idToken(idToken)
          .refreshToken(refreshToken)
          .build();
    }

    // endregion
  }

  // endregion
}
