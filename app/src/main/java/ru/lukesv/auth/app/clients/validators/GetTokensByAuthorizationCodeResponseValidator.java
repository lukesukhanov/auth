package ru.lukesv.auth.app.clients.validators;

import com.nimbusds.jwt.JWTClaimsSet;
import java.text.ParseException;
import java.time.Duration;
import java.util.Objects;
import lombok.AccessLevel;
import lombok.Builder;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import ru.lukesv.login.app.dtos.response.GetTokensResponseDTO;
import ru.lukesv.login.app.dtos.results.ValidateIdTokenResultDTO;
import ru.lukesv.shared.constants.JwtClaims;
import ru.lukesv.shared.exceptions.HttpClientResponseValidationException;

/** Валидатор ответа OIDC провайдера на запрос на обмен кода авторизации на токены. */
@Service
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
public class GetTokensByAuthorizationCodeResponseValidator {
  // region Dependencies

  private final IdTokenValidator idTokenValidator;

  // endregion
  // region Public

  /**
   * Валидирует ответ OIDC провайдера на запрос на обмен кода авторизации на токены.
   *
   * <ul>
   *   <li>В теле ответа указан access токен.
   *   <li>В теле ответа указано время жизни в секундах access токена.
   *   <li>В теле ответа указан ID токен.
   *   <li>В теле ответа указан refresh токен.
   *   <li>Указан корректный ID токен.
   * </ul>
   *
   * @param responseBody Тело ответа.
   * @param expectedNonce Ожидаемое значение клейма nonce ID токена.
   * @return Результат валидации.
   * @throws HttpClientResponseValidationException В случае ошибки валидации.
   */
  public Result validate(GetTokensResponseDTO responseBody, String expectedNonce)
      throws HttpClientResponseValidationException {
    String accessToken = this.requireAccessTokenSpecified(responseBody);
    Duration accessTokenTtl = this.requireAccessTokenTtlSpecified(responseBody);
    String idToken = this.requireIdTokenSpecified(responseBody);
    String refreshToken = this.requireRefreshTokenSpecified(responseBody);
    String oidcSessionId = this.requireCorrectIdToken(idToken, expectedNonce);
    return Result.of(accessToken, accessTokenTtl, idToken, refreshToken, oidcSessionId);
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
              + "for request of tokens by authorization code");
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
              + "for request of tokens by authorization code");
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
              + "for request of tokens by authorization code");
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
              + "for request of tokens by authorization code");
    }

    return responseBody.getRefreshToken();
  }

  /**
   * Проверяет корректность ID токена.
   *
   * <ul>
   *   <li>Подпись и содержимое ID токена корректны.
   *   <li>В ID токене указан корректное значение клейма nonce.
   *   <li>В ID токене указан клейм sid.
   * </ul>
   *
   * @param idToken ID токен.
   * @param expectedNonce Ожидаемое значение клейма nonce ID токена.
   * @return ID OIDC сессии (значение клейма sid).
   * @throws HttpClientResponseValidationException В случае ошибки валидации.
   */
  private String requireCorrectIdToken(String idToken, String expectedNonce)
      throws HttpClientResponseValidationException {
    JWTClaimsSet idTokenClaims = this.requireCorrectIdTokenSignatureAndContent(idToken);
    this.requireCorrectNonceClaimInIdToken(idTokenClaims, expectedNonce);
    return this.requireStringClaimSpecifiedInIdToken(idTokenClaims, JwtClaims.SID);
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
   * Проверяет корректность клейма nonce ID токена.
   *
   * @param idTokenClaims Клеймы ID токена.
   * @param expectedNonce Ожидаемое значение клейма nonce ID токена.
   * @throws HttpClientResponseValidationException В случае ошибки валидации.
   */
  private void requireCorrectNonceClaimInIdToken(JWTClaimsSet idTokenClaims, String expectedNonce)
      throws HttpClientResponseValidationException {
    String nonceFromIdToken =
        this.requireStringClaimSpecifiedInIdToken(idTokenClaims, JwtClaims.NONCE);

    if (!expectedNonce.equals(nonceFromIdToken)) {
      throw new HttpClientResponseValidationException("Incorrect 'nonce' claim value in ID token");
    }
  }

  /**
   * Проверяет, что в ID токене указан текстовый клейм.
   *
   * @param idTokenClaims Клеймы ID токена.
   * @param claimName Название клейма.
   * @return Значение клейма.
   * @throws HttpClientResponseValidationException В случае ошибки валидации.
   */
  private String requireStringClaimSpecifiedInIdToken(JWTClaimsSet idTokenClaims, String claimName)
      throws HttpClientResponseValidationException {
    String claimValue;

    try {
      claimValue = idTokenClaims.getStringClaim(claimName);
    } catch (ParseException e) {
      throw new HttpClientResponseValidationException(
          "ID token has non-string value for claim '%s'".formatted(claimName));
    }

    if (claimValue == null) {
      throw new HttpClientResponseValidationException(
          "ID token doesn't contain claim '%s'".formatted(claimName));
    }

    return claimValue;
  }

  // endregion
  // region Types

  /** Результат валидации ответа OIDC провайдера на запрос на обмен кода авторизации на токены. */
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

    /** ID OIDC сессии (значение клейма sid ID токена). */
    private final String oidcSessionId;

    // endregion
    // region Factories

    private static Result of(
        String accessToken,
        Duration accessTokenTtl,
        String idToken,
        String refreshToken,
        String oidcSessionId) {
      return Result.builder()
          .accessToken(accessToken)
          .accessTokenTtl(accessTokenTtl)
          .idToken(idToken)
          .refreshToken(refreshToken)
          .oidcSessionId(oidcSessionId)
          .build();
    }

    // endregion
  }

  // endregion
}
