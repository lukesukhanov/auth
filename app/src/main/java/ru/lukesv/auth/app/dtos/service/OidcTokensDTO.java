package ru.lukesv.auth.app.dtos.service;

import java.time.Duration;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import ru.lukesv.auth.app.clients.validators.GetTokensByAuthorizationCodeResponseValidator;
import ru.lukesv.auth.app.clients.validators.RefreshTokensResponseValidator;

/** OIDC токены. */
@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
@Getter
public final class OidcTokensDTO {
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

  public static OidcTokensDTO of(
      GetTokensByAuthorizationCodeResponseValidator.Result
          getTokensByAuthorizationCodeValidationResult) {
    return new OidcTokensDTO(
        getTokensByAuthorizationCodeValidationResult.getAccessToken(),
        getTokensByAuthorizationCodeValidationResult.getAccessTokenTtl(),
        getTokensByAuthorizationCodeValidationResult.getIdToken(),
        getTokensByAuthorizationCodeValidationResult.getRefreshToken());
  }

  public static OidcTokensDTO of(
      RefreshTokensResponseValidator.Result refreshTokensResponseValidationResult) {
    return new OidcTokensDTO(
        refreshTokensResponseValidationResult.getAccessToken(),
        refreshTokensResponseValidationResult.getAccessTokenTtl(),
        refreshTokensResponseValidationResult.getIdToken(),
        refreshTokensResponseValidationResult.getRefreshToken());
  }

  // endregion
}
