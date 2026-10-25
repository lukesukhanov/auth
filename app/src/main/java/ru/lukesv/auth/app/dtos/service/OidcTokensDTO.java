package ru.lukesv.login.app.dtos.service;

import java.time.Duration;
import lombok.AccessLevel;
import lombok.Builder;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import ru.lukesv.login.app.clients.validators.GetTokensByAuthorizationCodeResponseValidator;
import ru.lukesv.login.app.clients.validators.RefreshTokensResponseValidator;

/** OIDC токены. */
@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
@Builder(access = AccessLevel.PRIVATE)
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
    return OidcTokensDTO.builder()
        .accessToken(getTokensByAuthorizationCodeValidationResult.getAccessToken())
        .accessTokenTtl(getTokensByAuthorizationCodeValidationResult.getAccessTokenTtl())
        .idToken(getTokensByAuthorizationCodeValidationResult.getIdToken())
        .refreshToken(getTokensByAuthorizationCodeValidationResult.getRefreshToken())
        .build();
  }

  public static OidcTokensDTO of(
      RefreshTokensResponseValidator.Result refreshTokensResponseValidationResult) {
    return OidcTokensDTO.builder()
        .accessToken(refreshTokensResponseValidationResult.getAccessToken())
        .accessTokenTtl(refreshTokensResponseValidationResult.getAccessTokenTtl())
        .idToken(refreshTokensResponseValidationResult.getIdToken())
        .refreshToken(refreshTokensResponseValidationResult.getRefreshToken())
        .build();
  }

  // endregion
}
