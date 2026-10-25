package ru.lukesv.auth.app.models.redis;

import java.time.Instant;
import lombok.AccessLevel;
import lombok.Builder;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import ru.lukesv.login.app.dtos.service.OidcTokensDTO;
import ru.lukesv.shared.utils.JwtUtils;

/** Сессия пользователя. */
@RequiredArgsConstructor
@Builder(access = AccessLevel.PRIVATE)
@Getter
public final class UserSession {
  // region Fields

  /**
   * ID сессии пользователя у OIDC провайдера, на основе которой открыта текущая сессия
   * пользователя.
   */
  private final String oidcProviderSessionId;

  /** Access токен. */
  private final String accessToken;

  /** Дата истечения срока жизни access токена. */
  private final Instant accessTokenExpiresDate;

  /** ID токен. */
  private final String idToken;

  /** Дата истечения срока жизни ID токена. */
  private final Instant idTokenExpiresDate;

  /** Строка, связывающая исходный процесс OIDC с ID токеном. */
  private final String nonce;

  /** Refresh токен. */
  private final String refreshToken;

  /**
   * Дата создания сессии.
   *
   * <p>При обновлении токенов не меняется: от неё отсчитывается максимальное время жизни сессии.
   */
  private final Instant createdDate;

  // endregion
  // region Factories

  public static UserSession of(
      String oidcSessionId, OidcTokensDTO tokens, String nonce, Instant createdDate) {
    String accessToken = tokens.getAccessToken();
    Instant accessTokenExpiresDate = Instant.now().plus(tokens.getAccessTokenTtl());
    String idToken = tokens.getIdToken();
    Instant idTokenExpiresDate =
        JwtUtils.parseExpirationTimeUnverified(idToken)
            .orElseThrow(
                () -> new IllegalArgumentException("ID token doesn't contain claim 'exp'"));
    String refreshToken = tokens.getRefreshToken();
    return UserSession.builder()
        .oidcProviderSessionId(oidcSessionId)
        .accessToken(accessToken)
        .accessTokenExpiresDate(accessTokenExpiresDate)
        .idToken(idToken)
        .idTokenExpiresDate(idTokenExpiresDate)
        .nonce(nonce)
        .refreshToken(refreshToken)
        .createdDate(createdDate)
        .build();
  }

  // endregion
}
