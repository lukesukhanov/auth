package ru.lukesv.auth.app.dtos.response;

import com.fasterxml.jackson.annotation.JsonProperty;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.Nullable;

/** Тело ответа для получения токенов у OIDC провайдера. */
@RequiredArgsConstructor
@Getter
public final class GetTokensResponseDTO {
  // region Fields

  /** Access токен. */
  @JsonProperty("access_token")
  private final @Nullable String accessToken;

  /** Время жизни access токена в секундах. */
  @JsonProperty("expires_in")
  private final @Nullable Integer accessTokenTtlInSeconds;

  /** ID токен. */
  @JsonProperty("id_token")
  private final @Nullable String idToken;

  /** Refresh токен. */
  @JsonProperty("refresh_token")
  private final @Nullable String refreshToken;

  // endregion
}
