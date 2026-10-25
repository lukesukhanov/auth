package ru.lukesv.auth.app.dtos.response;

import java.time.Instant;
import lombok.AccessLevel;
import lombok.Builder;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.Nullable;
import ru.lukesv.login.app.dtos.results.OidcLoginResultDTO;
import ru.lukesv.login.app.enums.OidcLoginStatus;

/**
 * Тело ответа для создания нового процесса OIDC или обновления существующей сессии пользователя.
 */
@RequiredArgsConstructor
@Builder(access = AccessLevel.PRIVATE)
@Getter
public final class OidcLoginResponseDTO {
  // region Fields

  /** Статус процесса логина через OIDC. */
  private final OidcLoginStatus status;

  /** URL для редиректа пользователя на OIDC провайдера для аутентификации. */
  private final @Nullable String redirectUrlToOidcProvider;

  /** Дата, когда нужно обновить сессию. */
  private final @Nullable Instant nextRefreshSessionDate;

  // endregion
  // region Factories

  public static OidcLoginResponseDTO of(OidcLoginResultDTO oidcLoginResult) {
    return OidcLoginResponseDTO.builder()
        .status(oidcLoginResult.getStatus())
        .redirectUrlToOidcProvider(oidcLoginResult.getRedirectToOidcProviderUrl())
        .nextRefreshSessionDate(oidcLoginResult.getNextRefreshSessionDate())
        .build();
  }

  // endregion
}
