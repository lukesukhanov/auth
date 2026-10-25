package ru.lukesv.login.app.dtos.results;

import lombok.AccessLevel;
import lombok.Builder;
import lombok.Getter;
import lombok.RequiredArgsConstructor;

/** Результат создания процесса OIDC. */
@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
@Builder(access = AccessLevel.PRIVATE)
@Getter
public final class CreateOidcProcessResultDTO {
  // region Fields

  /** Строка, связывающая созданный процесс OIDC и колбек от OIDC провайдера. */
  private final String state;

  /** ID созданного процесса OIDC. */
  private final String oidcProcessId;

  /** URL для редиректа пользователя на OIDC провайдера для аутентификации. */
  private final String redirectToOidcProviderUrl;

  // endregion
  // region Factories

  public static CreateOidcProcessResultDTO of(
      String state, String oidcProcessId, String redirectToOidcProviderUrl) {
    return CreateOidcProcessResultDTO.builder()
        .state(state)
        .oidcProcessId(oidcProcessId)
        .redirectToOidcProviderUrl(redirectToOidcProviderUrl)
        .build();
  }

  // endregion
}
