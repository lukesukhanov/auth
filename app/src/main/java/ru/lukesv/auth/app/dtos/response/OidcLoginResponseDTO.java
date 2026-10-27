package ru.lukesv.auth.app.dtos.response;

import lombok.AccessLevel;
import lombok.Builder;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import ru.lukesv.auth.app.dtos.results.CreateOidcProcessResultDTO;

/** Тело ответа для создания нового процесса OIDC. */
@RequiredArgsConstructor
@Builder(access = AccessLevel.PRIVATE)
@Getter
public final class OidcLoginResponseDTO {
  // region Fields

  /** URL для редиректа пользователя на OIDC провайдера для аутентификации. */
  private final String redirectUrlToOidcProvider;

  // endregion
  // region Factories

  public static OidcLoginResponseDTO of(CreateOidcProcessResultDTO createOidcProcessResult) {
    return OidcLoginResponseDTO.builder()
        .redirectUrlToOidcProvider(createOidcProcessResult.getRedirectToOidcProviderUrl())
        .build();
  }

  // endregion
}
