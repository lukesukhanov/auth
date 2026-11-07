package ru.lukesv.auth.app.dtos.response;

import lombok.Getter;
import lombok.RequiredArgsConstructor;
import ru.lukesv.auth.app.dtos.results.CreateOidcProcessResultDTO;

/** Тело ответа для создания нового процесса OIDC. */
@RequiredArgsConstructor
@Getter
public final class OidcLoginResponseDTO {
  // region Fields

  /** URL для редиректа пользователя на OIDC провайдера для аутентификации. */
  private final String redirectUrlToOidcProvider;

  // endregion
  // region Factories

  public static OidcLoginResponseDTO of(CreateOidcProcessResultDTO createOidcProcessResult) {
    return new OidcLoginResponseDTO(createOidcProcessResult.getRedirectToOidcProviderUrl());
  }

  // endregion
}
