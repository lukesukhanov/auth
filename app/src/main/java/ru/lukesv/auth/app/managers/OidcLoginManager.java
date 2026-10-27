package ru.lukesv.auth.app.managers;

import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.web.util.UriComponentsBuilder;
import ru.lukesv.auth.app.constants.OidcConstants;
import ru.lukesv.auth.app.dtos.results.CreateOidcProcessResultDTO;
import ru.lukesv.auth.app.models.redis.OidcProcess;
import ru.lukesv.auth.app.properties.OidcProperties;
import ru.lukesv.auth.app.services.OidcProcessService;
import ru.lukesv.shared.utils.HashUtils;
import ru.lukesv.shared.utils.SecretUtils;

/** Менеджер для логина через OIDC. */
@Service
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
public class OidcLoginManager {
  // region Dependencies

  private final OidcProcessService oidcProcessService;

  private final OidcProperties oidcProperties;

  // endregion
  // region Public

  /**
   * Создаёт новый процесс OIDC.
   *
   * @param redirectUrl URL для редиректа пользователя после завершения процесса OIDC.
   * @return Результат создания процесса OIDC.
   */
  public CreateOidcProcessResultDTO login(String redirectUrl) {
    String state = SecretUtils.createSecret();
    OidcProcess oidcProcess = OidcProcess.of(redirectUrl);
    this.oidcProcessService.create(state, oidcProcess);
    String redirectToOidcProviderUrl = this.prepareRedirectToOidcProviderUrl(state, oidcProcess);
    return CreateOidcProcessResultDTO.of(state, oidcProcess.getId(), redirectToOidcProviderUrl);
  }

  // endregion
  // region Private

  /**
   * Подготавливает URL для редиректа пользователя на OIDC провайдера для аутентификации.
   *
   * @param state Строка, связывающая OIDC процесс и колбек от OIDC провайдера.
   * @param oidcProcess Процесс OIDC.
   * @return URL для редиректа пользователя на OIDC провайдера для аутентификации.
   */
  private String prepareRedirectToOidcProviderUrl(String state, OidcProcess oidcProcess) {
    String codeChallenge =
        HashUtils.getSha256HashBase64UrlWithoutPadding(oidcProcess.getCodeVerifier());
    return UriComponentsBuilder.fromUriString(this.oidcProperties.getProviderBaseUrl())
        .path(this.oidcProperties.getProviderAuthorizationEndpoint())
        .queryParam(OidcConstants.RESPONSE_TYPE, OidcConstants.RESPONSE_TYPE_CODE)
        .queryParam(OidcConstants.STATE, state)
        .queryParam(OidcConstants.CODE_CHALLENGE_METHOD, OidcConstants.CODE_CHALLENGE_METHOD_S256)
        .queryParam(OidcConstants.CODE_CHALLENGE, codeChallenge)
        .queryParam(OidcConstants.NONCE, oidcProcess.getNonce())
        .queryParam(OidcConstants.CLIENT_ID, this.oidcProperties.getClientId())
        .queryParam(OidcConstants.REDIRECT_URI, this.oidcProperties.getClientRedirectUrl())
        .queryParam(
            OidcConstants.SCOPE,
            String.join(" ", OidcConstants.SCOPE_OPENID, OidcConstants.SCOPE_OFFLINE_ACCESS))
        .queryParam(OidcConstants.PROMPT, OidcConstants.PROMPT_LOGIN)
        .build()
        .toUriString();
  }

  // endregion
}
