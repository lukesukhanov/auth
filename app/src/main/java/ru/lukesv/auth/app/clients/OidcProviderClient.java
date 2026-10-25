package ru.lukesv.auth.app.clients;

import java.net.URI;
import java.util.Locale;
import java.util.Objects;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.UriComponentsBuilder;
import ru.lukesv.login.app.constants.OidcConstants;
import ru.lukesv.login.app.dtos.response.GetTokensResponseDTO;
import ru.lukesv.login.app.properties.OidcProperties;
import ru.lukesv.shared.constants.OAuthTokenType;

/** Клиент для работы с провайдером OIDC. */
@Service
@Slf4j
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
public class OidcProviderClient {
  // region Dependencies

  private final OidcProperties oidcProperties;

  private final RestTemplate restTemplate;

  // endregion
  // region Public

  /**
   * Обменивает код авторизации на токены.
   *
   * @param authorizationCode Код авторизации.
   * @param codeVerifier Оригинальный проверочный код.
   * @return Тело ответа.
   */
  public GetTokensResponseDTO getTokensByAuthorizationCode(
      String authorizationCode, String codeVerifier) {
    URI uri = this.prepareUriForTokensRequest();
    HttpEntity<MultiValueMap<String, String>> httpEntity =
        this.prepareHeadersAndBodyForGetTokensRequest(authorizationCode, codeVerifier);
    ResponseEntity<GetTokensResponseDTO> response =
        this.restTemplate.postForEntity(uri, httpEntity, GetTokensResponseDTO.class);
    return Objects.requireNonNull(response.getBody(), "responseBody");
  }

  /**
   * Обменивает refresh токен на новые токены.
   *
   * @param refreshToken Refresh токен.
   * @return Тело ответа.
   */
  public GetTokensResponseDTO refreshTokens(String refreshToken) {
    URI uri = this.prepareUriForTokensRequest();
    HttpEntity<MultiValueMap<String, String>> httpEntity =
        this.prepareHeadersAndBodyForRefreshTokensRequest(refreshToken);
    ResponseEntity<GetTokensResponseDTO> response =
        this.restTemplate.postForEntity(uri, httpEntity, GetTokensResponseDTO.class);
    return Objects.requireNonNull(response.getBody(), "responseBody");
  }

  /**
   * Отзывает токены, логируя ошибки вместо их выброса.
   *
   * <p>Сначала отзывает refresh токен, как более долгоживущий; ошибка отзыва одного токена не
   * мешает отозвать другой. Не переданные токены пропускаются.
   *
   * @param refreshToken Refresh токен.
   * @param accessToken Access токен.
   */
  public void revokeTokensQuietly(@Nullable String refreshToken, @Nullable String accessToken) {
    if (refreshToken != null) {
      try {
        this.revokeToken(OAuthTokenType.REFRESH_TOKEN, refreshToken);
      } catch (Exception e) {
        LOGGER.error("Failed to revoke refresh token", e);
      }
    }

    if (accessToken != null) {
      try {
        this.revokeToken(OAuthTokenType.ACCESS_TOKEN, accessToken);
      } catch (Exception e) {
        LOGGER.error("Failed to revoke access token", e);
      }
    }
  }

  // endregion
  // region Private

  /**
   * Отзывает токен.
   *
   * @param tokenType Тип токена.
   * @param token Токен.
   */
  private void revokeToken(OAuthTokenType tokenType, String token) {
    URI uri = this.prepareUriForRevokeTokenRequest();
    HttpEntity<MultiValueMap<String, String>> httpEntity =
        this.prepareHeadersAndBodyForRevokeTokenRequest(tokenType, token);
    this.restTemplate.postForLocation(uri, httpEntity);
  }

  /**
   * Подготавливает URI для обмена гранта авторизации на токены.
   *
   * @return URI для обмена гранта авторизации на токены.
   */
  private URI prepareUriForTokensRequest() {
    return UriComponentsBuilder.fromUriString(this.oidcProperties.getProviderBaseUrl())
        .path(this.oidcProperties.getProviderTokenEndpoint())
        .build()
        .toUri();
  }

  /**
   * Подготавливает хедеры и тело запроса для обмена кода авторизации на токены.
   *
   * @param authorizationCode Код авторизации.
   * @param codeVerifier Оригинальный проверочный код.
   * @return Хедеры и тело запроса для обмена кода авторизации на токены.
   */
  private HttpEntity<MultiValueMap<String, String>> prepareHeadersAndBodyForGetTokensRequest(
      String authorizationCode, String codeVerifier) {
    HttpHeaders headers = new HttpHeaders();
    headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
    MultiValueMap<String, String> bodyParams =
        this.prepareBodyParamsForGetTokensRequest(authorizationCode, codeVerifier);
    return new HttpEntity<>(bodyParams, headers);
  }

  /**
   * Подготавливает параметры тела запроса для обмена кода авторизации на токены.
   *
   * @param authorizationCode Код авторизации.
   * @param codeVerifier Оригинальный проверочный код.
   * @return Параметры тела запроса для обмена кода авторизации на токены.
   */
  private MultiValueMap<String, String> prepareBodyParamsForGetTokensRequest(
      String authorizationCode, String codeVerifier) {
    MultiValueMap<String, String> bodyParams = new LinkedMultiValueMap<>();
    bodyParams.add(OidcConstants.GRANT_TYPE, OidcConstants.GRANT_TYPE_AUTHORIZATION_CODE);
    bodyParams.add(OidcConstants.CODE, authorizationCode);
    bodyParams.add(OidcConstants.CLIENT_ID, this.oidcProperties.getClientId());
    bodyParams.add(OidcConstants.CLIENT_SECRET, this.oidcProperties.getClientSecret());
    bodyParams.add(OidcConstants.CODE_VERIFIER, codeVerifier);
    bodyParams.add(OidcConstants.REDIRECT_URI, this.oidcProperties.getClientRedirectUrl());
    return bodyParams;
  }

  /**
   * Подготавливает хедеры и тело запроса для обмена refresh токена на новые токены.
   *
   * @param refreshToken Refresh токен.
   * @return Хедеры и тело запроса для обмена refresh токена на новые токены.
   */
  private HttpEntity<MultiValueMap<String, String>> prepareHeadersAndBodyForRefreshTokensRequest(
      String refreshToken) {
    HttpHeaders headers = new HttpHeaders();
    headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
    MultiValueMap<String, String> bodyParams =
        this.prepareBodyParamsForRefreshTokensRequest(refreshToken);
    return new HttpEntity<>(bodyParams, headers);
  }

  /**
   * Подготавливает параметры тела запроса для обмена refresh токена на новые токены.
   *
   * @param refreshToken Refresh токен.
   * @return Параметры тела запроса для обмена refresh токена на новые токены.
   */
  private MultiValueMap<String, String> prepareBodyParamsForRefreshTokensRequest(
      String refreshToken) {
    MultiValueMap<String, String> bodyParams = new LinkedMultiValueMap<>();
    bodyParams.add(OidcConstants.GRANT_TYPE, OidcConstants.GRANT_TYPE_REFRESH_TOKEN);
    bodyParams.add(OidcConstants.REFRESH_TOKEN, refreshToken);
    bodyParams.add(
        OidcConstants.SCOPE,
        String.join(" ", OidcConstants.SCOPE_OPENID, OidcConstants.SCOPE_OFFLINE_ACCESS));
    bodyParams.add(OidcConstants.CLIENT_ID, this.oidcProperties.getClientId());
    bodyParams.add(OidcConstants.CLIENT_SECRET, this.oidcProperties.getClientSecret());
    return bodyParams;
  }

  /**
   * Подготавливает URI для отзыва токена.
   *
   * @return URI для отзыва токена
   */
  private URI prepareUriForRevokeTokenRequest() {
    return UriComponentsBuilder.fromUriString(this.oidcProperties.getProviderBaseUrl())
        .path(this.oidcProperties.getProviderRevokeTokenEndpoint())
        .build()
        .toUri();
  }

  /**
   * Подготавливает хедеры и тело запроса для отзыва токена
   *
   * @param tokenType Тип токена.
   * @param token Токен.
   * @return Хедеры и тело запроса для отзыва токена
   */
  private HttpEntity<MultiValueMap<String, String>> prepareHeadersAndBodyForRevokeTokenRequest(
      OAuthTokenType tokenType, String token) {
    HttpHeaders headers = new HttpHeaders();
    headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
    MultiValueMap<String, String> bodyParams =
        this.prepareBodyParamsForRevokeTokenRequest(tokenType, token);
    return new HttpEntity<>(bodyParams, headers);
  }

  /**
   * Подготавливает параметры тела запроса для отзыва токена
   *
   * @param tokenType Тип токена.
   * @param token Токен.
   * @return Параметры тела запроса для отзыва токена
   */
  private MultiValueMap<String, String> prepareBodyParamsForRevokeTokenRequest(
      OAuthTokenType tokenType, String token) {
    MultiValueMap<String, String> bodyParams = new LinkedMultiValueMap<>();
    bodyParams.add(OidcConstants.TOKEN_TYPE_HINT, tokenType.name().toLowerCase(Locale.ROOT));
    bodyParams.add(OidcConstants.TOKEN, token);
    bodyParams.add(OidcConstants.CLIENT_ID, this.oidcProperties.getClientId());
    bodyParams.add(OidcConstants.CLIENT_SECRET, this.oidcProperties.getClientSecret());
    return bodyParams;
  }

  // endregion
}
