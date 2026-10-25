package ru.lukesv.auth.app.validators.request;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;
import lombok.AccessLevel;
import lombok.Builder;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import ru.lukesv.login.app.codes.error.LoginServiceErrors;
import ru.lukesv.login.app.properties.OidcProperties;
import ru.lukesv.shared.starters.service.exceptions.ServiceException;

/**
 * Валидатор запроса на создание нового процесса OIDC или обновление существующей сессии
 * пользователя.
 */
@Service
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
public class OidcLoginRequestValidator {
  // region Dependencies

  private final OidcProperties oidcProperties;

  // endregion
  // region Public

  /**
   * Валидирует запрос на создание нового процесса OIDC или обновление существующей сессии
   * пользователя.
   *
   * <ul>
   *   <li>В переменной пути указан корректный URL для редиректа пользователя после завершения
   *       процесса OIDC.
   * </ul>
   *
   * @param redirectUrl URL для редиректа пользователя после завершения процесса OIDC.
   * @return Результат валидации.
   * @throws ServiceException В случае ошибки валидации.
   */
  public Result validate(String redirectUrl) {
    this.requireCorrectRedirectUri(redirectUrl);
    return Result.of(redirectUrl);
  }

  // endregion
  // region Private

  /**
   * Проверяет, что задан корректный URL для редиректа пользователя после завершения процесса OIDC.
   *
   * <ul>
   *   <li>URL для редиректа пользователя задан в корректном формате.
   *   <li>URL для редиректа пользователя использует схему https.
   *   <li>Задан допустимый URL для редиректа пользователя.
   * </ul>
   *
   * @param redirectUrlString URL для редиректа пользователя после завершения процесса OIDC.
   * @throws ServiceException В случае ошибки валидации.
   */
  private void requireCorrectRedirectUri(String redirectUrlString) {
    URI redirectUrl = this.requireCorrectRedirectUriFormat(redirectUrlString);
    this.requireHttpsRedirectUriScheme(redirectUrl);
    this.requireAllowedRedirectUri(redirectUrl);
  }

  /**
   * Проверяет, что URL для редиректа пользователя после завершения процесса OIDC задан в корректном
   * формате.
   *
   * @param redirectUrlString URL для редиректа пользователя после завершения процесса OIDC.
   * @return URL для редиректа пользователя после завершения процесса OIDC.
   * @throws ServiceException В случае ошибки валидации.
   */
  private URI requireCorrectRedirectUriFormat(String redirectUrlString) {
    URI redirectUrl;

    try {
      redirectUrl = new URI(redirectUrlString);
    } catch (URISyntaxException e) {
      throw new ServiceException(
          HttpStatus.BAD_REQUEST, LoginServiceErrors.INCORRECT_REDIRECT_URL_FORMAT);
    }

    if (redirectUrl.getScheme() == null || redirectUrl.getHost() == null) {
      throw new ServiceException(
          HttpStatus.BAD_REQUEST, LoginServiceErrors.INCORRECT_REDIRECT_URL_FORMAT);
    }

    return redirectUrl;
  }

  /**
   * Проверяет, что URL для редиректа пользователя после завершения процесса OIDC использует схему
   * https.
   *
   * @param redirectUrl URL для редиректа пользователя после завершения процесса OIDC.
   * @throws ServiceException В случае ошибки валидации.
   */
  private void requireHttpsRedirectUriScheme(URI redirectUrl) {
    if (!"https".equalsIgnoreCase(redirectUrl.getScheme())) {
      throw new ServiceException(
          HttpStatus.BAD_REQUEST, LoginServiceErrors.NOT_ALLOWED_REDIRECT_URL_SCHEME);
    }
  }

  /**
   * Проверяет, что задан допустимый URL для редиректа пользователя после завершения процесса OIDC.
   *
   * @param redirectUrl URL для редиректа пользователя после завершения процесса OIDC.
   * @throws ServiceException В случае ошибки валидации.
   */
  private void requireAllowedRedirectUri(URI redirectUrl) {
    String hostInLowerCase = redirectUrl.getHost().toLowerCase(Locale.ROOT);
    int port = redirectUrl.getPort() == -1 ? 443 : redirectUrl.getPort();
    String schemeAndHostInLowerCase = "https://%s:%d".formatted(hostInLowerCase, port);

    if (!this.oidcProperties
        .getAllowedBaseUrlsForUserRedirect()
        .contains(schemeAndHostInLowerCase)) {
      throw new ServiceException(
          HttpStatus.BAD_REQUEST, LoginServiceErrors.NOT_ALLOWED_REDIRECT_URL_HOST);
    }
  }

  // endregion
  // region Types

  /**
   * Результат валидации запроса на создание нового процесса OIDC или обновление существующей сессии
   * пользователя.
   */
  @RequiredArgsConstructor(access = AccessLevel.PRIVATE)
  @Builder(access = AccessLevel.PRIVATE)
  @Getter
  public static final class Result {
    // region Fields

    /** URL для редиректа пользователя после завершения процесса OIDC. */
    private final String redirectUrl;

    // endregion
    // region Factories

    private static Result of(String redirectUrl) {
      return Result.builder().redirectUrl(redirectUrl).build();
    }

    // endregion
  }

  // endregion
}
