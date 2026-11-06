package ru.lukesv.auth.app.codes.error;

import lombok.AccessLevel;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import ru.lukesv.shared.starters.service.codes.ServiceError;

/** Сервисные ошибки сервиса auth. */
@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
@Getter
public enum AuthServiceErrors implements ServiceError {
  // region Enum constants
  // region 002.0000 OIDC

  /** Некорректный формат URL для редиректа пользователя. */
  INCORRECT_REDIRECT_URL_FORMAT("002.0001", "oidc.incorrectRedirectUrlFormat"),

  /** Недопустимый хост URL для редиректа пользователя. */
  NOT_ALLOWED_REDIRECT_URL_HOST("002.0002", "oidc.notAllowedRedirectUrlHost"),

  /** Недопустимая схема URL для редиректа пользователя. */
  NOT_ALLOWED_REDIRECT_URL_SCHEME("002.0003", "oidc.notAllowedRedirectUrlScheme"),

  /** Некорректный logout token в запросе на back-channel logout. */
  INCORRECT_LOGOUT_TOKEN("002.0004", "oidc.incorrectLogoutToken");

  // endregion
  // endregion
  // region Fields

  /** Код ошибки. */
  private final String code;

  /** Ключ для текста ошибки. */
  private final String messageKey;

  // endregion
}
