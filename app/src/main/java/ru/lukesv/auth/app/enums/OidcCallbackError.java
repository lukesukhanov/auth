package ru.lukesv.auth.app.enums;

import lombok.AccessLevel;
import lombok.Getter;
import lombok.RequiredArgsConstructor;

/**
 * Ошибка входа через OIDC, о которой сообщается пользователю при редиректе после неудачного
 * колбека.
 *
 * <p>Передаётся в параметре запроса {@link #QUERY_PARAM} URL для редиректа пользователя.
 */
@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
@Getter
public enum OidcCallbackError {
  // region Enum constants

  /** Пользователь отказался от входа на провайдере OIDC. */
  ACCESS_DENIED("access_denied"),

  /**
   * Провайдер OIDC вернул другую ошибку или некорректный колбек (ни кода авторизации, ни ошибки).
   */
  PROVIDER_ERROR("provider_error"),

  /** Не удалось обменять код авторизации на токены или ответ провайдера OIDC некорректен. */
  LOGIN_FAILED("login_failed"),

  /**
   * Сбой на стороне сервиса или провайдера OIDC (недоступность провайдера или хранилища, ошибка
   * конфигурации): вход можно повторить позже.
   */
  SERVER_ERROR("server_error"),

  /**
   * Процесс входа не найден: он истёк, уже завершён (например, повторный колбек по кнопке «Назад»)
   * или начат в другом браузере или вкладке.
   */
  UNKNOWN_LOGIN("unknown_login");

  // endregion
  // region Constants

  /** Параметр запроса URL для редиректа пользователя с кодом ошибки. */
  public static final String QUERY_PARAM = "loginError";

  /** Ошибка провайдера OIDC, означающая отказ пользователя от входа. */
  private static final String PROVIDER_ACCESS_DENIED_ERROR = "access_denied";

  // endregion
  // region Fields

  /** Код ошибки в параметре запроса. */
  private final String code;

  // endregion
  // region Public static

  /**
   * Возвращает ошибку входа по ошибке, которую вернул провайдер OIDC.
   *
   * @param providerError Ошибка от провайдера OIDC.
   * @return Ошибка входа.
   */
  public static OidcCallbackError ofProviderError(String providerError) {
    return PROVIDER_ACCESS_DENIED_ERROR.equals(providerError) ? ACCESS_DENIED : PROVIDER_ERROR;
  }

  // endregion
}
