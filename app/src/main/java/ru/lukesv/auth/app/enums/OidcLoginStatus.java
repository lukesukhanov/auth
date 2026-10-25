package ru.lukesv.auth.app.enums;

/** Статус процесса логина через OIDC. */
public enum OidcLoginStatus {
  // region Enum constants

  /** Создан процесс OIDC. */
  OIDC_PROCESS_CREATED,

  /** Сессия пользователя продолжает действовать без обновления. */
  SESSION_CONTINUES_WITHOUT_REFRESH,

  /** Сессия пользователя продолжает действовать после обновления. */
  SESSION_CONTINUES_AFTER_REFRESH,

  /**
   * Сессию пользователя нужно обновить или закрыть, но лок сессии занят дольше таймаута.
   *
   * <p>В тело ответа не попадает: в этом случае отвечаем 503.
   */
  SESSION_REFRESH_UNAVAILABLE

  // endregion
}
