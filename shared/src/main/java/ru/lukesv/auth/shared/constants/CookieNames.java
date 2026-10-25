package ru.lukesv.auth.shared.constants;

/** Названия кук. */
public interface CookieNames {
  // region Constants

  /**
   * Префикс названия куки для хранения ID процесса OIDC.
   *
   * <p>У каждого процесса своя кука: название дополняется хешем его {@code state}, поэтому
   * несколько входов в одном браузере (например, в разных вкладках) не мешают друг другу.
   */
  String OIDC_PROCESS_ID_PREFIX = "oidcProcessId_";

  /** Название куки для хранения ID сессии пользователя. */
  String USER_SESSION_ID = "userSessionId";

  // endregion
}
