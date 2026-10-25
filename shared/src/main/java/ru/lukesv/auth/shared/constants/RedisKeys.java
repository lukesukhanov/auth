package ru.lukesv.auth.shared.constants;

/** Ключи в redis. */
public interface RedisKeys {
  // region Constants
  // region Keys

  /** Ключ для хранения процессов OIDC. */
  String OIDC_PROCESS_KEY = "oidcProcess";

  /** Ключ для хранения связок OIDC сессий и сессий пользователей. */
  String OIDC_SESSION_USER_SESSION_KEY = "oidcSessionUserSession";

  /** Ключ для хранения сессий пользователей. */
  String USER_SESSION_KEY = "userSession";

  // endregion
  // region Key prefixes

  /** Префикс ключа лока сессии пользователя. */
  String USER_SESSION_LOCK_KEY_PREFIX = "userSessionLock:";

  // endregion
  // endregion
}
