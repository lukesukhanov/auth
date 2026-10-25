package ru.lukesv.auth.app.constants;

/** Константы, связанные с процессом OIDC. */
public interface OidcConstants {
  // region Constants

  /** ID клиента. */
  String CLIENT_ID = "client_id";

  /** Секрет клиента. */
  String CLIENT_SECRET = "client_secret";

  /** Код авторизации. */
  String CODE = "code";

  /** Захешированный проверочный код, передающийся OIDC провайдеру в начале процесса OIDC. */
  String CODE_CHALLENGE = "code_challenge";

  /** Метод хеширования проверочного кода. */
  String CODE_CHALLENGE_METHOD = "code_challenge_method";

  /** Метод хеширования проверочного кода с помощью SHA256. */
  String CODE_CHALLENGE_METHOD_S256 = "S256";

  /**
   * Оригинальный проверочный код, передающийся OIDC провайдеру при обмене кода авторизации на
   * токены.
   */
  String CODE_VERIFIER = "code_verifier";

  /** Ожидаемый тип гранта авторизации. */
  String GRANT_TYPE = "grant_type";

  /** Код авторизации как ожидаемый тип гранта авторизации. */
  String GRANT_TYPE_AUTHORIZATION_CODE = "authorization_code";

  /** Refresh токен как ожидаемый тип гранта авторизации. */
  String GRANT_TYPE_REFRESH_TOKEN = "refresh_token";

  /** Logout токен. */
  String LOGOUT_TOKEN = "logout_token";

  /** Строка, связывающая процесс OIDC с ID токеном. */
  String NONCE = "nonce";

  /** Дополнительные действия пользователя, желательные при аутентификации на OIDC провайдере. */
  String PROMPT = "prompt";

  /** Повторный логин пользователя, желательный при аутентификации на OIDC провайдере. */
  String PROMPT_LOGIN = "login";

  /** URL, на который должен прийти колбек от OIDC провайдера. */
  String REDIRECT_URI = "redirect_uri";

  /** Refresh токен. */
  String REFRESH_TOKEN = "refresh_token";

  /** Ожидаемый грант авторизации, который должен выдать OIDC провайдер. */
  String RESPONSE_TYPE = "response_type";

  /** Код авторизации как ожидаемый грант авторизации, который должен выдать OIDC провайдер. */
  String RESPONSE_TYPE_CODE = "code";

  /** Возможности, запрошенные при авторизации. */
  String SCOPE = "scope";

  /** ID токен как возможность, запрошенная при авторизации. */
  String SCOPE_OPENID = "openid";

  /**
   * Offline сессия (без жёсткого ограничения срока жизни) как возможность, запрошенная при
   * авторизации.
   */
  String SCOPE_OFFLINE_ACCESS = "offline_access";

  /** Строка, связывающая OIDC процесс и колбек от OIDC провайдера. */
  String STATE = "state";

  /** Токен. */
  String TOKEN = "token";

  /** Тип токена. */
  String TOKEN_TYPE_HINT = "token_type_hint";

  // endregion
}
