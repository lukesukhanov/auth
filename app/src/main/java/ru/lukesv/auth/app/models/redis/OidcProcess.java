package ru.lukesv.auth.app.models.redis;

import java.util.UUID;
import lombok.AccessLevel;
import lombok.Builder;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import ru.lukesv.shared.utils.SecretUtils;

/** Процесс OIDC. */
@RequiredArgsConstructor
@Builder(access = AccessLevel.PRIVATE)
@Getter
public final class OidcProcess {
  // region Fields

  /** ID. */
  private final String id;

  /**
   * Оригинальный проверочный код, передающийся OIDC провайдеру при обмене кода авторизации на
   * токены.
   */
  private final String codeVerifier;

  /** Строка, связывающая процесс OIDC с ID токеном. */
  private final String nonce;

  /** URL для редиректа пользователя после завершения процесса OIDC. */
  private final String redirectUrl;

  // endregion
  // region Factories

  public static OidcProcess of(String redirectUrl) {
    String id = UUID.randomUUID().toString();
    String codeVerifier = SecretUtils.createSecret();
    String nonce = SecretUtils.createSecret();
    return OidcProcess.builder()
        .id(id)
        .codeVerifier(codeVerifier)
        .nonce(nonce)
        .redirectUrl(redirectUrl)
        .build();
  }

  // endregion
}
