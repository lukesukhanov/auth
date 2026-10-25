package ru.lukesv.auth.app.properties;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import java.time.Duration;
import java.util.Set;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/** Настройки OIDC. */
@ConfigurationProperties("ru.lukesv.oidc")
@Validated
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
@Getter
public class OidcProperties {
  // region Fields

  /** Базовый URL провайдера OIDC в формате {@code https://host:port}. */
  @NotBlank private final String providerBaseUrl;

  /** Эндпойнт провайдера OIDC для аутентификации пользователя. */
  @NotBlank private final String providerAuthorizationEndpoint;

  /** Эндпойнт провайдера OIDC для получения токенов. */
  @NotBlank private final String providerTokenEndpoint;

  /** Эндпойнт провайдера OIDC с набором публичных ключей для проверки подписи токенов. */
  @NotBlank private final String providerJwksEndpoint;

  /** Эндпойнт провайдера OIDC для отзыва токенов. */
  @NotBlank private final String providerRevokeTokenEndpoint;

  /** Провайдер в качестве издателя токенов. */
  @NotBlank private final String providerIssuer;

  /** ID клиента OIDC. */
  @NotBlank private final String clientId;

  /** Секрет клиента OIDC. */
  @NotBlank private final String clientSecret;

  /** URL клиента OIDC для редиректа пользователя после его аутентификации на провайдере OIDC. */
  @NotBlank private final String clientRedirectUrl;

  /**
   * Список допустимых базовых URL для редиректа пользователя после завершения процесса OIDC.
   *
   * <p>Формат базовых URL — {@code https://host:port}, в нижнем регистре.
   */
  @NotEmpty private final Set<String> allowedBaseUrlsForUserRedirect;

  /**
   * URL для редиректа пользователя после неудачного колбека, если процесс OIDC с исходным URL для
   * редиректа не найден.
   *
   * <p>Должен использовать схему https.
   */
  @NotBlank
  @Pattern(regexp = "https://\\S+")
  private final String defaultUserRedirectUrl;

  /** Время жизни процесса входа через OIDC. */
  @NotNull private final Duration loginProcessTtl;

  /** Время жизни сессии пользователя. */
  @NotNull private final Duration userSessionTtl;

  /**
   * Максимальное время жизни сессии пользователя от входа.
   *
   * <p>Время жизни сессии продлевается при каждом обновлении токенов, но не дольше этого лимита.
   */
  @NotNull private final Duration userSessionMaxLifetime;

  /** Время до истечения access токена или ID токена, после которого можно обновлять сессию. */
  @NotNull private final Duration reservedTimeForSessionRefresh;

  /** Время жизни лока для обновления сессии пользователя. */
  @NotNull private final Duration userSessionLockTtl;

  /** Максимальное время ожидания взятия лока для обновления сессии пользователя. */
  @NotNull private final Duration userSessionLockAcquireTimeout;

  /** Интервал между повторными попытками взятия лока для обновления сессии пользователя. */
  @NotNull private final Duration userSessionLockRetryDelay;

  // endregion
}
