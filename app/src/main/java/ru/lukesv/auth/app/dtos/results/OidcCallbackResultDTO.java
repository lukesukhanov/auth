package ru.lukesv.login.app.dtos.results;

import lombok.AccessLevel;
import lombok.Builder;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.Nullable;

/** Результат обработки колбека от OIDC провайдера. */
@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
@Builder(access = AccessLevel.PRIVATE)
@Getter
public final class OidcCallbackResultDTO {
  // region Fields

  /** Статус обработки колбека от OIDC провайдера. */
  private final Status status;

  /** ID созданной сессии пользователя. */
  private final @Nullable String createdUserSessionId;

  /**
   * URL для редиректа пользователя после завершения процесса OIDC.
   *
   * <p>Если сессия не создана, содержит параметр запроса с ошибкой входа.
   */
  private final String redirectUrl;

  // endregion
  // region Factories

  public static OidcCallbackResultDTO forNotCreatedSession(String redirectUrl) {
    return OidcCallbackResultDTO.builder()
        .status(Status.SESSION_NOT_CREATED)
        .redirectUrl(redirectUrl)
        .build();
  }

  public static OidcCallbackResultDTO forCreatedSession(
      String createdUserSessionId, String redirectUrl) {
    return OidcCallbackResultDTO.builder()
        .status(Status.SESSION_CREATED)
        .createdUserSessionId(createdUserSessionId)
        .redirectUrl(redirectUrl)
        .build();
  }

  // endregion
  // region Public

  /** Создана ли сессия пользователя? */
  public boolean sessionIsCreated() {
    return this.status == Status.SESSION_CREATED;
  }

  // endregion
  // region Nested types

  /** Статус обработки колбека от OIDC провайдера. */
  public enum Status {
    // region Enum constants

    /** Сессия пользователя создана. */
    SESSION_CREATED,

    /** Сессия пользователя не создана. */
    SESSION_NOT_CREATED

    // endregion
  }

  // endregion
}
