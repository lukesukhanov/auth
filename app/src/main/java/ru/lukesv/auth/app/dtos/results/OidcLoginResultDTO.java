package ru.lukesv.login.app.dtos.results;

import java.time.Instant;
import lombok.AccessLevel;
import lombok.Builder;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.Nullable;
import ru.lukesv.login.app.enums.OidcLoginStatus;

/** Результат логина через OIDC. */
@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
@Builder(access = AccessLevel.PRIVATE)
@Getter
public final class OidcLoginResultDTO {
  // region Fields

  /** Статус процесса логина через OIDC. */
  private final OidcLoginStatus status;

  /** Строка, связывающая созданный процесс OIDC и колбек от OIDC провайдера. */
  private final @Nullable String oidcProcessState;

  /** ID созданного процесса OIDC. */
  private final @Nullable String oidcProcessId;

  /** URL для редиректа пользователя на OIDC провайдера для аутентификации. */
  private final @Nullable String redirectToOidcProviderUrl;

  /** Дата, когда нужно обновить сессию. */
  private final @Nullable Instant nextRefreshSessionDate;

  // endregion
  // region Factories

  public static OidcLoginResultDTO forOidcProcessCreated(
      CreateOidcProcessResultDTO createOidcProcessResult) {
    return OidcLoginResultDTO.builder()
        .status(OidcLoginStatus.OIDC_PROCESS_CREATED)
        .oidcProcessState(createOidcProcessResult.getState())
        .oidcProcessId(createOidcProcessResult.getOidcProcessId())
        .redirectToOidcProviderUrl(createOidcProcessResult.getRedirectToOidcProviderUrl())
        .build();
  }

  public static OidcLoginResultDTO of(OidcActualizeSessionResultDTO oidcActualizeSessionResult) {
    return OidcLoginResultDTO.builder()
        .status(toLoginStatus(oidcActualizeSessionResult))
        .nextRefreshSessionDate(oidcActualizeSessionResult.getNextRefreshSessionDate())
        .build();
  }

  // endregion
  // region Private static

  private static OidcLoginStatus toLoginStatus(
      OidcActualizeSessionResultDTO oidcActualizeSessionResult) {
    if (oidcActualizeSessionResult.sessionRefreshIsUnavailable()) {
      return OidcLoginStatus.SESSION_REFRESH_UNAVAILABLE;
    }

    return oidcActualizeSessionResult.sessionIsRefreshed()
        ? OidcLoginStatus.SESSION_CONTINUES_AFTER_REFRESH
        : OidcLoginStatus.SESSION_CONTINUES_WITHOUT_REFRESH;
  }

  // endregion
  // region Public

  /** Был ли создан процесс OIDC? */
  public boolean oidcProcessIsCreated() {
    return this.status == OidcLoginStatus.OIDC_PROCESS_CREATED;
  }

  /**
   * Нужно ли обновить или закрыть сессию пользователя, но сделать это сейчас не удалось, потому что
   * лок сессии занят дольше таймаута?
   */
  public boolean sessionRefreshIsUnavailable() {
    return this.status == OidcLoginStatus.SESSION_REFRESH_UNAVAILABLE;
  }

  /** Была ли обновлена сессия пользователя? */
  public boolean sessionIsRefreshed() {
    return this.status == OidcLoginStatus.SESSION_CONTINUES_AFTER_REFRESH;
  }

  // endregion
}
