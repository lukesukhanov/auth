package ru.lukesv.login.app.dtos.results;

import java.time.Instant;
import java.util.EnumSet;
import lombok.AccessLevel;
import lombok.Builder;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.Nullable;

/** Результат актуализации сессии пользователя. */
@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
@Builder(access = AccessLevel.PRIVATE)
@Getter
public final class OidcActualizeSessionResultDTO {
  // region Fields

  /** Статус сессии пользователя. */
  private final Status status;

  /** Дата, когда нужно обновить сессию. */
  private final @Nullable Instant nextRefreshSessionDate;

  // endregion
  // region Factories

  public static OidcActualizeSessionResultDTO forClosedSession() {
    return OidcActualizeSessionResultDTO.builder().status(Status.SESSION_CLOSED).build();
  }

  public static OidcActualizeSessionResultDTO forUnavailableRefresh() {
    return OidcActualizeSessionResultDTO.builder()
        .status(Status.SESSION_REFRESH_UNAVAILABLE)
        .build();
  }

  public static OidcActualizeSessionResultDTO forNotRefreshedSession(
      Instant nextRefreshSessionDate) {
    return OidcActualizeSessionResultDTO.builder()
        .status(Status.SESSION_CONTINUES_WITHOUT_REFRESH)
        .nextRefreshSessionDate(nextRefreshSessionDate)
        .build();
  }

  public static OidcActualizeSessionResultDTO forRefreshedSession(Instant nextRefreshSessionDate) {
    return OidcActualizeSessionResultDTO.builder()
        .status(Status.SESSION_CONTINUES_AFTER_REFRESH)
        .nextRefreshSessionDate(nextRefreshSessionDate)
        .build();
  }

  // endregion
  // region Public

  /** Существует ли сессия пользователя? */
  public boolean sessionExists() {
    return EnumSet.of(
            Status.SESSION_CONTINUES_WITHOUT_REFRESH,
            Status.SESSION_CONTINUES_AFTER_REFRESH,
            Status.SESSION_REFRESH_UNAVAILABLE)
        .contains(this.status);
  }

  /**
   * Нужно ли обновить или закрыть сессию пользователя, но сделать это сейчас не удалось, потому что
   * лок сессии занят дольше таймаута?
   *
   * <p>Сессия при этом существует, но её токены могут быть уже просрочены, поэтому запрос стоит
   * повторить позже.
   */
  public boolean sessionRefreshIsUnavailable() {
    return this.status == Status.SESSION_REFRESH_UNAVAILABLE;
  }

  /** Была ли обновлена сессия пользователя? */
  public boolean sessionIsRefreshed() {
    return this.status == Status.SESSION_CONTINUES_AFTER_REFRESH;
  }

  // endregion
  // region Nested types

  /** Статус сессии пользователя. */
  public enum Status {
    // region Enum constants

    /** Сессия закрыта. */
    SESSION_CLOSED,

    /** Сессия пользователя продолжает действовать без обновления. */
    SESSION_CONTINUES_WITHOUT_REFRESH,

    /** Сессия пользователя продолжает действовать после обновления. */
    SESSION_CONTINUES_AFTER_REFRESH,

    /** Сессию пользователя нужно обновить или закрыть, но лок сессии занят дольше таймаута. */
    SESSION_REFRESH_UNAVAILABLE

    // endregion
  }

  // endregion
}
