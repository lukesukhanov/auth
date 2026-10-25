package ru.lukesv.auth.app.dtos.response;

import java.time.Instant;
import lombok.AccessLevel;
import lombok.Builder;
import lombok.Getter;
import lombok.RequiredArgsConstructor;

/** Тело ответа для получения текущей сессии пользователя. */
@RequiredArgsConstructor
@Builder(access = AccessLevel.PRIVATE)
@Getter
public final class GetSessionStateResponseDTO {
  // region Fields

  /** Дата, когда нужно обновить сессию. */
  private final Instant nextRefreshSessionDate;

  // endregion
  // region Factories

  public static GetSessionStateResponseDTO of(Instant nextRefreshSessionDate) {
    return GetSessionStateResponseDTO.builder()
        .nextRefreshSessionDate(nextRefreshSessionDate)
        .build();
  }

  // endregion
}
