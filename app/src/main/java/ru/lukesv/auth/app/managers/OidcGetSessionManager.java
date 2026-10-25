package ru.lukesv.auth.app.managers;

import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Service;
import ru.lukesv.login.app.dtos.results.OidcActualizeSessionResultDTO;

/** Менеджер для получения текущей сессии пользователя. */
@Service
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
public class OidcGetSessionManager {
  // region Dependencies

  private final OidcActualizeSessionManager oidcActualizeSessionManager;

  // endregion
  // region Public

  /**
   * Получает текущую сессию пользователя, при необходимости её обновляя.
   *
   * @param userSessionId ID сессии пользователя.
   * @return Результат попытки обновить сессию пользователя.
   */
  public OidcActualizeSessionResultDTO getSession(@Nullable String userSessionId) {
    if (userSessionId == null) {
      return OidcActualizeSessionResultDTO.forClosedSession();
    }

    return this.oidcActualizeSessionManager.actualizeUserSession(userSessionId);
  }

  // endregion
}
