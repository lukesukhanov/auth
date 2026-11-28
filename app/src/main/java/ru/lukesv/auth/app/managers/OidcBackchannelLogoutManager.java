package ru.lukesv.auth.app.managers;

import java.util.Optional;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import ru.lukesv.auth.app.services.OidcSessionUserSessionService;

/** Менеджер для выхода пользователя из системы по запросу OIDC провайдера (back-channel logout). */
@Service
@Slf4j
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
public class OidcBackchannelLogoutManager {
  // region Dependencies

  private final OidcLogoutManager oidcLogoutManager;

  private final OidcSessionUserSessionService oidcSessionUserSessionService;

  // endregion
  // region Public

  /**
   * Закрывает сессию пользователя, связанную с завершённой на провайдере OIDC сессией.
   *
   * <p>Сессия закрывается локально, без обратного вызова {@code /revoke}: провайдер уже завершает
   * свою OIDC-сессию. Синхронный revoke удаляет offline client session раньше, чем Keycloak
   * успевает её detach, из-за чего Account Console получает {@code OptimisticLockException} и HTTP
   * 500.<br>
   * Лок сессии не ожидается: провайдер синхронно ждёт ответа на запрос на выход. Если с OIDC
   * сессией не связана ни одна сессия пользователя (например, она уже закрыта), ничего не делает:
   * повторный запрос на выход безопасен.
   *
   * @param oidcSessionId ID OIDC сессии (клейм sid).
   */
  public void logout(String oidcSessionId) {
    Optional<String> userSessionIdOpt =
        this.oidcSessionUserSessionService.getUserSessionId(oidcSessionId);

    if (userSessionIdOpt.isEmpty()) {
      LOGGER.info("No user session is bound to OIDC session logged out by provider");
      return;
    }

    this.oidcLogoutManager.logoutWithoutWaitingForLock(userSessionIdOpt.get());
  }

  // endregion
}
