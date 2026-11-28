package ru.lukesv.auth.app.managers;

import java.util.Optional;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import ru.lukesv.auth.app.clients.OidcProviderClient;
import ru.lukesv.auth.app.models.redis.UserSession;
import ru.lukesv.auth.app.services.OidcSessionUserSessionService;
import ru.lukesv.auth.app.services.UserSessionLockService;
import ru.lukesv.auth.app.services.UserSessionService;
import ru.lukesv.shared.utils.SecretUtils;

/** Менеджер для выхода пользователя из системы. */
@Service
@Slf4j
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
public class OidcLogoutManager {
  // region Dependencies

  private final OidcProviderClient oidcProviderClient;

  private final OidcSessionUserSessionService oidcSessionUserSessionService;

  private final UserSessionLockService userSessionLockService;

  private final UserSessionService userSessionService;

  // endregion
  // region Public

  /**
   * Выходит из системы.
   *
   * <p>Берёт лок для обновления сессии, чтобы дождаться идущего обновления токенов и отозвать
   * актуальные токены. <br>
   * Если лок взять не удалось, всё равно закрывает сессию: обновление токенов не восстановит
   * удалённую сессию.
   *
   * @param userSessionId ID сессии пользователя.
   */
  public void logout(String userSessionId) {
    String lockOwnerToken = SecretUtils.createSecret();
    boolean lockIsAcquired = this.userSessionLockService.acquire(userSessionId, lockOwnerToken);

    if (!lockIsAcquired) {
      LOGGER.warn("Failed to acquire user session lock, logging out without it");
    }

    try {
      this.logoutWithoutLock(userSessionId, true);
    } finally {
      if (lockIsAcquired) {
        this.userSessionLockService.release(userSessionId, lockOwnerToken);
      }
    }
  }

  /**
   * Выходит из системы, не дожидаясь лока сессии.
   *
   * <p>Для выхода по запросу провайдера (back-channel logout): провайдер синхронно ждёт ответа, и
   * ожидание лока, пока идёт обновление токенов, задержало бы выход на провайдере.<br>
   * Без лока выход остаётся корректным: идущее параллельно обновление, не найдя сессию, само
   * отзовёт полученные новые токены. Если обновление записало их между чтением и удалением сессии,
   * они не отзываются, но провайдер и так завершает эту OIDC сессию.<br>
   * Токены у провайдера не отзываются: он уже завершает сессию. Синхронный вызов {@code /revoke}
   * удаляет offline client session раньше, чем Keycloak успевает её detach, и приводит к {@code
   * OptimisticLockException} и HTTP 500 в Account Console.
   *
   * @param userSessionId ID сессии пользователя.
   */
  public void logoutWithoutWaitingForLock(String userSessionId) {
    this.logoutWithoutLock(userSessionId, false);
  }

  // endregion
  // region Private

  /**
   * Выходит из системы без лока.
   *
   * <p>Ошибки удаления связки с OIDC сессией и отзыва токенов логируются и не мешают остальным
   * шагам.<br>
   * Если OIDC сессия связана с другой сессией пользователя, значит, эту сессию заменила новая
   * сессия той же OIDC сессии (запрос со старой кукой): её токены не отзываются, потому что они
   * выданы той же сессии клиента на провайдере, что и токены новой сессии, и их отзыв завершил бы и
   * её. Если связку прочитать не удалось, токены отзываются, как обычно.
   *
   * @param userSessionId ID сессии пользователя.
   * @param revokeTokens Отзывать ли токены у провайдера.
   */
  private void logoutWithoutLock(String userSessionId, boolean revokeTokens) {
    Optional<UserSession> userSessionOpt = this.userSessionService.get(userSessionId);

    if (userSessionOpt.isEmpty()) {
      return;
    }

    UserSession userSession = userSessionOpt.get();
    String oidcSessionId = userSession.getOidcProviderSessionId();
    this.userSessionService.delete(userSessionId);
    boolean userSessionIsReplaced = false;

    try {
      userSessionIsReplaced =
          this.oidcSessionUserSessionService
              .getUserSessionId(oidcSessionId)
              .filter((String boundUserSessionId) -> !boundUserSessionId.equals(userSessionId))
              .isPresent();

      if (!userSessionIsReplaced) {
        this.oidcSessionUserSessionService.deleteIfBound(oidcSessionId, userSessionId);
      }
    } catch (Exception e) {
      LOGGER.error("Failed to delete OIDC session binding", e);
    }

    if (userSessionIsReplaced) {
      LOGGER.info("Logged out user session replaced by another one, keeping its tokens");
      return;
    }

    if (revokeTokens) {
      this.oidcProviderClient.revokeTokensQuietly(
          userSession.getRefreshToken(), userSession.getAccessToken());
    }
  }

  // endregion
}
