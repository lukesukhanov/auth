package ru.lukesv.auth.app.services;

import java.time.Instant;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import ru.lukesv.login.app.properties.OidcProperties;
import ru.lukesv.login.app.repositories.redis.UserSessionLockRepository;

/** Сервис для работы с локами для синхронизации обновления сессии пользователя. */
@Service
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
public class UserSessionLockService {
  // region Dependencies

  private final OidcProperties oidcProperties;

  private final UserSessionLockRepository userSessionLockRepository;

  // endregion
  // region Public

  /**
   * Берёт лок для обновления указанной сессии пользователя, повторяя попытки до истечения таймаута.
   *
   * <p>Прекращает попытки при истечении таймаута или прерывании потока.
   *
   * @param userSessionId ID сессии пользователя.
   * @param lockOwnerToken Уникальный токен владельца лока.
   * @return Удалось ли взять лок?
   */
  public boolean acquire(String userSessionId, String lockOwnerToken) {
    Instant lockAcquiringDeadline =
        Instant.now().plus(this.oidcProperties.getUserSessionLockAcquireTimeout());

    while (true) {
      boolean lockIsAcquired =
          this.userSessionLockRepository.tryAcquire(
              userSessionId, lockOwnerToken, this.oidcProperties.getUserSessionLockTtl());

      if (lockIsAcquired) {
        return true;
      }

      if (Instant.now().isAfter(lockAcquiringDeadline)) {
        return false;
      }

      boolean sleepIsCompleted = this.sleepForLockAcquiringRetryDelay();

      if (!sleepIsCompleted) {
        return false;
      }
    }
  }

  /**
   * Отпускает лок для обновления указанной сессии пользователя, если она принадлежит указанному
   * владельцу.
   *
   * @param userSessionId ID сессии пользователя.
   * @param lockOwnerToken Уникальный токен владельца лока.
   */
  public void release(String userSessionId, String lockOwnerToken) {
    this.userSessionLockRepository.release(userSessionId, lockOwnerToken);
  }

  // endregion
  // region Private

  /**
   * Засыпает на интервал между повторными попытками взятия лока для обновления сессии пользователя.
   *
   * @return Удалось ли проспать весь интервал?
   */
  private boolean sleepForLockAcquiringRetryDelay() {
    try {
      Thread.sleep(this.oidcProperties.getUserSessionLockRetryDelay());
      return true;
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return false;
    }
  }

  // endregion
}
