package ru.lukesv.auth.app.repositories.redis;

import java.time.Duration;
import java.util.List;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Repository;
import redis.clients.jedis.RedisClient;
import redis.clients.jedis.params.SetParams;
import ru.lukesv.login.shared.constants.RedisKeys;

/** Репозиторий для работы с локами для обновления сессии пользователя. */
@Repository
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
public class UserSessionLockRepository {
  // region Constants

  /** Lua-скрипт, атомарно отпускающий лок, только если он взят указанным владельцем. */
  private static final String RELEASE_SCRIPT =
      """
        if redis.call('get', KEYS[1]) == ARGV[1] then
            return redis.call('del', KEYS[1])
        else
            return 0
        end""";

  // endregion
  // region Dependencies

  private final RedisClient redisClient;

  // endregion
  // region Public

  /**
   * Пытается взять лок для обновления указанной сессии пользователя.
   *
   * @param userSessionId ID сессии пользователя.
   * @param lockOwnerToken Уникальный токен владельца лока.
   * @param lockTtl Время жизни лока.
   * @return Удалось ли взять лок?
   */
  public boolean tryAcquire(String userSessionId, String lockOwnerToken, Duration lockTtl) {
    SetParams setParams = SetParams.setParams().nx().px(lockTtl.toMillis());
    String result = this.redisClient.set(this.getLockKey(userSessionId), lockOwnerToken, setParams);
    return result != null;
  }

  /**
   * Отпускает лок для обновления указанной сессии пользователя, если она принадлежит указанному
   * владельцу.
   *
   * @param userSessionId ID сессии пользователя.
   * @param lockOwnerToken Уникальный токен владельца лока.
   */
  public void release(String userSessionId, String lockOwnerToken) {
    this.redisClient.eval(
        RELEASE_SCRIPT, List.of(this.getLockKey(userSessionId)), List.of(lockOwnerToken));
  }

  // endregion
  // region Private

  /**
   * Получает ключ лока для обновления указанной сессии пользователя.
   *
   * @param userSessionId ID сессии пользователя.
   * @return Ключ лока для обновления указанной сессии пользователя.
   */
  private String getLockKey(String userSessionId) {
    return RedisKeys.USER_SESSION_LOCK_KEY_PREFIX + userSessionId;
  }

  // endregion
}
