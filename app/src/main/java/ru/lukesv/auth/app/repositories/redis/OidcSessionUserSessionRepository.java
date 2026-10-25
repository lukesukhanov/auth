package ru.lukesv.auth.app.repositories.redis;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Repository;
import redis.clients.jedis.RedisClient;
import ru.lukesv.login.shared.constants.RedisKeys;

/**
 * Репозиторий для работы со связками OIDC сессий и сессий пользователей.
 *
 * <p>Одной OIDC сессии соответствует не больше одной сессии пользователя. Связка меняется атомарно
 * и только с проверкой текущего значения, чтобы сессия пользователя не перезаписала и не удалила
 * связку, которая уже указывает на другую сессию.
 */
@Repository
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
public class OidcSessionUserSessionRepository {
  // region Constants

  /** Lua-скрипт, атомарно заменяющий связку и возвращающий предыдущий ID сессии пользователя. */
  private static final String REPLACE_SCRIPT =
      """
        local previous = redis.call('hget', KEYS[1], ARGV[1])
        redis.call('hsetex', KEYS[1], 'exat', ARGV[3], 'fields', 1, ARGV[1], ARGV[2])
        return previous""";

  /** Lua-скрипт, атомарно продлевающий связку, только если она указывает на указанную сессию. */
  private static final String UPDATE_IF_BOUND_SCRIPT =
      """
        if redis.call('hget', KEYS[1], ARGV[1]) == ARGV[2] then
            redis.call('hsetex', KEYS[1], 'exat', ARGV[3], 'fields', 1, ARGV[1], ARGV[2])
            return 1
        else
            return 0
        end""";

  /** Lua-скрипт, атомарно удаляющий связку, только если она указывает на указанную сессию. */
  private static final String DELETE_IF_BOUND_SCRIPT =
      """
        if redis.call('hget', KEYS[1], ARGV[1]) == ARGV[2] then
            return redis.call('hdel', KEYS[1], ARGV[1])
        else
            return 0
        end""";

  // endregion
  // region Dependencies

  private final RedisClient redisClient;

  // endregion
  // region Public

  /**
   * Связывает OIDC сессию с сессией пользователя, заменяя предыдущую связку.
   *
   * @param oidcSessionId ID OIDC сессии.
   * @param userSessionId ID сессии пользователя.
   * @param sessionExpirationDate Дата истечения срока жизни сессии пользователя.
   * @return ID сессии пользователя, с которой OIDC сессия была связана до замены.
   */
  public Optional<String> replace(
      String oidcSessionId, String userSessionId, Instant sessionExpirationDate) {
    Object previousUserSessionId =
        this.redisClient.eval(
            REPLACE_SCRIPT,
            List.of(RedisKeys.OIDC_SESSION_USER_SESSION_KEY),
            List.of(
                oidcSessionId,
                userSessionId,
                String.valueOf(sessionExpirationDate.getEpochSecond())));
    return Optional.ofNullable((String) previousUserSessionId);
  }

  /**
   * Получает ID сессии пользователя, с которой связана OIDC сессия.
   *
   * @param oidcSessionId ID OIDC сессии.
   * @return ID сессии пользователя.
   */
  public Optional<String> getUserSessionId(String oidcSessionId) {
    return Optional.ofNullable(
        this.redisClient.hget(RedisKeys.OIDC_SESSION_USER_SESSION_KEY, oidcSessionId));
  }

  /**
   * Проверяет, связана ли OIDC сессия с указанной сессией пользователя.
   *
   * @param oidcSessionId ID OIDC сессии.
   * @param userSessionId ID сессии пользователя.
   * @return Связана ли OIDC сессия с указанной сессией пользователя?
   */
  public boolean isBound(String oidcSessionId, String userSessionId) {
    return userSessionId.equals(
        this.redisClient.hget(RedisKeys.OIDC_SESSION_USER_SESSION_KEY, oidcSessionId));
  }

  /**
   * Продлевает связку OIDC сессии с сессией пользователя, если OIDC сессия связана с указанной
   * сессией пользователя.
   *
   * <p>Отсутствующая связка не создаётся: при входе связка записывается до сессии, поэтому у живой
   * сессии её нет, только если связку заменила или закрыла другая сессия той же OIDC сессии (или
   * связка истекла раньше сессии из-за сбоя между их продлениями). Восстановив её, заменённая
   * сессия снова стала бы считаться актуальной.
   *
   * @param oidcSessionId ID OIDC сессии.
   * @param userSessionId ID сессии пользователя.
   * @param sessionExpirationDate Дата истечения срока жизни сессии пользователя.
   * @return Была ли продлена связка?
   */
  public boolean updateIfBound(
      String oidcSessionId, String userSessionId, Instant sessionExpirationDate) {
    Object result =
        this.redisClient.eval(
            UPDATE_IF_BOUND_SCRIPT,
            List.of(RedisKeys.OIDC_SESSION_USER_SESSION_KEY),
            List.of(
                oidcSessionId,
                userSessionId,
                String.valueOf(sessionExpirationDate.getEpochSecond())));
    return Long.valueOf(1).equals(result);
  }

  /**
   * Удаляет связку OIDC сессии с сессией пользователя, если OIDC сессия связана с указанной сессией
   * пользователя.
   *
   * @param oidcSessionId ID OIDC сессии.
   * @param userSessionId ID сессии пользователя.
   */
  public void deleteIfBound(String oidcSessionId, String userSessionId) {
    this.redisClient.eval(
        DELETE_IF_BOUND_SCRIPT,
        List.of(RedisKeys.OIDC_SESSION_USER_SESSION_KEY),
        List.of(oidcSessionId, userSessionId));
  }

  // endregion
}
