package ru.lukesv.auth.app.repositories.redis;

import java.time.Instant;
import java.util.Optional;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Repository;
import redis.clients.jedis.RedisClient;
import redis.clients.jedis.params.HSetExParams;
import ru.lukesv.login.app.models.redis.UserSession;
import ru.lukesv.login.shared.constants.RedisKeys;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;

/** Репозиторий для работы с сессиями пользователей. */
@Repository
@Slf4j
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
public class UserSessionRepository {
  // region Constants

  private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

  // endregion
  // region Dependencies

  private final RedisClient redisClient;

  // endregion
  // region Public

  /**
   * Создаёт сессию пользователя.
   *
   * @param userSessionId ID сессии пользователя.
   * @param userSession Сессия пользователя.
   * @param sessionExpirationDate Дата истечения срока жизни сессии.
   */
  public void create(String userSessionId, UserSession userSession, Instant sessionExpirationDate) {
    HSetExParams hSetExParams =
        HSetExParams.hSetExParams().exAt(sessionExpirationDate.getEpochSecond());
    this.redisClient.hsetex(
        RedisKeys.USER_SESSION_KEY,
        hSetExParams,
        userSessionId,
        OBJECT_MAPPER.writeValueAsString(userSession));
  }

  /**
   * Обновляет сессию пользователя, если она существует.
   *
   * <p>Проверка существования и запись выполняются атомарно, поэтому сессия, удалённая параллельно
   * (например, при выходе из системы), не будет восстановлена.
   *
   * @param userSessionId ID сессии пользователя.
   * @param userSession Сессия пользователя.
   * @param sessionExpirationDate Дата истечения срока жизни сессии.
   * @return Была ли обновлена сессия?
   */
  public boolean updateIfExists(
      String userSessionId, UserSession userSession, Instant sessionExpirationDate) {
    HSetExParams hSetExParams =
        HSetExParams.hSetExParams().fxx().exAt(sessionExpirationDate.getEpochSecond());
    long updatedFieldsCount =
        this.redisClient.hsetex(
            RedisKeys.USER_SESSION_KEY,
            hSetExParams,
            userSessionId,
            OBJECT_MAPPER.writeValueAsString(userSession));
    return updatedFieldsCount == 1;
  }

  /**
   * Получает сессию пользователя.
   *
   * <p>Сессия, которую не удалось прочитать (например, сохранённая в несовместимом формате),
   * считается отсутствующей: иначе ошибка чтения не дала бы ни войти заново, ни выйти, пока запись
   * не истечёт. Сама запись не удаляется: её мог записать другой экземпляр сервиса с новым форматом
   * (при поэтапном деплое), а при новом входе в той же OIDC сессии колбек удалит её как заменённую.
   * <br>
   * В лог пишется только класс исключения: сообщение может содержать значения из записи, то есть
   * токены.
   *
   * @param userSessionId ID сессии пользователя.
   * @return Сессия пользователя.
   */
  public Optional<UserSession> get(String userSessionId) {
    String userSessionAsString = this.redisClient.hget(RedisKeys.USER_SESSION_KEY, userSessionId);

    if (userSessionAsString == null) {
      return Optional.empty();
    }

    try {
      return Optional.of(OBJECT_MAPPER.readValue(userSessionAsString, UserSession.class));
    } catch (JacksonException e) {
      LOGGER.error(
          "Failed to read user session, treating it as missing: {}", e.getClass().getName());
      return Optional.empty();
    }
  }

  /**
   * Удаляет сессию пользователя.
   *
   * @param userSessionId ID сессии пользователя.
   */
  public void delete(String userSessionId) {
    this.redisClient.hdel(RedisKeys.USER_SESSION_KEY, userSessionId);
  }

  // endregion
}
