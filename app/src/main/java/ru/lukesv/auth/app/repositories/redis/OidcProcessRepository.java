package ru.lukesv.auth.app.repositories.redis;

import java.util.List;
import java.util.Optional;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Repository;
import redis.clients.jedis.RedisClient;
import redis.clients.jedis.params.HSetExParams;
import ru.lukesv.login.app.models.redis.OidcProcess;
import ru.lukesv.login.app.properties.OidcProperties;
import ru.lukesv.login.shared.constants.RedisKeys;
import tools.jackson.databind.ObjectMapper;

/** Репозиторий для работы с процессами OIDC. */
@Repository
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
public class OidcProcessRepository {
  // region Constants

  private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

  /**
   * Lua-скрипт, атомарно получающий и удаляющий процесс OIDC, только если его ID совпадает с
   * указанным.
   */
  private static final String GET_AND_DELETE_SCRIPT =
      """
        local value = redis.call('hget', KEYS[1], ARGV[1])
        if value and cjson.decode(value).id == ARGV[2] then
            redis.call('hdel', KEYS[1], ARGV[1])
            return value
        end
        return nil""";

  // endregion
  // region Dependencies

  private final OidcProperties oidcProperties;

  private final RedisClient redisClient;

  // endregion
  // region Public

  /**
   * Создаёт процесс OIDC.
   *
   * @param state Строка, связывающая OIDC процесс и колбек от OIDC провайдера.
   * @param oidcProcess Процесс OIDC.
   */
  public void create(String state, OidcProcess oidcProcess) {
    HSetExParams hSetExParams =
        HSetExParams.hSetExParams().ex(this.oidcProperties.getLoginProcessTtl().toSeconds());
    this.redisClient.hsetex(
        RedisKeys.OIDC_PROCESS_KEY,
        hSetExParams,
        state,
        OBJECT_MAPPER.writeValueAsString(oidcProcess));
  }

  /**
   * Атомарно забирает процесс OIDC: получает и удаляет его, только если ID процесса совпадает с
   * указанным.
   *
   * <p>Процесс с другим ID не удаляется, чтобы колбек из чужого браузера не прервал легитимный
   * вход. Забрать процесс может только один колбек, поэтому код авторизации не обменивается
   * повторно: при повторном использовании кода провайдер может отозвать уже выданные по нему
   * токены.
   *
   * @param state Строка, связывающая OIDC процесс и колбек от OIDC провайдера.
   * @param oidcProcessId Ожидаемый ID процесса OIDC.
   * @return Процесс OIDC, если он найден и его ID совпал с указанным.
   */
  public Optional<OidcProcess> getAndDelete(String state, String oidcProcessId) {
    Object oidcProcessAsString =
        this.redisClient.eval(
            GET_AND_DELETE_SCRIPT,
            List.of(RedisKeys.OIDC_PROCESS_KEY),
            List.of(state, oidcProcessId));

    if (oidcProcessAsString == null) {
      return Optional.empty();
    }

    OidcProcess oidcProcess =
        OBJECT_MAPPER.readValue((String) oidcProcessAsString, OidcProcess.class);
    return Optional.of(oidcProcess);
  }

  // endregion
}
