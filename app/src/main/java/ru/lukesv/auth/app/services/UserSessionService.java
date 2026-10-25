package ru.lukesv.auth.app.services;

import java.time.Instant;
import java.util.Optional;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import ru.lukesv.login.app.models.redis.UserSession;
import ru.lukesv.login.app.repositories.redis.UserSessionRepository;

/** Сервис для работы с сессиями пользователей. */
@Service
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
public class UserSessionService {
  // region Dependencies

  private final UserSessionRepository userSessionRepository;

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
    this.userSessionRepository.create(userSessionId, userSession, sessionExpirationDate);
  }

  /**
   * Обновляет сессию пользователя, если она существует.
   *
   * @param userSessionId ID сессии пользователя.
   * @param userSession Сессия пользователя.
   * @param sessionExpirationDate Дата истечения срока жизни сессии.
   * @return Была ли обновлена сессия?
   */
  public boolean updateIfExists(
      String userSessionId, UserSession userSession, Instant sessionExpirationDate) {
    return this.userSessionRepository.updateIfExists(
        userSessionId, userSession, sessionExpirationDate);
  }

  /**
   * Получает сессию пользователя.
   *
   * @param userSessionId ID сессии пользователя.
   * @return Сессия пользователя.
   */
  public Optional<UserSession> get(String userSessionId) {
    return this.userSessionRepository.get(userSessionId);
  }

  /**
   * Удаляет сессию пользователя.
   *
   * @param userSessionId ID сессии пользователя.
   */
  public void delete(String userSessionId) {
    this.userSessionRepository.delete(userSessionId);
  }

  // endregion
}
