package ru.lukesv.auth.app.services;

import java.time.Instant;
import java.util.Optional;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import ru.lukesv.login.app.repositories.redis.OidcSessionUserSessionRepository;

/** Сервис для работы со связками OIDC сессий и сессий пользователей. */
@Service
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
public class OidcSessionUserSessionService {
  // region Dependencies

  private final OidcSessionUserSessionRepository oidcSessionUserSessionRepository;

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
    return this.oidcSessionUserSessionRepository.replace(
        oidcSessionId, userSessionId, sessionExpirationDate);
  }

  /**
   * Получает ID сессии пользователя, с которой связана OIDC сессия.
   *
   * @param oidcSessionId ID OIDC сессии.
   * @return ID сессии пользователя.
   */
  public Optional<String> getUserSessionId(String oidcSessionId) {
    return this.oidcSessionUserSessionRepository.getUserSessionId(oidcSessionId);
  }

  /**
   * Проверяет, связана ли OIDC сессия с указанной сессией пользователя.
   *
   * @param oidcSessionId ID OIDC сессии.
   * @param userSessionId ID сессии пользователя.
   * @return Связана ли OIDC сессия с указанной сессией пользователя?
   */
  public boolean isBound(String oidcSessionId, String userSessionId) {
    return this.oidcSessionUserSessionRepository.isBound(oidcSessionId, userSessionId);
  }

  /**
   * Продлевает связку OIDC сессии с сессией пользователя, если OIDC сессия связана с указанной
   * сессией пользователя.
   *
   * @param oidcSessionId ID OIDC сессии.
   * @param userSessionId ID сессии пользователя.
   * @param sessionExpirationDate Дата истечения срока жизни сессии пользователя.
   * @return Была ли продлена связка?
   */
  public boolean updateIfBound(
      String oidcSessionId, String userSessionId, Instant sessionExpirationDate) {
    return this.oidcSessionUserSessionRepository.updateIfBound(
        oidcSessionId, userSessionId, sessionExpirationDate);
  }

  /**
   * Удаляет связку OIDC сессии с сессией пользователя, если OIDC сессия связана с указанной сессией
   * пользователя.
   *
   * @param oidcSessionId ID OIDC сессии.
   * @param userSessionId ID сессии пользователя.
   */
  public void deleteIfBound(String oidcSessionId, String userSessionId) {
    this.oidcSessionUserSessionRepository.deleteIfBound(oidcSessionId, userSessionId);
  }

  // endregion
}
