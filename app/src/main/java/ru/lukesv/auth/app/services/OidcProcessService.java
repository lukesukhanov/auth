package ru.lukesv.auth.app.services;

import java.util.Optional;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import ru.lukesv.login.app.models.redis.OidcProcess;
import ru.lukesv.login.app.repositories.redis.OidcProcessRepository;

/** Сервис для работы с процессами OIDC. */
@Service
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
public class OidcProcessService {
  // region Dependencies

  private final OidcProcessRepository oidcProcessRepository;

  // endregion
  // region Public

  /**
   * Создаёт процесс OIDC.
   *
   * @param state Строка, связывающая OIDC процесс и колбек от OIDC провайдера.
   * @param oidcProcess Процесс OIDC.
   */
  public void create(String state, OidcProcess oidcProcess) {
    this.oidcProcessRepository.create(state, oidcProcess);
  }

  /**
   * Атомарно забирает процесс OIDC: получает и удаляет его, только если ID процесса совпадает с
   * указанным.
   *
   * @param state Строка, связывающая OIDC процесс и колбек от OIDC провайдера.
   * @param oidcProcessId Ожидаемый ID процесса OIDC.
   * @return Процесс OIDC, если он найден и его ID совпал с указанным.
   */
  public Optional<OidcProcess> getAndDelete(String state, String oidcProcessId) {
    return this.oidcProcessRepository.getAndDelete(state, oidcProcessId);
  }

  // endregion
}
