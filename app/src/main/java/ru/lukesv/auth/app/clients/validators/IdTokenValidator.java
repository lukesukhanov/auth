package ru.lukesv.auth.app.clients.validators;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.ConfigurableJWTProcessor;
import jakarta.annotation.PostConstruct;
import java.util.Objects;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Service;
import ru.lukesv.login.app.dtos.results.ValidateIdTokenResultDTO;
import ru.lukesv.login.app.properties.OidcProperties;
import ru.lukesv.shared.exceptions.InvalidJwtException;
import ru.lukesv.shared.utils.JwtUtils;

/** Валидатор ID токена. */
@Service
@Slf4j
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
public class IdTokenValidator {
  // region Dependencies

  private final OidcProperties oidcProperties;

  // endregion
  // region Fields

  private @Nullable ConfigurableJWTProcessor<SecurityContext> jwtProcessor;

  // endregion
  // region PostConstruct

  /** Инициализирует процессор для работы с JWT. */
  @PostConstruct
  private void initJwtProcessor() {
    this.jwtProcessor =
        JwtUtils.createSignedJwtProcessor(
            this.oidcProperties.getProviderBaseUrl()
                + this.oidcProperties.getProviderJwksEndpoint(),
            this.oidcProperties.getProviderIssuer(),
            this.oidcProperties.getClientId());
  }

  // endregion
  // region Public

  /**
   * Проверяет корректность ID токена.
   *
   * @param idToken ID токен.
   * @return Результат валидации ID токена.
   * @throws IllegalStateException В случае недоступности набора ключей или ошибки криптографии.
   */
  public ValidateIdTokenResultDTO validate(String idToken) {
    Objects.requireNonNull(this.jwtProcessor, "jwtProcessor");

    try {
      JWTClaimsSet claims = JwtUtils.validateSignedJwt(idToken, this.jwtProcessor);
      return ValidateIdTokenResultDTO.forPassedValidation(claims);
    } catch (InvalidJwtException e) {
      LOGGER.warn("Incorrect ID token", e);
      return ValidateIdTokenResultDTO.forFailedValidation();
    } catch (JOSEException e) {
      throw new IllegalStateException(e);
    }
  }

  // endregion
}
