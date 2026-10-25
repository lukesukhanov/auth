package ru.lukesv.auth.app.validators.request;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimNames;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.ConfigurableJWTProcessor;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import jakarta.annotation.PostConstruct;
import java.text.ParseException;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import lombok.AccessLevel;
import lombok.Builder;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import ru.lukesv.login.app.codes.error.LoginServiceErrors;
import ru.lukesv.login.app.properties.OidcProperties;
import ru.lukesv.shared.constants.JwtClaims;
import ru.lukesv.shared.exceptions.InvalidJwtException;
import ru.lukesv.shared.starters.service.exceptions.ServiceException;
import ru.lukesv.shared.utils.JwtUtils;

/** Валидатор запроса OIDC провайдера на back-channel logout. */
@Service
@Slf4j
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
public class OidcBackchannelLogoutRequestValidator {
  // region Constants

  /** Клейм logout token с событиями. */
  private static final String EVENTS_CLAIM = "events";

  /** Событие back-channel logout в клейме events. */
  private static final String BACKCHANNEL_LOGOUT_EVENT =
      "http://schemas.openid.net/event/backchannel-logout";

  /** Тип JWT в заголовке logout token, рекомендованный спецификацией. */
  private static final JOSEObjectType LOGOUT_TOKEN_TYPE = new JOSEObjectType("logout+jwt");

  // endregion
  // region Dependencies

  private final OidcProperties oidcProperties;

  // endregion
  // region Fields

  private @Nullable ConfigurableJWTProcessor<SecurityContext> jwtProcessor;

  // endregion
  // region PostConstruct

  /** Инициализирует процессор для работы с logout token. */
  @PostConstruct
  private void initJwtProcessor() {
    ConfigurableJWTProcessor<SecurityContext> processor =
        JwtUtils.createSignedJwtProcessor(
            this.oidcProperties.getProviderBaseUrl()
                + this.oidcProperties.getProviderJwksEndpoint(),
            this.oidcProperties.getProviderIssuer(),
            this.oidcProperties.getClientId());
    processor.setJWSTypeVerifier(
        new DefaultJOSEObjectTypeVerifier<>(LOGOUT_TOKEN_TYPE, JOSEObjectType.JWT, null));
    processor.setJWTClaimsSetVerifier(
        new DefaultJWTClaimsVerifier<>(
            Set.of(this.oidcProperties.getClientId()),
            new JWTClaimsSet.Builder().issuer(this.oidcProperties.getProviderIssuer()).build(),
            Set.of(
                JWTClaimNames.ISSUED_AT,
                JWTClaimNames.EXPIRATION_TIME,
                JWTClaimNames.JWT_ID,
                EVENTS_CLAIM),
            Set.of(JwtClaims.NONCE)));
    this.jwtProcessor = processor;
  }

  // endregion
  // region Public

  /**
   * Валидирует запрос OIDC провайдера на back-channel logout.
   *
   * <ul>
   *   <li>Подпись, издатель, аудитория и срок действия logout token корректны, в нём есть клеймы
   *       iat, exp, jti и events и нет клейма nonce.
   *   <li>В клейме events указано событие back-channel logout.
   *   <li>В logout token указан текстовый клейм sid: выход по одному клейму sub не поддерживается.
   * </ul>
   *
   * @param logoutToken Logout token.
   * @return Результат валидации.
   * @throws ServiceException В случае ошибки валидации.
   * @throws IllegalStateException В случае недоступности набора ключей или ошибки криптографии.
   */
  public Result validate(String logoutToken) {
    JWTClaimsSet claims = this.requireCorrectLogoutTokenSignatureAndClaims(logoutToken);
    this.requireBackchannelLogoutEvent(claims);
    String oidcSessionId = this.requireSidSpecified(claims);
    return Result.of(oidcSessionId);
  }

  // endregion
  // region Private

  /**
   * Проверяет подпись и клеймы logout token.
   *
   * @param logoutToken Logout token.
   * @return Клеймы logout token.
   * @throws ServiceException В случае ошибки валидации.
   * @throws IllegalStateException В случае недоступности набора ключей или ошибки криптографии.
   */
  private JWTClaimsSet requireCorrectLogoutTokenSignatureAndClaims(String logoutToken) {
    Objects.requireNonNull(this.jwtProcessor, "jwtProcessor");

    try {
      return JwtUtils.validateSignedJwt(logoutToken, this.jwtProcessor);
    } catch (InvalidJwtException e) {
      LOGGER.warn("Incorrect logout token", e);
      throw incorrectLogoutToken();
    } catch (JOSEException e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * Проверяет, что в клейме events указано событие back-channel logout.
   *
   * @param claims Клеймы logout token.
   * @throws ServiceException В случае ошибки валидации.
   */
  private void requireBackchannelLogoutEvent(JWTClaimsSet claims) {
    Map<String, Object> events;

    try {
      events = claims.getJSONObjectClaim(EVENTS_CLAIM);
    } catch (ParseException e) {
      LOGGER.warn("Logout token has non-object value for claim 'events'");
      throw incorrectLogoutToken();
    }

    if (events == null || !(events.get(BACKCHANNEL_LOGOUT_EVENT) instanceof Map)) {
      LOGGER.warn("Logout token doesn't contain back-channel logout event");
      throw incorrectLogoutToken();
    }
  }

  /**
   * Проверяет, что в logout token указан текстовый клейм sid.
   *
   * @param claims Клеймы logout token.
   * @return ID OIDC сессии (значение клейма sid).
   * @throws ServiceException В случае ошибки валидации.
   */
  private String requireSidSpecified(JWTClaimsSet claims) {
    String sid;

    try {
      sid = claims.getStringClaim(JwtClaims.SID);
    } catch (ParseException e) {
      LOGGER.warn("Logout token has non-string value for claim 'sid'");
      throw incorrectLogoutToken();
    }

    if (sid == null) {
      LOGGER.warn("Logout token doesn't contain claim 'sid'");
      throw incorrectLogoutToken();
    }

    return sid;
  }

  // endregion
  // region Private static

  private static ServiceException incorrectLogoutToken() {
    return new ServiceException(HttpStatus.BAD_REQUEST, LoginServiceErrors.INCORRECT_LOGOUT_TOKEN);
  }

  // endregion
  // region Types

  /** Результат валидации запроса OIDC провайдера на back-channel logout. */
  @RequiredArgsConstructor(access = AccessLevel.PRIVATE)
  @Builder(access = AccessLevel.PRIVATE)
  @Getter
  public static final class Result {
    // region Fields

    /** ID OIDC сессии (значение клейма sid logout token). */
    private final String oidcSessionId;

    // endregion
    // region Factories

    private static Result of(String oidcSessionId) {
      return Result.builder().oidcSessionId(oidcSessionId).build();
    }

    // endregion
  }

  // endregion
}
