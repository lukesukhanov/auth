package ru.lukesv.login.app.dtos.results;

import com.nimbusds.jwt.JWTClaimsSet;
import lombok.AccessLevel;
import lombok.Builder;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.Nullable;

/** Результат валидации ID токена. */
@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
@Builder(access = AccessLevel.PRIVATE)
@Getter
public final class ValidateIdTokenResultDTO {
  // region Fields

  /** Статус валидации ID токена. */
  private final Status status;

  /** Клеймы ID токена. */
  private final @Nullable JWTClaimsSet claims;

  // endregion
  // region Factories

  public static ValidateIdTokenResultDTO forPassedValidation(JWTClaimsSet claims) {
    return ValidateIdTokenResultDTO.builder().status(Status.PASSED).claims(claims).build();
  }

  public static ValidateIdTokenResultDTO forFailedValidation() {
    return ValidateIdTokenResultDTO.builder().status(Status.FAILED).build();
  }

  // endregion
  // region Public

  /**
   * ID токен не прошёл проверку?
   *
   * @return ID токен не прошёл проверку?
   */
  public boolean validationFailed() {
    return this.status == Status.FAILED;
  }

  // endregion
  // region Nested types

  /** Статус проверки ID токена. */
  public enum Status {
    // region Enum constants

    /** ID токен успешно прошёл проверку. */
    PASSED,

    /** ID токен не прошёл проверку. */
    FAILED;

    // endregion
  }

  // endregion
}
