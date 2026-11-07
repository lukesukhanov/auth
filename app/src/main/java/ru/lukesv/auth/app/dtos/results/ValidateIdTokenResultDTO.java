package ru.lukesv.auth.app.dtos.results;

import com.nimbusds.jwt.JWTClaimsSet;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.Nullable;

/** Результат валидации ID токена. */
@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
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
    return new ValidateIdTokenResultDTO(Status.PASSED, claims);
  }

  public static ValidateIdTokenResultDTO forFailedValidation() {
    return new ValidateIdTokenResultDTO(Status.FAILED, null);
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
  // region Types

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
