package ru.lukesv.auth.app.clients.validators;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.time.Duration;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.invocation.InvocationOnMock;
import ru.lukesv.login.app.dtos.response.GetTokensResponseDTO;
import ru.lukesv.login.app.dtos.results.ValidateIdTokenResultDTO;
import ru.lukesv.shared.exceptions.HttpClientResponseValidationException;

class RefreshTokensResponseValidatorTest {
  // region Constants

  private static final String ACCESS_TOKEN = "access_token";

  private static final int ACCESS_TOKEN_TTL_IN_SECONDS = 300;

  private static final String NONCE = "original_nonce";

  private static final String REFRESH_TOKEN = "refresh_token";

  private static final String SID = "provider_session_id";

  private static final String SUBJECT = "user_subject";

  private static final byte[] SIGNING_SECRET = new byte[32];

  // endregion
  // region Fields

  private final IdTokenValidator idTokenValidator = mock(IdTokenValidator.class);

  private final RefreshTokensResponseValidator validator =
      new RefreshTokensResponseValidator(this.idTokenValidator);

  private final String previousIdToken = idToken(UnaryOperator.identity());

  // endregion
  // region Configuration

  /** Подпись ID токена считается корректной, если не указано иное. */
  @BeforeEach
  void acceptIdTokenSignature() {
    when(this.idTokenValidator.validate(anyString()))
        .thenAnswer(RefreshTokensResponseValidatorTest::passedValidation);
  }

  // endregion
  // region Test sources

  private static Stream<Named<GetTokensResponseDTO>> responsesWithMissingField() {
    String idToken = idToken(UnaryOperator.identity());
    return Stream.of(
        Named.named(
            "нет access токена",
            new GetTokensResponseDTO(null, ACCESS_TOKEN_TTL_IN_SECONDS, idToken, REFRESH_TOKEN)),
        Named.named(
            "нет времени жизни access токена",
            new GetTokensResponseDTO(ACCESS_TOKEN, null, idToken, REFRESH_TOKEN)),
        Named.named(
            "нет ID токена",
            new GetTokensResponseDTO(
                ACCESS_TOKEN, ACCESS_TOKEN_TTL_IN_SECONDS, null, REFRESH_TOKEN)),
        Named.named(
            "нет refresh токена",
            new GetTokensResponseDTO(ACCESS_TOKEN, ACCESS_TOKEN_TTL_IN_SECONDS, idToken, null)));
  }

  // endregion
  // region Tests

  @Test
  @DisplayName("validate возвращает токены из корректного ответа")
  void validate_correctResponse_returnsTokens() throws Exception {
    String newIdToken = idToken(UnaryOperator.identity());

    RefreshTokensResponseValidator.Result result =
        this.validator.validate(response(newIdToken), this.previousIdToken, SID, NONCE);

    assertThat(result.getAccessToken()).isEqualTo(ACCESS_TOKEN);
    assertThat(result.getAccessTokenTtl())
        .isEqualTo(Duration.ofSeconds(ACCESS_TOKEN_TTL_IN_SECONDS));
    assertThat(result.getIdToken()).isEqualTo(newIdToken);
    assertThat(result.getRefreshToken()).isEqualTo(REFRESH_TOKEN);
  }

  @ParameterizedTest
  @MethodSource("responsesWithMissingField")
  @DisplayName("validate отклоняет ответ без обязательного поля")
  void validate_requiredFieldMissing_throws(GetTokensResponseDTO response) {
    assertThatExceptionOfType(HttpClientResponseValidationException.class)
        .isThrownBy(() -> this.validator.validate(response, this.previousIdToken, SID, NONCE));
  }

  @Test
  @DisplayName("validate отклоняет ID токен, не прошедший проверку подписи и содержимого")
  void validate_idTokenValidationFailed_throws() {
    doReturn(ValidateIdTokenResultDTO.forFailedValidation())
        .when(this.idTokenValidator)
        .validate(anyString());

    assertThatExceptionOfType(HttpClientResponseValidationException.class)
        .isThrownBy(
            () ->
                this.validator.validate(
                    response(idToken(UnaryOperator.identity())), this.previousIdToken, SID, NONCE));
  }

  @ParameterizedTest
  @ValueSource(strings = {"sub", "sid", "nonce"})
  @DisplayName("validate отклоняет ID токен, клейм которого не совпадает с исходным")
  void validate_claimDiffersFromOriginal_throws(String claim) {
    String newIdToken = idToken(claims -> claims.claim(claim, "other_value"));

    assertThatExceptionOfType(HttpClientResponseValidationException.class)
        .isThrownBy(
            () -> this.validator.validate(response(newIdToken), this.previousIdToken, SID, NONCE));
  }

  @Test
  @DisplayName("validate отклоняет ID токен без клейма sid")
  void validate_sidMissing_throws() {
    String newIdToken = idToken(claims -> claims.claim("sid", null));

    assertThatExceptionOfType(HttpClientResponseValidationException.class)
        .isThrownBy(
            () -> this.validator.validate(response(newIdToken), this.previousIdToken, SID, NONCE));
  }

  @Test
  @DisplayName("validate отклоняет ID токен с нетекстовым клеймом sid")
  void validate_sidNotString_throws() {
    String newIdToken = idToken(claims -> claims.claim("sid", 42));

    assertThatExceptionOfType(HttpClientResponseValidationException.class)
        .isThrownBy(
            () -> this.validator.validate(response(newIdToken), this.previousIdToken, SID, NONCE));
  }

  @Test
  @DisplayName(
      "validate сравнивает sid с сохранённым в сессии значением, а не с предыдущим ID токеном")
  void validate_previousIdTokenWithoutSid_comparesWithStoredSid() throws Exception {
    String previousIdTokenWithoutSid = idToken(claims -> claims.claim("sid", null));
    String newIdToken = idToken(UnaryOperator.identity());

    RefreshTokensResponseValidator.Result result =
        this.validator.validate(response(newIdToken), previousIdTokenWithoutSid, SID, NONCE);

    assertThat(result.getIdToken()).isEqualTo(newIdToken);
  }

  @Test
  @DisplayName("validate принимает ID токен без клейма nonce")
  void validate_nonceMissing_returnsTokens() throws Exception {
    String newIdToken = idToken(claims -> claims.claim("nonce", null));

    RefreshTokensResponseValidator.Result result =
        this.validator.validate(response(newIdToken), this.previousIdToken, SID, NONCE);

    assertThat(result.getIdToken()).isEqualTo(newIdToken);
  }

  @Test
  @DisplayName("validate сравнивает nonce с исходным значением, а не с предыдущим ID токеном")
  void validate_previousIdTokenWithoutNonce_comparesWithOriginalNonce() throws Exception {
    String previousIdTokenWithoutNonce = idToken(claims -> claims.claim("nonce", null));
    String newIdToken = idToken(UnaryOperator.identity());

    RefreshTokensResponseValidator.Result result =
        this.validator.validate(response(newIdToken), previousIdTokenWithoutNonce, SID, NONCE);

    assertThat(result.getIdToken()).isEqualTo(newIdToken);
  }

  // endregion
  // region Private static

  private static GetTokensResponseDTO response(String idToken) {
    return new GetTokensResponseDTO(
        ACCESS_TOKEN, ACCESS_TOKEN_TTL_IN_SECONDS, idToken, REFRESH_TOKEN);
  }

  private static String idToken(UnaryOperator<JWTClaimsSet.Builder> customizer) {
    JWTClaimsSet.Builder claims =
        new JWTClaimsSet.Builder().subject(SUBJECT).claim("sid", SID).claim("nonce", NONCE);
    SignedJWT jwt =
        new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), customizer.apply(claims).build());

    try {
      jwt.sign(new MACSigner(SIGNING_SECRET));
    } catch (JOSEException e) {
      throw new IllegalStateException(e);
    }

    return jwt.serialize();
  }

  private static ValidateIdTokenResultDTO passedValidation(InvocationOnMock invocation)
      throws Exception {
    String idToken = invocation.getArgument(0);
    return ValidateIdTokenResultDTO.forPassedValidation(SignedJWT.parse(idToken).getJWTClaimsSet());
  }

  // endregion
}
