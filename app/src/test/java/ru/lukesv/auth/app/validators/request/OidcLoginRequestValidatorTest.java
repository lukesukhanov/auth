package ru.lukesv.auth.app.validators.request;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.junit.jupiter.params.provider.Arguments.arguments;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.HttpStatus;
import ru.lukesv.login.app.codes.error.LoginServiceErrors;
import ru.lukesv.login.app.properties.OidcProperties;
import ru.lukesv.shared.starters.service.exceptions.ServiceException;

class OidcLoginRequestValidatorTest {
  // region Fields

  private final OidcLoginRequestValidator validator = new OidcLoginRequestValidator(properties());

  // endregion
  // region Test sources

  private static Stream<Arguments> incorrectRedirectUrls() {
    return Stream.of(
        arguments("https://app.test:8443/path", LoginServiceErrors.NOT_ALLOWED_REDIRECT_URL_HOST),
        arguments("https://other.test/path", LoginServiceErrors.NOT_ALLOWED_REDIRECT_URL_HOST),
        arguments(
            "https://app.test:443@evil.test/path",
            LoginServiceErrors.NOT_ALLOWED_REDIRECT_URL_HOST),
        arguments("http://localhost/path", LoginServiceErrors.NOT_ALLOWED_REDIRECT_URL_SCHEME),
        arguments("http://localhost:3000/path", LoginServiceErrors.NOT_ALLOWED_REDIRECT_URL_SCHEME),
        arguments("http://app.test:443/path", LoginServiceErrors.NOT_ALLOWED_REDIRECT_URL_SCHEME),
        arguments("ftp://app.test:443/path", LoginServiceErrors.NOT_ALLOWED_REDIRECT_URL_SCHEME),
        arguments("/relative/path", LoginServiceErrors.INCORRECT_REDIRECT_URL_FORMAT),
        arguments("//app.test/path", LoginServiceErrors.INCORRECT_REDIRECT_URL_FORMAT),
        arguments("mailto:user@app.test", LoginServiceErrors.INCORRECT_REDIRECT_URL_FORMAT),
        arguments("https://app test/path", LoginServiceErrors.INCORRECT_REDIRECT_URL_FORMAT),
        arguments("", LoginServiceErrors.INCORRECT_REDIRECT_URL_FORMAT));
  }

  // endregion
  // region Tests

  @ParameterizedTest
  @ValueSource(
      strings = {
        "https://app.test",
        "https://app.test:443/path?query=1#fragment",
        "HTTPS://APP.test/path"
      })
  @DisplayName("validate принимает URL с разрешённым базовым URL и возвращает его без изменений")
  void validate_allowedRedirectUrl_returnsSameUrl(String redirectUrl) {
    assertThat(this.validator.validate(redirectUrl).getRedirectUrl()).isEqualTo(redirectUrl);
  }

  @ParameterizedTest
  @MethodSource("incorrectRedirectUrls")
  @DisplayName("validate отклоняет недопустимый URL с ошибкой 400")
  void validate_incorrectRedirectUrl_throws(
      String redirectUrl, LoginServiceErrors expectedServiceError) {
    assertThatExceptionOfType(ServiceException.class)
        .isThrownBy(() -> this.validator.validate(redirectUrl))
        .satisfies(
            (ServiceException e) -> {
              assertThat(e.getHttpStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
              assertThat(e.getServiceError()).isEqualTo(expectedServiceError);
            });
  }

  // endregion
  // region Private static

  /** Среди разрешённых есть и http URL: схема всё равно должна отклоняться. */
  private static OidcProperties properties() {
    OidcProperties properties = mock(OidcProperties.class);
    when(properties.getAllowedBaseUrlsForUserRedirect())
        .thenReturn(Set.of("https://app.test:443", "http://localhost:3000"));
    return properties;
  }

  // endregion
}
