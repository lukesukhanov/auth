package ru.lukesv.auth.app.configs;

import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import ru.lukesv.auth.app.interceptors.CrossOriginRequestInterceptor;

/** Конфигурация Spring MVC. */
@Configuration(proxyBeanMethods = false)
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
class WebMvcConfig implements WebMvcConfigurer {
  // region Dependencies

  private final CrossOriginRequestInterceptor crossOriginRequestInterceptor;

  // endregion
  // region Public

  @Override
  public void addInterceptors(InterceptorRegistry registry) {
    registry.addInterceptor(this.crossOriginRequestInterceptor);
  }

  // endregion
}
