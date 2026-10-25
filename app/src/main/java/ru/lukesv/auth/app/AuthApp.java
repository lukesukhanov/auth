package ru.lukesv.auth.app;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

/** Основной класс сервиса. */
@SpringBootApplication
@ConfigurationPropertiesScan
class AuthApp {
  // region Public static

  /** Основной метод сервиса. */
  static void main(String[] args) {
    SpringApplication.run(LoginApp.class, args);
  }

  // endregion
}
