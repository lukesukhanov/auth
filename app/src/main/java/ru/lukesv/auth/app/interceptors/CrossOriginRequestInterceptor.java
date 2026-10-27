package ru.lukesv.auth.app.interceptors;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;
import ru.lukesv.shared.starters.service.codes.ServiceErrors;
import ru.lukesv.shared.starters.service.exceptions.ServiceException;
import ru.lukesv.shared.utils.FetchMetadataUtils;

/**
 * Интерцептор, отклоняющий изменяющие запросы, которые браузер отправил с другого origin.
 *
 * <p>Дополняет {@code SameSite=Strict} у куки сессии: та не защищает от запросов с поддоменов и
 * других портов того же сайта. Запросы без {@code Sec-Fetch-Site} пропускаются, поэтому
 * back-channel logout от провайдера (сервер-сервер) проходит.
 */
@Component
@Slf4j
public class CrossOriginRequestInterceptor implements HandlerInterceptor {
  // region Public

  @Override
  public boolean preHandle(
      HttpServletRequest request, HttpServletResponse response, Object handler) {
    String secFetchSite = request.getHeader(FetchMetadataUtils.SEC_FETCH_SITE_HEADER);

    if (FetchMetadataUtils.isCrossOriginUnsafeRequest(request.getMethod(), secFetchSite)) {
      LOGGER.warn(
          "Rejected cross-origin {} request with Sec-Fetch-Site '{}'",
          request.getMethod(),
          secFetchSite);
      throw new ServiceException(HttpStatus.FORBIDDEN, ServiceErrors.REQUEST_REJECTED);
    }

    return true;
  }

  // endregion
}
