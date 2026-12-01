package br.com.gruponeural.core.gateway.filter;

import java.io.IOException;
import java.util.UUID;

import org.eclipse.microprofile.config.ConfigProvider;
import org.jboss.logging.Logger;
import org.jboss.logging.MDC;
import org.jboss.resteasy.reactive.server.core.ResteasyReactiveRequestContext;
import org.jboss.resteasy.reactive.server.spi.ResteasyReactiveContainerRequestContext;

import br.com.gruponeural.core.gateway.route.GatewayRouteRegistry;
import br.com.gruponeural.core.gateway.route.ImagemPathSeguro;
import br.com.gruponeural.core.gateway.route.RegisteredRoute;
import io.vertx.core.http.HttpServerRequest;
import jakarta.annotation.Priority;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.container.ContainerResponseContext;
import jakarta.ws.rs.container.ContainerResponseFilter;
import jakarta.ws.rs.core.UriInfo;
import jakarta.ws.rs.ext.Provider;

@Provider
@Priority(Priorities.AUTHENTICATION - 50)
public class CorrelationIdFilter implements ContainerRequestFilter, ContainerResponseFilter {

  public static final String CORRELATION_HEADER = "X-Correlation-ID";
  public static final String CORRELATION_RECEIVED_PROPERTY = "gateway.corrIdRecebido";

  private static final java.util.regex.Pattern CORRELATION_ID_VALIDO =
      java.util.regex.Pattern.compile("^[A-Za-z0-9-]{1,64}$");

  private static final Logger LOG = Logger.getLogger(CorrelationIdFilter.class);

  @Override
  public void filter(ContainerRequestContext requestContext) throws IOException {
    String corrId = requestContext.getHeaderString(CORRELATION_HEADER);
    // Só aceita o id do cliente se for seguro para o log; senão descarta e gera um novo.
    boolean corrIdRecebido = corrId != null && CORRELATION_ID_VALIDO.matcher(corrId).matches();
    if (!corrIdRecebido) {
      corrId = UUID.randomUUID().toString().substring(0, 8);
    }
    requestContext.getHeaders().putSingle(CORRELATION_HEADER, corrId);
    requestContext.setProperty(CORRELATION_RECEIVED_PROPERTY, corrIdRecebido);
    MDC.put("correlationId", corrId);
    org.slf4j.MDC.put("correlationId", corrId);

    LOG.infof(
        "🧭 [CORRELATION] X-Correlation-ID=%s | recebido=%s",
        corrId,
        corrIdRecebido);
  }

  @Override
  public void filter(
      ContainerRequestContext requestContext,
      ContainerResponseContext responseContext) throws IOException {
    MDC.remove("correlationId");
    org.slf4j.MDC.remove("correlationId");
  }

  static String resolveRequestPath(ContainerRequestContext requestContext) {
    UriInfo uriInfo = requestContext.getUriInfo();
    String path = uriInfo.getPath();
    if (path == null) {
      return "";
    }
    return path.startsWith("/") ? path : "/" + path;
  }

  static RegisteredRoute matchRoute(GatewayRouteRegistry registry, ContainerRequestContext requestContext) {
    return matchRoute(registry, requestContext, requisicaoHttp(requestContext));
  }

  static RegisteredRoute matchRoute(
      GatewayRouteRegistry registry,
      ContainerRequestContext requestContext,
      HttpServerRequest requisicao) {
    UriInfo uriInfo = requestContext.getUriInfo();
    String path = uriInfo.getPath();
    if (path == null || path.isBlank()) {
      return null;
    }

    String normalized = path.startsWith("/") ? path.substring(1) : path;
    RegisteredRoute route = registry.matchFullPath(requestContext.getMethod(), normalized).orElse(null);
    if (route != null
        && route.path().isMatchOnUriPrefix()
        && !ImagemPathSeguro.ehRotaImagemObter(route)
        && !recebidoIgual(requisicao, normalized)) {
      return null;
    }
    return route;
  }

  /** Na rota por prefixo, o caminho recebido tem de ser o que os filtros leem, caractere a caractere. */
  private static boolean recebidoIgual(HttpServerRequest requisicao, String caminho) {
    String recebido = requisicao == null ? null : requisicao.path();
    String raiz = ConfigProvider.getConfig().getOptionalValue("quarkus.http.root-path", String.class).orElse("/");
    return (raiz.replaceAll("/+$", "") + "/" + caminho).equals(recebido);
  }

  private static HttpServerRequest requisicaoHttp(ContainerRequestContext requestContext) {
    if (requestContext instanceof ResteasyReactiveContainerRequestContext contexto
        && contexto.getServerRequestContext() instanceof ResteasyReactiveRequestContext interno) {
      return interno.serverRequest().unwrap(HttpServerRequest.class);
    }
    return null;
  }

}
