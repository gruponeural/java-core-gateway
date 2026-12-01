package br.com.gruponeural.core.gateway.route;

import java.util.Optional;

/**
 * Rota registrada com serviço, destino base e definição do path. {@code segmento} é o id validado no
 * casamento da rota por prefixo ({@link GatewayRouteRegistry}); {@code null} nas demais.
 */
public record RegisteredRoute(
    String servico,
    String urlDestino,
    RoutePath path,
    boolean resolveBffUrlAtRuntime,
    String segmento
) {

  public RegisteredRoute(String servico, String urlDestino, RoutePath path) {
    this(servico, urlDestino, path, false, null);
  }

  RegisteredRoute comSegmento(String segmentoValidado) {
    return new RegisteredRoute(servico, urlDestino, path, resolveBffUrlAtRuntime, segmentoValidado);
  }

  /** Destino da rota por prefixo, com o id validado no casamento; vazio se não houver id. */
  public Optional<String> resolveDestino() {
    if (segmento == null) {
      return Optional.empty();
    }
    return Optional.of(path.getDestino().replaceAll("/+$", "") + "/" + segmento);
  }

  public String resolveBaseUrl(GatewayRouteRegistry registry) {
    if (resolveBffUrlAtRuntime) {
      return registry.resolveBffUrl();
    }
    return urlDestino;
  }

}
