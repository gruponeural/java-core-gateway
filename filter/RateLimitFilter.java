package br.com.gruponeural.core.gateway.filter;

import java.io.IOException;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.github.benmanes.caffeine.cache.Ticker;

import org.eclipse.microprofile.config.Config;
import org.eclipse.microprofile.config.ConfigProvider;
import org.jboss.logging.Logger;

import br.com.gruponeural.core.gateway.route.GatewayRouteRegistry;
import br.com.gruponeural.core.gateway.route.RegisteredRoute;
import io.vertx.core.http.HttpServerRequest;
import jakarta.annotation.Priority;
import jakarta.inject.Inject;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;

/**
 * Rate limit em memória por IP e por rota, só nas rotas de autenticação e escrita sensível
 * ({@link #REGRAS}). Nenhuma outra rota passa pelo contador.
 * <p>
 * Aqui, antes da assinatura, só o IP conta, sempre pela rota casada. Conta e {@code idSessao} contam em
 * {@link RateLimitContaFilter}, depois da assinatura.
 * <p>
 * Properties: {@code gateway.rate-limit.<regra>.limite} (tentativas por janela e por rota),
 * {@code gateway.rate-limit.<grupo>.limite-conta} (por conta+IP) e {@code .limite-conta-total}
 * (teto por conta, todos os IPs somados) de cada {@link #GRUPOS_CONTA},
 * {@code gateway.rate-limit.janela-segundos} (default 60, também é o {@code expireAfterWrite}),
 * {@code gateway.rate-limit.max-entradas} (default 10000, {@code maximumSize}) e
 * {@code gateway.proxies-confiaveis} (IPs/CIDRs ou {@code nenhum}; default: nenhum proxy confiável,
 * sempre o IP remoto), {@code gateway.proxies-confiaveis.cabecalho} (default X-Forwarded-For) e
 * {@code gateway.rate-limit.sessao-renovar.limite-ip} (default 30). O IP vem de {@link #resolveClientKey}.
 */
@Provider
@Priority(Priorities.AUTHENTICATION - 10)
public class RateLimitFilter implements ContainerRequestFilter {

  private static final Logger LOG = Logger.getLogger(RateLimitFilter.class);

  enum TipoChave { IP, SESSAO, IP_E_CONTA }

  record Regra(String nome, Set<String> paths, int limitePadrao, TipoChave tipo, String campoConta) {
    Regra(String nome, Set<String> paths, int limitePadrao, TipoChave tipo) {
      this(nome, paths, limitePadrao, tipo, null);
    }

    String propriedade() {
      return "gateway.rate-limit." + nome + ".limite";
    }

    String propriedadeIp() {
      return "gateway.rate-limit." + nome + ".limite-ip";
    }
  }

  /**
   * Limites por conta das rotas {@link TipoChave#IP_E_CONTA}. {@code somado}: as rotas do grupo dividem o mesmo
   * contador; senão, cada rota tem o seu.
   */
  record GrupoConta(String nome, Set<String> paths, boolean somado, int limitePadrao, int limiteTotalPadrao) {
    String propriedade() {
      return "gateway.rate-limit." + nome + ".limite-conta";
    }

    String propriedadeTotal() {
      return "gateway.rate-limit." + nome + ".limite-conta-total";
    }

    String chave(String path) {
      return somado ? nome : path;
    }
  }

  static final List<GrupoConta> GRUPOS_CONTA = List.of(
      new GrupoConta("sessao-entrar", Set.of("sessao/entrar"), false, 5, 30),
      new GrupoConta("codigo-emitir",
          Set.of("pessoa/recuperar-senha", "pessoa/reenviar-token-senha", "pessoa/reenviar-token"), true, 3, 6),
      new GrupoConta("codigo-validar", Set.of("pessoa/confirmar-email", "pessoa/redefinir-senha"), false, 3, 30));

  static Optional<GrupoConta> grupoConta(String path) {
    return GRUPOS_CONTA.stream().filter(g -> g.paths().contains(path)).findFirst();
  }

  static final List<Regra> REGRAS = List.of(
      new Regra("sessao-entrar", Set.of("sessao/entrar"), 20, TipoChave.IP_E_CONTA),
      new Regra("sessao-entrar-provedor", Set.of("sessao/entrar-provedor"), 20, TipoChave.IP),
      new Regra("sessao-renovar", Set.of("sessao/renovar"), 30, TipoChave.SESSAO),
      new Regra("cadastro", Set.of("pessoa/cadastrar", "pessoa/cadastrar-provedor"), 10, TipoChave.IP),
      new Regra("recuperacao-senha",
          Set.of("pessoa/recuperar-senha", "pessoa/reenviar-token-senha", "pessoa/redefinir-senha"), 5,
          TipoChave.IP_E_CONTA, "email"));

  /** Limite por IP do renovar, além do limite por idSessao. */
  static final int LIMITE_IP_RENOVAR_PADRAO = 30;
  static final String PROP_PROXIES = "gateway.proxies-confiaveis";
  static final String PROP_CABECALHO = "gateway.proxies-confiaveis.cabecalho";
  static final String CABECALHO_PADRAO = "X-Forwarded-For";
  /** Valor explícito que desliga a confiança em proxies (sem diferença de maiúsculas, ignora espaços). */
  static final String PROXIES_NENHUM = "nenhum";

  /**
   * Sem configuração ou com {@code nenhum}: lista vazia (o cabeçalho é ignorado e vale o IP remoto).
   * Não há padrão de faixas privadas. {@code nenhum} junto com IP/CIDR é erro de configuração.
   */
  static ProxiesConfiaveis proxiesConfiaveis(Optional<List<String>> configurado) {
    List<String> valores = configurado.orElse(List.of());
    boolean temNenhum = valores.stream().anyMatch(v -> v != null && PROXIES_NENHUM.equalsIgnoreCase(v.trim()));
    if (temNenhum) {
      boolean temOutro = valores.stream()
          .anyMatch(v -> v != null && !v.trim().isEmpty() && !PROXIES_NENHUM.equalsIgnoreCase(v.trim()));
      if (temOutro) {
        throw new IllegalArgumentException(PROP_PROXIES + ": \"nenhum\" não pode vir junto com IP/CIDR");
      }
      return ProxiesConfiaveis.of(List.of());
    }
    return ProxiesConfiaveis.of(valores);
  }

  /** Validação na subida (ver {@link ProxiesConfiaveisStartup}): configuração inválida impede o boot. */
  static void validarProxiesNaSubida(Optional<List<String>> configurado) {
    proxiesConfiaveis(configurado);
  }

  static String nomeCabecalho(Optional<String> configurado) {
    return configurado.map(String::trim).filter(v -> !v.isEmpty()).orElse(CABECALHO_PADRAO);
  }

  /** Relógio do contador; só os testes trocam. */
  Ticker relogio = Ticker.systemTicker();

  @Inject
  GatewayRouteRegistry routeRegistry;

  @Context
  HttpServerRequest httpServerRequest;

  private volatile Estado estado;

  record Estado(RateLimitContador contador, ProxiesConfiaveis proxies, Map<String, Integer> limites, Map<String, Integer> limitesConta,
      long janelaSegundos, String cabecalho, int limiteIpRenovar) {
  }

  @Override
  public void filter(ContainerRequestContext requestContext) throws IOException {
    // A mesma função do filtro de assinatura decide a rota; sem rota não conta (o proxy responde 404).
    RegisteredRoute rota = CorrelationIdFilter.matchRoute(routeRegistry, requestContext);
    Optional<Regra> regra = regraDaRota(rota);
    if (regra.isEmpty()) {
      return;
    }
    String path = caminho(rota);
    Estado e = estado();
    String clientKey = cliente(requestContext);
    Regra r = regra.get();
    int limite = "sessao-renovar".equals(r.nome()) ? e.limiteIpRenovar() : e.limites().get(r.nome());
    boolean permitido = e.contador().permitir(path + "|ip:" + clientKey, limite);
    if (!permitido) {
      // Nunca loga IP, conta ou sessão em claro.
      LOG.warnf("Rate limit %s excedido em %s (cliente %s)", r.nome(), path, RateLimitContador.hashParaLog(clientKey));
      String correlationId = org.slf4j.MDC.get("correlationId");
      requestContext.abortWith(resposta429(correlationId, e.janelaSegundos()));
    }
  }

  /** Chave do cliente (IP) da chamada. */
  String cliente(ContainerRequestContext requestContext) {
    Estado e = estado();
    String remoto = httpServerRequest != null && httpServerRequest.remoteAddress() != null
        ? httpServerRequest.remoteAddress().hostAddress()
        : null;
    return resolveClientKey(requestContext.getHeaderString(e.cabecalho()), remoto, e.proxies());
  }

  /** Serviço e origem da rota casada: regra e contador nunca usam o caminho recebido. */
  static String caminho(RegisteredRoute rota) {
    return rota.servico() + "/" + rota.path().getOrigem();
  }

  static Optional<Regra> regraDaRota(RegisteredRoute rota) {
    return rota == null ? Optional.empty() : regraPara(rota.path().getMetodo(), caminho(rota));
  }

  static Optional<Regra> regraPara(String metodo, String path) {
    if (path == null || !"POST".equalsIgnoreCase(metodo)) {
      return Optional.empty();
    }
    String p = normalizar(path);
    return REGRAS.stream().filter(r -> r.paths().contains(p)).findFirst();
  }

  private static String normalizar(String path) {
    if (path == null) {
      return null;
    }
    String p = path;
    while (p.startsWith("/")) {
      p = p.substring(1);
    }
    while (p.endsWith("/")) {
      p = p.substring(0, p.length() - 1);
    }
    return p;
  }

  static Response resposta429(String correlationId) {
    return resposta429(correlationId, 60);
  }

  static Response resposta429(String correlationId, long retryAfterSegundos) {
    return resposta(429, "Muitas tentativas",
        "Você fez muitas tentativas. Aguarde alguns minutos e tente novamente.", null)
        .header("Retry-After", String.valueOf(retryAfterSegundos))
        .build();
  }

  /**
   * Formato de erro padrão. O correlationId segue no header da resposta pelo CorrelationIdFilter.
   * {@code codigo} nulo: o corpo sai sem o campo (o 429 desta linha não tem código).
   */
  static Response.ResponseBuilder resposta(int status, String titulo, String detalhe, String codigo) {
    Map<String, Object> mensagem = new LinkedHashMap<>();
    mensagem.put("tipo", "AVISO");
    mensagem.put("titulo", titulo);
    mensagem.put("detalhe", detalhe);
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("tipo", "MENSAGEM");
    body.put("mensagem", mensagem);
    body.put("listaViolacao", List.of());
    if (codigo != null) {
      body.put("codigo", codigo);
    }
    return Response.status(status).type(MediaType.APPLICATION_JSON_TYPE).entity(body);
  }

  Estado estado() {
    Estado e = estado;
    if (e == null) {
      synchronized (this) {
        e = estado;
        if (e == null) {
          Config config = ConfigProvider.getConfig();
          long janela = config.getOptionalValue("gateway.rate-limit.janela-segundos", Long.class).orElse(60L);
          long max = config.getOptionalValue("gateway.rate-limit.max-entradas", Long.class).orElse(10_000L);
          Map<String, Integer> limites = new LinkedHashMap<>();
          for (Regra r : REGRAS) {
            limites.put(r.nome(), config.getOptionalValue(r.propriedade(), Integer.class).orElse(r.limitePadrao()));
          }
          ProxiesConfiaveis proxies = proxiesConfiaveis(config.getOptionalValues(PROP_PROXIES, String.class));
          String cabecalho = nomeCabecalho(config.getOptionalValue(PROP_CABECALHO, String.class));
          int limiteIpRenovar = config.getOptionalValue("gateway.rate-limit.sessao-renovar.limite-ip", Integer.class)
              .orElse(LIMITE_IP_RENOVAR_PADRAO);
          Map<String, Integer> limitesConta = new LinkedHashMap<>();
          for (GrupoConta g : GRUPOS_CONTA) {
            limitesConta.put(g.nome(),
                config.getOptionalValue(g.propriedade(), Integer.class).orElse(g.limitePadrao()));
          }
          e = new Estado(new RateLimitContador(max, Duration.ofSeconds(janela), relogio), proxies, Map.copyOf(limites),
              Map.copyOf(limitesConta), janela, cabecalho, limiteIpRenovar);
          estado = e;
        }
      }
    }
    return e;
  }

  /**
   * Chave do cliente. Se o IP remoto for um proxy confiável, percorre o cabeçalho configurado da direita
   * para a esquerda e para no primeiro IP que não é proxy confiável. Se o remoto não for confiável
   * (ou a lista estiver vazia), ignora o header e usa o IP remoto. Um valor que não é IP encerra a
   * leitura e vale o último IP válido lido; o valor cru nunca vira chave.
   */
  static String resolveClientKey(String forwarded, String remoto, ProxiesConfiaveis proxies) {
    String atual = ProxiesConfiaveis.normalizarIp(remoto);
    if (atual == null) {
      return "unknown";
    }
    if (forwarded == null || proxies == null || proxies.isVazia() || !proxies.contem(atual)) {
      return atual;
    }
    String[] partes = forwarded.split(",");
    for (int i = partes.length - 1; i >= 0; i--) {
      String parte = partes[i].trim();
      if (parte.isEmpty()) {
        continue;
      }
      String ip = ProxiesConfiaveis.normalizarIp(parte);
      if (ip == null) {
        return atual;
      }
      atual = ip;
      if (!proxies.contem(ip)) {
        return ip;
      }
    }
    return atual;
  }
}
