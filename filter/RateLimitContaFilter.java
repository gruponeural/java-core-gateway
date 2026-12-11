package br.com.gruponeural.core.gateway.filter;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.benmanes.caffeine.cache.Ticker;

import org.eclipse.microprofile.config.Config;
import org.eclipse.microprofile.config.ConfigProvider;
import org.jboss.logging.Logger;

import br.com.gruponeural.core.gateway.filter.RateLimitFilter.GrupoConta;
import br.com.gruponeural.core.gateway.filter.RateLimitFilter.Regra;
import br.com.gruponeural.core.gateway.filter.RateLimitFilter.TipoChave;
import br.com.gruponeural.core.gateway.route.GatewayRouteRegistry;
import br.com.gruponeural.core.gateway.route.RegisteredRoute;
import jakarta.annotation.Priority;
import jakarta.inject.Inject;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;

/**
 * Rate limit por conta e por sessão, depois da assinatura válida. Ordem: corpo (413 e 400), conta+IP e teto por
 * conta; no renovar, {@code idSessao}. Cada etapa só roda se a anterior passou, então a chamada barrada por
 * conta+IP não soma no teto. Um contador por tipo: o volume de um não interfere nos outros.
 * <p>
 * Property obrigatória {@link #PROP_CAMPOS}: campos de conta do login neste gateway, ou {@code nenhum} (só IP).
 */
@Provider
@Priority(Priorities.AUTHENTICATION + 5)
public class RateLimitContaFilter implements ContainerRequestFilter {

  private static final Logger LOG = Logger.getLogger(RateLimitContaFilter.class);

  static final String PROP_CAMPOS = "gateway.rate-limit.sessao-entrar.campos-conta";
  static final String CAMPOS_NENHUM = "nenhum";
  static final Set<String> CAMPOS_CONHECIDOS = Set.of("cpf", "email");
  static final int MAX_CORPO_LIDO = 16 * 1024;

  private static final ObjectMapper JSON = new ObjectMapper()
      .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS, DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY);

  /** Relógio dos contadores; só os testes trocam. */
  Ticker relogio = Ticker.systemTicker();

  @Inject
  RateLimitFilter porIp;

  private volatile Estado estado;

  private record Estado(RateLimitContador contaIp, RateLimitContador conta, RateLimitContador sessao,
      List<String> camposEntrar, Map<String, Integer> limitesContaTotal) {
  }

  /** Corpo que não permite contar: 400. */
  static final class CorpoInvalidoException extends Exception {
    private static final long serialVersionUID = 1L;
  }

  @Override
  public void filter(ContainerRequestContext requestContext) throws IOException {
    RegisteredRoute rota = (RegisteredRoute) requestContext.getProperty(GatewayRouteRegistry.MATCHED_ROUTE_PROPERTY);
    Regra regra = RateLimitFilter.regraDaRota(rota).orElse(null);
    if (regra == null || regra.tipo() == TipoChave.IP) {
      return;
    }
    Estado e = estado();
    List<String> campos = regra.campoConta() == null ? e.camposEntrar() : List.of(regra.campoConta());
    if (regra.tipo() == TipoChave.IP_E_CONTA && campos.isEmpty()) {
      return;
    }
    // Conta os bytes lidos: o Content-Length pode faltar.
    byte[] corpo = lerPrefixo(requestContext.getEntityStream());
    if (corpo.length > MAX_CORPO_LIDO) {
      requestContext.abortWith(RateLimitFilter
          .resposta(413, "Requisição muito grande", "A requisição passou do tamanho permitido.", "CORPO_GRANDE").build());
      return;
    }
    // A conta sai do mesmo texto que o proxy repassa.
    String texto = new String(corpo, StandardCharsets.UTF_8);
    requestContext.setEntityStream(new ByteArrayInputStream(texto.getBytes(StandardCharsets.UTF_8)));

    String caminho = RateLimitFilter.caminho(rota);
    RateLimitFilter.Estado ip = porIp.estado();
    boolean permitido;
    try {
      if (regra.tipo() == TipoChave.SESSAO) {
        permitido = e.sessao().permitir(caminho + "|sid:" + idSessao(texto), ip.limites().get(regra.nome()));
      } else {
        permitido = permitirConta(e, ip, caminho, porIp.cliente(requestContext), chavesConta(campos, texto));
      }
    } catch (CorpoInvalidoException ex) {
      requestContext.abortWith(resposta400());
      return;
    }
    if (!permitido) {
      // Nunca loga IP, conta ou sessão em claro; o 429 não diz qual limite foi passado.
      LOG.warnf("Rate limit %s por conta ou sessão excedido em %s", regra.nome(), caminho);
      requestContext.abortWith(
          RateLimitFilter.resposta429(org.slf4j.MDC.get("correlationId"), ip.janelaSegundos()));
    }
  }

  private static boolean permitirConta(Estado e, RateLimitFilter.Estado ip, String caminho, String cliente,
      List<String> contas) {
    GrupoConta grupo = RateLimitFilter.grupoConta(caminho).orElseThrow();
    String prefixo = grupo.chave(caminho);
    int limite = ip.limitesConta().get(grupo.nome());
    List<String> chavesIp = contas.stream().map(c -> prefixo + "|" + c + "|ip:" + cliente).toList();
    // Só soma no teto se nenhuma conta barrou no conta+IP.
    if (!permitirTodas(e.contaIp(), chavesIp, limite)) {
      return false;
    }
    int teto = e.limitesContaTotal().get(grupo.nome());
    List<String> chavesTeto = contas.stream().map(c -> prefixo + "|" + c).toList();
    return permitirTodas(e.conta(), chavesTeto, teto);
  }

  /**
   * Conta cada chave da chamada; se uma barrar, desconta as anteriores, que ficam como se a chamada não existisse.
   * A barrada continua contada, como na chamada de uma conta só.
   */
  private static boolean permitirTodas(RateLimitContador contador, List<String> chaves, int limite) {
    Map<String, RateLimitContador.Janela> somadas = new LinkedHashMap<>();
    for (String chave : chaves) {
      RateLimitContador.Janela janela = contador.tentar(chave, limite);
      if (janela == null) {
        somadas.forEach(contador::desfazer);
        return false;
      }
      somadas.put(chave, janela);
    }
    return true;
  }

  static byte[] lerPrefixo(InputStream in) throws IOException {
    return in == null ? new byte[0] : in.readNBytes(MAX_CORPO_LIDO + 1);
  }

  private static JsonNode objeto(String texto) throws CorpoInvalidoException {
    JsonNode n;
    try {
      n = JSON.readTree(texto);
    } catch (JsonProcessingException ex) {
      // Nunca loga o corpo.
      LOG.debug("Corpo não é JSON");
      throw new CorpoInvalidoException();
    }
    if (n == null || !n.isObject()) {
      throw new CorpoInvalidoException();
    }
    return n;
  }

  /** Texto do campo, sem espaços nas pontas; vazio se faltar ou for nulo. Outro tipo é inválido. */
  private static String texto(JsonNode objeto, String campo) throws CorpoInvalidoException {
    JsonNode valor = objeto.get(campo);
    if (valor == null || valor.isNull()) {
      return "";
    }
    if (!valor.isTextual()) {
      throw new CorpoInvalidoException();
    }
    return valor.textValue().trim();
  }

  /** {@code idSessao} do corpo do renovar, na forma completa de UUID. */
  static String idSessao(String corpo) throws CorpoInvalidoException {
    String valor = texto(objeto(corpo), "idSessao");
    try {
      String id = UUID.fromString(valor).toString();
      if (id.equalsIgnoreCase(valor)) {
        return id;
      }
    } catch (IllegalArgumentException ex) {
      LOG.debug("idSessao não é UUID");
    }
    throw new CorpoInvalidoException();
  }

  /** Chave de cada conta preenchida (CPF só dígitos ASCII ou e-mail ASCII minúsculo), sempre em hash SHA-256. */
  static List<String> chavesConta(List<String> campos, String corpo) throws CorpoInvalidoException {
    JsonNode objeto = objeto(corpo);
    List<String> chaves = new ArrayList<>();
    for (String campo : campos) {
      String valor = texto(objeto, campo);
      // Antes da minúscula: há letra não ASCII cuja minúscula é ASCII.
      if ("email".equals(campo) && !valor.chars().allMatch(c -> c < 128)) {
        throw new CorpoInvalidoException();
      }
      String conta = "cpf".equals(campo) ? valor.replaceAll("[^0-9]", "") : valor.toLowerCase(Locale.ROOT);
      if (!conta.isBlank()) {
        chaves.add("conta:" + sha256(campo + ":" + conta));
      }
    }
    if (chaves.isEmpty()) {
      throw new CorpoInvalidoException();
    }
    return chaves;
  }

  /** Campos de conta do login; vazio só com {@code nenhum} explícito. */
  static List<String> camposConta(Optional<List<String>> configurado) {
    List<String> campos = configurado.orElse(List.of()).stream().map(String::trim).filter(v -> !v.isEmpty())
        .distinct().toList();
    if (campos.equals(List.of(CAMPOS_NENHUM))) {
      return List.of();
    }
    if (campos.isEmpty() || !CAMPOS_CONHECIDOS.containsAll(campos)) {
      throw new IllegalArgumentException(
          PROP_CAMPOS + ": informe os campos de conta do login (cpf, email) ou \"nenhum\"");
    }
    return campos;
  }

  private static Response resposta400() {
    return RateLimitFilter
        .resposta(400, "Requisição inválida", "Confira os dados enviados e tente novamente.", "REQUISICAO_INVALIDA")
        .build();
  }

  private static String sha256(String v) {
    try {
      return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(v.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException ex) {
      throw new IllegalStateException(ex);
    }
  }

  private Estado estado() {
    Estado e = estado;
    if (e == null) {
      synchronized (this) {
        e = estado;
        if (e == null) {
          Config config = ConfigProvider.getConfig();
          Duration janela = Duration.ofSeconds(
              config.getOptionalValue("gateway.rate-limit.janela-segundos", Long.class).orElse(60L));
          long max = config.getOptionalValue("gateway.rate-limit.max-entradas", Long.class).orElse(10_000L);
          Map<String, Integer> total = new LinkedHashMap<>();
          for (GrupoConta g : RateLimitFilter.GRUPOS_CONTA) {
            total.put(g.nome(),
                config.getOptionalValue(g.propriedadeTotal(), Integer.class).orElse(g.limiteTotalPadrao()));
          }
          e = new Estado(new RateLimitContador(max, janela, relogio), new RateLimitContador(max, janela, relogio),
              new RateLimitContador(max, janela, relogio),
              camposConta(config.getOptionalValues(PROP_CAMPOS, String.class)), Map.copyOf(total));
          estado = e;
        }
      }
    }
    return e;
  }
}
