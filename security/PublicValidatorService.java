package br.com.gruponeural.core.gateway.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.apache.commons.codec.digest.HmacAlgorithms;
import org.apache.commons.codec.digest.HmacUtils;
import org.eclipse.microprofile.config.Config;
import org.eclipse.microprofile.config.ConfigProvider;

import br.com.gruponeural.core.gateway.route.ImagemPathSeguro;
import jakarta.enterprise.context.ApplicationScoped;

@ApplicationScoped
public class PublicValidatorService {

  public static final String CLIENTE_MONITORAMENTO = "monitoramento";
  public static final String CLIENTE_GENESIS = "genesis";
  /** BFF da Central chamando a integração; só entra em rota marcada com {@code somenteCliente}. */
  public static final String CLIENTE_CENTRALCONTROLE = "centralcontrole";
  static final String PROP_SECRET_CENTRALCONTROLE = "public.validator.secret.centralcontrole";
  /** Chaves comparadas com a da Central na subida (nome da property). */
  static final List<String> PROPS_OUTRAS_CHAVES = List.of("public.validator.secret",
      "public.validator.secret.mobile", "public.validator.secret.monitoramento", "public.validator.secret.genesis");

  public void validar(String requestPath, String clientSignature, String clientTimestamp, String clientType) {
    validar(requestPath, clientSignature, clientTimestamp, clientType, null);
  }

  /**
   * @param clienteExclusivo cliente único aceito pela rota (ex.: {@code monitoramento}, {@code genesis},
   *     {@code centralcontrole});
   *     {@code null} aceita {@code site} e {@code mobile}
   */
  public void validar(
      String requestPath,
      String clientSignature,
      String clientTimestamp,
      String clientType,
      String clienteExclusivo) {
    if (clienteExclusivo == null && ImagemPathSeguro.ehPathPublico(requestPath)) {
      return;
    }

    if (clientSignature == null || clientTimestamp == null) {
      throw new SecurityException("Assinatura ou Timestamp ausentes.");
    }
    if (clientType == null || clientType.isBlank()) {
      throw new SecurityException("Header X-GN-Client ausente (site|mobile).");
    }

    String client = clientType.trim().toLowerCase();
    if (clienteExclusivo != null && !clienteExclusivo.equals(client)) {
      throw new SecurityException("X-GN-Client não aceito nesta rota.");
    }
    if (clienteExclusivo == null && clienteDeServico(client)) {
      throw new SecurityException("X-GN-Client não aceito nesta rota.");
    }
    String secret = secretForClient(client);

    validarDriftTempo(clientTimestamp);

    String expectedToken = new HmacUtils(HmacAlgorithms.HMAC_SHA_256, secret)
        .hmacHex(clientTimestamp.getBytes(StandardCharsets.UTF_8));

    if (!MessageDigest.isEqual(
        expectedToken.getBytes(StandardCharsets.UTF_8),
        clientSignature.getBytes(StandardCharsets.UTF_8))) {
      throw new SecurityException("Assinatura do aplicativo inválida.");
    }
  }

  private static String secretForClient(String client) {
    Config config = ConfigProvider.getConfig();
    if ("site".equals(client)) {
      return required(config, "public.validator.secret");
    }
    if ("mobile".equals(client)) {
      Optional<String> mobile = config.getOptionalValue("public.validator.secret.mobile", String.class);
      if (mobile.isEmpty() || mobile.get().isBlank()) {
        throw new SecurityException("Secret mobile não configurado (public.validator.secret.mobile).");
      }
      return mobile.get();
    }
    if (CLIENTE_MONITORAMENTO.equals(client)) {
      return required(config, "public.validator.secret.monitoramento");
    }
    if (CLIENTE_GENESIS.equals(client)) {
      return required(config, "public.validator.secret.genesis");
    }
    if (CLIENTE_CENTRALCONTROLE.equals(client)) {
      return required(config, PROP_SECRET_CENTRALCONTROLE);
    }
    throw new SecurityException("X-GN-Client inválido (use site ou mobile).");
  }

  /** Cliente de serviço só entra em rota marcada com {@code somenteCliente}. */
  private static boolean clienteDeServico(String client) {
    return CLIENTE_MONITORAMENTO.equals(client) || CLIENTE_GENESIS.equals(client)
        || CLIENTE_CENTRALCONTROLE.equals(client);
  }

  /**
   * A chave da Central, se preenchida, tem de ser diferente de todas as outras preenchidas; senão o gateway não sobe
   * (ver {@link ChavesAssinaturaStartup}). Chave vazia não conta. A mensagem cita só o nome das properties.
   */
  static void validarChavesNaSubida(Config config) {
    String central = preenchida(config, PROP_SECRET_CENTRALCONTROLE);
    if (central == null) {
      return;
    }
    Map<String, String> outras = new LinkedHashMap<>();
    for (String prop : PROPS_OUTRAS_CHAVES) {
      String v = preenchida(config, prop);
      if (v != null) {
        outras.put(prop, v);
      }
    }
    for (Map.Entry<String, String> outra : outras.entrySet()) {
      if (MessageDigest.isEqual(central.getBytes(StandardCharsets.UTF_8),
          outra.getValue().getBytes(StandardCharsets.UTF_8))) {
        throw new IllegalStateException(
            PROP_SECRET_CENTRALCONTROLE + " igual a " + outra.getKey() + ": use uma chave própria para a Central");
      }
    }
  }

  private static String preenchida(Config config, String key) {
    return config.getOptionalValue(key, String.class).filter(v -> !v.isBlank()).orElse(null);
  }

  private static String required(Config config, String key) {
    Optional<String> v = config.getOptionalValue(key, String.class);
    if (v.isEmpty() || v.get().isBlank()) {
      throw new SecurityException("Secret do gateway não configurado (" + key + ").");
    }
    return v.get();
  }

  private void validarDriftTempo(String timestampStr) {
    try {
      DateTimeFormatter formatter = DateTimeFormatter.ofPattern("yyyyMMddHHmm");
      LocalDateTime enviado = LocalDateTime.parse(timestampStr, formatter);
      LocalDateTime agora = LocalDateTime.now(ZoneOffset.UTC);

      long diff = Math.abs(java.time.Duration.between(agora, enviado).toMinutes());
      if (diff > 5) {
        throw new SecurityException("Requisição expirada (Timestamp fora da janela permitida).");
      }
    } catch (SecurityException e) {
      throw e;
    } catch (Exception e) {
      throw new SecurityException("Formato de timestamp inválido.");
    }
  }

}
