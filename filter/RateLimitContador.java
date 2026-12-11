package br.com.gruponeural.core.gateway.filter;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.concurrent.atomic.AtomicInteger;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Ticker;

/**
 * Contador de janela fixa por chave, em memória, com teto de entradas (Caffeine
 * {@code maximumSize}) e expiração ({@code expireAfterWrite} = janela).
 */
public final class RateLimitContador {

  private final Cache<String, Janela> janelas;
  private final long janelaNanos;
  private final Ticker ticker;

  public RateLimitContador(long maximoEntradas, Duration janela) {
    this(maximoEntradas, janela, Ticker.systemTicker());
  }

  RateLimitContador(long maximoEntradas, Duration janela, Ticker ticker) {
    this.janelaNanos = janela.toNanos();
    this.ticker = ticker;
    this.janelas = Caffeine.newBuilder()
        .maximumSize(maximoEntradas)
        .expireAfterWrite(janela)
        .ticker(ticker)
        .executor(Runnable::run)
        .build();
  }

  /** Conta uma tentativa e devolve {@code false} se passou do limite na janela atual. */
  public boolean permitir(String chave, int limite) {
    return tentar(chave, limite) != null;
  }

  /**
   * Conta uma tentativa como {@link #permitir}; devolve a janela em que contou, ou {@code null} se passou do
   * limite. A janela devolvida serve para {@link #desfazer}.
   */
  Janela tentar(String chave, int limite) {
    long agora = ticker.read();
    // Decide dentro do compute, que é atômico por chave: passam exatamente {@code limite} chamadas simultâneas.
    Janela[] contada = new Janela[1];
    janelas.asMap().compute(chave, (k, atual) -> {
      if (atual == null || agora - atual.inicioNanos >= janelaNanos) {
        Janela nova = new Janela(agora);
        contada[0] = limite >= 1 ? nova : null;
        return nova;
      }
      contada[0] = atual.contagem.incrementAndGet() <= limite ? atual : null;
      return atual;
    });
    return contada[0];
  }

  /** Desconta a tentativa contada em {@code janela}; nada faz se a chave já está em outra janela. */
  void desfazer(String chave, Janela janela) {
    janelas.asMap().computeIfPresent(chave, (k, atual) -> {
      if (atual == janela) {
        atual.contagem.decrementAndGet();
      }
      return atual;
    });
  }

  void limpar() {
    janelas.cleanUp();
  }

  long tamanho() {
    return janelas.estimatedSize();
  }

  /** Hash curto (12 hex do SHA-256) para log, sem gravar o IP. */
  public static String hashParaLog(String chave) {
    try {
      byte[] d = MessageDigest.getInstance("SHA-256").digest(String.valueOf(chave).getBytes(StandardCharsets.UTF_8));
      return HexFormat.of().formatHex(d, 0, 6);
    } catch (NoSuchAlgorithmException e) {
      return "-";
    }
  }

  static final class Janela {
    final long inicioNanos;
    final AtomicInteger contagem = new AtomicInteger(1);

    Janela(long inicioNanos) {
      this.inicioNanos = inicioNanos;
    }
  }
}
