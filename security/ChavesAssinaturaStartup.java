package br.com.gruponeural.core.gateway.security;

import org.eclipse.microprofile.config.ConfigProvider;

import io.quarkus.runtime.StartupEvent;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;

/** Chave de assinatura da Central igual a outra chave preenchida impede a subida. */
@ApplicationScoped
public class ChavesAssinaturaStartup {

  void onStart(@Observes StartupEvent event) {
    PublicValidatorService.validarChavesNaSubida(ConfigProvider.getConfig());
  }
}
