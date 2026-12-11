package br.com.gruponeural.core.gateway.filter;

import org.eclipse.microprofile.config.ConfigProvider;

import io.quarkus.runtime.StartupEvent;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;

/** Sem {@code campos-conta}, ou com valor inválido, o gateway não sobe. */
@ApplicationScoped
public class RateLimitContaStartup {

  void onStart(@Observes StartupEvent event) {
    RateLimitContaFilter.camposConta(
        ConfigProvider.getConfig().getOptionalValues(RateLimitContaFilter.PROP_CAMPOS, String.class));
  }
}
