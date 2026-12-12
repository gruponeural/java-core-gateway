package br.com.gruponeural.core.gateway.route;

import lombok.Getter;

@Getter
public class RoutePath {

    private final String origem;
    private final String destino;
    private final String metodo;
    private final Boolean requerAutenticacao;
    /** Quando true, aceita sufixo após {@code origem} e repassa ao destino (ex.: {@code /editar/{id}}). */
    private final boolean matchOnUriPrefix;
    /** Quando true, não converte o body de entrada para String (upload multipart/binário). */
    private final boolean preserveBinaryBody;
    /** Cliente único aceito (ex.: {@code monitoramento}); {@code null} = {@code site} e {@code mobile}. */
    private final String clienteExclusivo;
    /**
     * Rota pública com autenticação opcional: sem token segue anônima; com token válido, o gateway valida e
     * injeta a identidade (nunca 401 por falta de token; token inválido presente segue o fluxo autenticado).
     */
    private final boolean autenticacaoOpcional;

    public RoutePath(String origem, String destino, String metodo, Boolean requerAutenticacao) {
        this(origem, destino, metodo, requerAutenticacao, false);
    }

    public RoutePath(String origem, String destino, String metodo, Boolean requerAutenticacao, boolean matchOnUriPrefix) {
        this(origem, destino, metodo, requerAutenticacao, matchOnUriPrefix, false);
    }

    public RoutePath(
        String origem,
        String destino,
        String metodo,
        Boolean requerAutenticacao,
        boolean matchOnUriPrefix,
        boolean preserveBinaryBody
    ) {
        this(origem, destino, metodo, requerAutenticacao, matchOnUriPrefix, preserveBinaryBody, null, false);
    }

    private RoutePath(
        String origem,
        String destino,
        String metodo,
        Boolean requerAutenticacao,
        boolean matchOnUriPrefix,
        boolean preserveBinaryBody,
        String clienteExclusivo,
        boolean autenticacaoOpcional
    ) {
        this.origem = origem;
        this.destino = destino;
        this.metodo = metodo;
        this.requerAutenticacao = requerAutenticacao;
        this.matchOnUriPrefix = matchOnUriPrefix;
        this.preserveBinaryBody = preserveBinaryBody;
        this.clienteExclusivo = clienteExclusivo;
        this.autenticacaoOpcional = autenticacaoOpcional;
    }

    /** Mesma rota aceitando só o cliente informado no {@code X-GN-Client} (ex.: {@code monitoramento}). */
    public RoutePath somenteCliente(String cliente) {
        return new RoutePath(origem, destino, metodo, requerAutenticacao, matchOnUriPrefix, preserveBinaryBody,
            cliente == null ? null : cliente.trim().toLowerCase(), autenticacaoOpcional);
    }

    /** Mesma rota com autenticação opcional (pública, mas injeta a identidade quando vem token válido). */
    public RoutePath autenticacaoOpcional() {
        return new RoutePath(origem, destino, metodo, requerAutenticacao, matchOnUriPrefix, preserveBinaryBody,
            clienteExclusivo, true);
    }

}
