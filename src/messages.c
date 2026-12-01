/* SPDX-License-Identifier: GPL-3.0-only */
#include "messages.h"

#include <string.h>

static const messages catalogue[] = {
    {
        .language = "pt-BR",
        .words = {"Permitir", "Não permitir", "Assinar", "Cancelar", "PIN", "Certificado", "válido até"},
        .pair_title = "Permitir este site?",
        .pair_detail = "%s quer usar os certificados do seu cartão. O PIN será pedido a cada assinatura.",
        .login_title = "Entrar",
        .login_detail = "Entrar em %s com o seu certificado.",
        .issue_title = "Emitir NFS-e",
        .issue_detail = "DPS %s, série %s (%s)\nTomador: %s\nValor: R$ %s\nCompetência: %s\nServiço: %s\n\n"
                        "Pedido por %s.",
        .settle_title = "Consultar NFS-e",
        .settle_detail = "Consultar na Receita o resultado da DPS %s, pedido por %s.",
        .rate_title = "Consultar código de tributação municipal",
        .rate_detail = "Consultar no ADN (%4$s) se o município %2$s tem o serviço %1$s em %3$s, e a alíquota do "
                       "ISSQN.\n\nPedido por %5$s.",
        .codes_title = "Buscar códigos de tributação municipal",
        .codes_detail = "Buscar no ADN (%4$s) os códigos que o município %2$s tem sob o serviço %1$s em %3$s, com a "
                        "alíquota do ISSQN de cada um.\n\nPedido por %5$s.",
        .staging = "produção restrita",
        .production = "produção",
    },
    {
        .language = "en-US",
        .words = {"Allow", "Don't allow", "Sign", "Cancel", "PIN", "Certificate", "valid until"},
        .pair_title = "Allow this site?",
        .pair_detail = "%s wants to use the certificates on your card. You will type your PIN for every "
                       "signature.",
        .login_title = "Sign in",
        .login_detail = "Sign in to %s with your certificate.",
        .issue_title = "Issue NFS-e",
        .issue_detail = "DPS %s, series %s (%s)\nCustomer: %s\nAmount: R$ %s\nCompetence: %s\nService: %s\n\n"
                        "Requested by %s.",
        .settle_title = "Look up NFS-e",
        .settle_detail = "Ask the RFB what became of DPS %s, requested by %s.",
        .rate_title = "Check municipal service code",
        .rate_detail = "Ask ADN (%4$s) whether municipality %2$s has service %1$s on %3$s, and its ISSQN rate.\n\n"
                       "Requested by %5$s.",
        .codes_title = "Find municipal service codes",
        .codes_detail = "Ask ADN (%4$s) for the codes municipality %2$s has under service %1$s on %3$s, with the "
                        "ISSQN rate of each.\n\nRequested by %5$s.",
        .staging = "staging",
        .production = "production",
    },
};

const messages *messages_for(const char *language) {
    if (!language) return &catalogue[0];
    for (size_t i = 0; i < sizeof catalogue / sizeof catalogue[0]; i++)
        if (strcmp(catalogue[i].language, language) == 0) return &catalogue[i];
    return NULL;
}
