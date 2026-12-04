#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <regex>
#include <stdexcept>
#include "json.hpp" // Biblioteca nlohmann/json (single-header)

using json = nlohmann::json;

// ============================================================================
// 1. MÓDULO DE VALIDAÇÃO COM REGEX (SEGURANÇA CONTRA ALUCINAÇÕES DA IA)
// ============================================================================

bool validarInterface(const std::string& iface) {
    // Aceita nomes válidos de interface Linux (ex: eth0, ens33, enp0s3, wlan0)
    static const std::regex re("^[a-zA-Z0-9_-]{1,15}$");
    return std::regex_match(iface, re);
}

bool validarIPv4(const std::string& ip) {
    // Valida octetos estritamente entre 0 e 255 (sem máscara)
    static const std::regex re(
        "^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.){3}"
        "(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
    );
    return std::regex_match(ip, re);
}

bool validarCIDR(const std::string& cidr) {
    // Valida IPv4 entre 0-255 seguido obrigatoriamente de /0 até /32
    static const std::regex re(
        "^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.){3}"
        "(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
        "/(3[0-2]|[12]?[0-9])$"
    );
    return std::regex_match(cidr, re);
}

bool validarOrigem(const std::string& origem) {
    if (origem == "any" || origem == "lan") return true;
    return validarCIDR(origem);
}

bool validarPolitica(const std::string& pol) {
    return (pol == "ACCEPT" || pol == "DROP" || pol == "REJECT");
}

bool validarProtocolo(const std::string& proto) {
    return (proto == "tcp" || proto == "udp");
}

// ============================================================================
// 2. MOTOR DE COMPILAÇÃO (JSON -> SCRIPT BASH / IPTABLES)
// ============================================================================

std::string compilarRegras(const json& cfg) {
    std::ostringstream out;

    // Cabeçalho do Script Shell
    out << "#!/bin/bash\n";
    out << "# Script gerado automaticamente pelo Compilador IBN (C++)\n\n";

    // Limpeza de regras anteriores (Flush)
    out << "# 1. Limpando tabelas e cadeias existentes\n";
    out << "iptables -F\n";
    out << "iptables -t nat -F\n";
    out << "iptables -X\n\n";

    // Extraindo interfaces (se informadas)
    std::string wan = "";
    std::string lan = "";
    if (cfg.contains("interfaces") && cfg["interfaces"].is_object()) {
        if (!cfg["interfaces"]["wan"].is_null()) {
            wan = cfg["interfaces"]["wan"].get<std::string>();
            if (!validarInterface(wan)) throw std::runtime_error("Interface WAN invalida: " + wan);
        }
        if (!cfg["interfaces"]["lan"].is_null()) {
            lan = cfg["interfaces"]["lan"].get<std::string>();
            if (!validarInterface(lan)) throw std::runtime_error("Interface LAN invalida: " + lan);
        }
    }

    // Extraindo rede LAN
    std::string lan_net = "";
    if (cfg.contains("lan_network") && !cfg["lan_network"].is_null()) {
        lan_net = cfg["lan_network"].get<std::string>();
        if (!validarCIDR(lan_net)) throw std::runtime_error("Rede LAN (CIDR) invalida: " + lan_net);
    }

    // Políticas Padrão (Default Policies)
    out << "# 2. Definindo Politicas Padrao\n";
    if (cfg.contains("policies") && cfg["policies"].is_object()) {
        std::string p_in  = cfg["policies"].value("input", "ACCEPT");
        std::string p_fwd = cfg["policies"].value("forward", "ACCEPT");
        std::string p_out = cfg["policies"].value("output", "ACCEPT");

        if (!validarPolitica(p_in) || !validarPolitica(p_fwd) || !validarPolitica(p_out)) {
            throw std::runtime_error("Politica padrao invalida detectada no JSON.");
        }

        out << "iptables -P INPUT " << p_in << "\n";
        out << "iptables -P FORWARD " << p_fwd << "\n";
        out << "iptables -P OUTPUT " << p_out << "\n\n";
    }

    // Loopback sempre liberado para não quebrar serviços locais do sistema
    out << "# 3. Liberando interface de Loopback\n";
    out << "iptables -A INPUT -i lo -j ACCEPT\n";
    out << "iptables -A OUTPUT -o lo -j ACCEPT\n\n";

    // Descarte de pacotes inválidos (drop_invalid)
    if (cfg.value("drop_invalid", false)) {
        out << "# 4. Descartando pacotes com estado INVALID\n";
        out << "iptables -A INPUT -m conntrack --ctstate INVALID -j DROP\n";
        out << "iptables -A FORWARD -m conntrack --ctstate INVALID -j DROP\n\n";
    }

    // Rastreamento de estados de conexão (Stateful Inspection)
    if (cfg.contains("connection_states") && cfg["connection_states"].is_array() && !cfg["connection_states"].empty()) {
        std::string estados = "";
        for (size_t i = 0; i < cfg["connection_states"].size(); ++i) {
            std::string st = cfg["connection_states"][i].get<std::string>();
            if (st != "ESTABLISHED" && st != "RELATED" && st != "NEW" && st != "INVALID") {
                throw std::runtime_error("Estado conntrack invalido: " + st);
            }
            estados += (i > 0 ? "," : "") + st;
        }
        out << "# 5. Stateful Inspection (Conexoes ja estabelecidas/relacionadas)\n";
        out << "iptables -A INPUT -m conntrack --ctstate " << estados << " -j ACCEPT\n";
        out << "iptables -A FORWARD -m conntrack --ctstate " << estados << " -j ACCEPT\n\n";
    }

    // Bloqueio explícito de IPs (blocked_ips) - Vem ANTES das liberações!
    if (cfg.contains("blocked_ips") && cfg["blocked_ips"].is_array() && !cfg["blocked_ips"].empty()) {
        out << "# 6. Bloqueio explicito de IPs/Sub-redes maliciosas\n";
        for (const auto& item : cfg["blocked_ips"]) {
            std::string ip_bloq = item.get<std::string>();
            if (!validarCIDR(ip_bloq)) {
                throw std::runtime_error("IP bloqueado fora do padrao CIDR: " + ip_bloq);
            }
            out << "iptables -A INPUT -s " << ip_bloq << " -j DROP\n";
            out << "iptables -A FORWARD -s " << ip_bloq << " -j DROP\n";
        }
        out << "\n";
    }

    // Roteamento, NAT (Masquerade) e Internet Livre para LAN
    bool nat_ativo = cfg.value("nat", false);
    bool lan_livre = cfg.value("lan_free_internet", false);

    if (nat_ativo || lan_livre) {
        out << "# 7. Roteamento e NAT\n";
        out << "echo 1 > /proc/sys/net/ipv4/ip_forward\n";

        if (nat_ativo) {
            if (wan.empty() || lan_net.empty()) {
                throw std::runtime_error("NAT exige 'interfaces.wan' e 'lan_network' configurados.");
            }
            out << "iptables -t nat -A POSTROUTING -s " << lan_net << " -o " << wan << " -j MASQUERADE\n";
        }

        if (lan_livre) {
            if (wan.empty() || lan.empty()) {
                throw std::runtime_error("lan_free_internet exige 'interfaces.wan' e 'interfaces.lan' configurados.");
            }
            out << "iptables -A FORWARD -i " << lan << " -o " << wan << " -j ACCEPT\n";
        }
        out << "\n";
    }

    
    // Liberação de Serviços e Port Forwarding (services)
    if (cfg.contains("services") && cfg["services"].is_array() && !cfg["services"].empty()) {
        out << "# 8. Regras de Servicos e Redirecionamento de Portas\n";
        for (const auto& srv : cfg["services"]) {
            std::string nome  = srv.value("name", "Servico");
            int porta         = srv.at("port").get<int>();
            std::string proto = srv.at("protocol").get<std::string>();
            std::string chain = srv.at("chain").get<std::string>();

            if (porta < 1 || porta > 65535) throw std::runtime_error("Porta invalida: " + std::to_string(porta));
            if (!validarProtocolo(proto)) throw std::runtime_error("Protocolo invalido: " + proto);
            if (chain != "INPUT" && chain != "FORWARD") throw std::runtime_error("Chain invalida: " + chain);

            out << "# Servico: " << nome << "\n";

            // Se for FORWARD, cria a regra de DNAT (Port Forwarding) na tabela nat
            std::string ip_interno = "";
            if (chain == "FORWARD") {
                if (!srv.contains("internal_ip") || srv["internal_ip"].is_null()) {
                    throw std::runtime_error("Servico FORWARD exige 'internal_ip': " + nome);
                }
                ip_interno = srv["internal_ip"].get<std::string>();
                // Remove eventual /32 caso a IA tenha colocado
                size_t slash = ip_interno.find('/');
                if (slash != std::string::npos) ip_interno = ip_interno.substr(0, slash);

                if (!validarIPv4(ip_interno)) {
                    throw std::runtime_error("internal_ip invalido no servico " + nome + ": " + ip_interno);
                }

                std::string iface_in = !wan.empty() ? ("-i " + wan + " ") : "";
                out << "iptables -t nat -A PREROUTING " << iface_in << "-p " << proto 
                    << " --dport " << porta << " -j DNAT --to-destination " << ip_interno << ":" << porta << "\n";
            }

            // Trata as origens permitidas (allowed_from)
            if (srv.contains("allowed_from") && srv["allowed_from"].is_array()) {
                for (const auto& orig : srv["allowed_from"]) {
                    std::string origem_str = orig.get<std::string>();
                    if (!validarOrigem(origem_str)) {
                        throw std::runtime_error("Origem invalida em allowed_from: " + origem_str);
                    }

                    std::string filtro_origem = "";
                    if (origem_str == "lan") {
                        if (lan_net.empty()) throw std::runtime_error("Uso de 'lan' exige 'lan_network' definido.");
                        filtro_origem = "-s " + lan_net + " ";
                    } else if (origem_str != "any") {
                        filtro_origem = "-s " + origem_str + " ";
                    }

                    if (chain == "INPUT") {
                        out << "iptables -A INPUT " << filtro_origem << "-p " << proto 
                            << " --dport " << porta << " -j ACCEPT\n";
                    } else {
                        out << "iptables -A FORWARD " << filtro_origem << "-d " << ip_interno 
                            << " -p " << proto << " --dport " << porta << " -j ACCEPT\n";
                    }
                }
            }
        }
        out << "\n";
    }

    return out.str();
}

// ============================================================================
// 3. PONTO DE ENTRADA (CLI)
// ============================================================================

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr << "Uso: " << argv[0] << " <caminho_do_arquivo.json>\n";
        return 1;
    }

    try {
        std::ifstream arquivo(argv[1]);
        if (!arquivo.is_open()) {
            throw std::runtime_error("Nao foi possivel abrir o arquivo JSON.");
        }

        json dados;
        arquivo >> dados;

        // Suporta tanto o JSON raiz completo (com chave "configuracao") quanto o objeto direto
        const json& config = dados.contains("configuracao") ? dados["configuracao"] : dados;

        std::string script_gerado = compilarRegras(config);
        std::cout << script_gerado;

    } catch (const std::exception& e) {
        std::cerr << "[ERRO DE COMPILACAO] " << e.what() << "\n";
        return 1;
    }

    return 0;
}