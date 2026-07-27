#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include "json.hpp"

using json = nlohmann::json;
using namespace std;

class IptablesCompiler {
private:
    json config;
    string script;

    void addLine(const string& line = "") {
        script += line + "\n";
    }

    void addComment(const string& comment) {
        addLine("\n# --- " + comment + " ---");
    }

public:
    IptablesCompiler(const json& jsonConfig) : config(jsonConfig) {}

    string compile() {
        script.clear();

        addLine("#!/usr/bin/env bash");
        addLine("# Script de Firewall gerado automaticamente");
        addLine("set -e");

        addComment("1. Limpeza de regras antigas (Flush)");
        addLine("iptables -F");
        addLine("iptables -X");
        addLine("iptables -t nat -F");
        addLine("iptables -t nat -X");

        addComment("2. Permitir Loopback (Processos locais)");
        addLine("iptables -A INPUT -i lo -j ACCEPT");
        addLine("iptables -A OUTPUT -o lo -j ACCEPT");

        // Bloqueio de IPs indesejados
        if (config.contains("blocked_ips") && !config["blocked_ips"].empty()) {
            addComment("3. Lista Negra - Bloqueios de IP");
            for (const auto& ip : config["blocked_ips"]) {
                addLine("iptables -I INPUT -s " + string(ip) + " -j DROP");
                addLine("iptables -I FORWARD -s " + string(ip) + " -j DROP");
            }
        }

        // Pacotes malformados
        if (config.value("drop_invalid", false)) {
            addComment("4. Descartar Pacotes Inválidos");
            addLine("iptables -A INPUT -m conntrack --ctstate INVALID -j DROP");
            addLine("iptables -A FORWARD -m conntrack --ctstate INVALID -j DROP");
        }

        // Conexões estabelecidas
        if (config.contains("connection_states")) {
            addComment("5. Conexões Estabelecidas (Stateful)");
            addLine("iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT");
            addLine("iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT");
        }

        // Liberação de portas e redirecionamentos
        addComment("6. Serviços e Redirecionamentos (DNAT)");
        string wan = config["interfaces"]["wan"];
        string lan_net = config.value("lan_network", "");

        if (config.contains("services")) {
            for (const auto& s : config["services"]) {
                string name = s.value("name", "Servico");
                string proto = s["protocol"];
                int port = s["port"];
                string chain = s["chain"];

                addLine("# Serviço: " + name);

                vector<string> origens;
                for (const auto& orig : s["allowed_from"]) {
                    if (orig == "any") origens.push_back("");
                    else if (orig == "lan") origens.push_back("-s " + lan_net + " ");
                    else origens.push_back("-s " + string(orig) + " ");
                }

                for (const auto& orig_flag : origens) {
                    if (chain == "INPUT") {
                        addLine("iptables -A INPUT " + orig_flag + "-p " + proto + " --dport " + to_string(port) + " -j ACCEPT");
                    } 
                    else if (chain == "FORWARD") {
                        string int_ip = s["internal_ip"];
                        addLine("iptables -t nat -A PREROUTING -i " + wan + " " + orig_flag + "-p " + proto + " --dport " + to_string(port) + " -j DNAT --to-destination " + int_ip + ":" + to_string(port));
                        addLine("iptables -A FORWARD -p " + proto + " -d " + int_ip + " --dport " + to_string(port) + " -j ACCEPT");
                    }
                }
            }
        }

        // NAT / Masquerade
        if (config.value("nat", false)) {
            addComment("7. Ativar NAT (Masquerade)");
            addLine("echo 1 > /proc/sys/net/ipv4/ip_forward");
            addLine("iptables -t nat -A POSTROUTING -o " + wan + " -j MASQUERADE");
        }

        // LAN livre para internet
        if (config.value("lan_free_internet", false) && !lan_net.empty()) {
            addComment("8. Liberar tráfego da LAN para Internet");
            addLine("iptables -A FORWARD -s " + lan_net + " -o " + wan + " -j ACCEPT");
        }

        addComment("9. Políticas Padrão (Default Policies)");
        addLine("iptables -P INPUT " + string(config["policies"]["input"]));
        addLine("iptables -P FORWARD " + string(config["policies"]["forward"]));
        addLine("iptables -P OUTPUT " + string(config["policies"]["output"]));

        return script;
    }
};

int main(int argc, char* argv[]) {
    // Se nenhum argumento for passado, usa "teste.json" por padrão
    string filename = "teste.json";
    if (argc > 1) {
        filename = argv[1];
    }

    ifstream file(filename);
    if (!file.is_open()) {
        cerr << "[ERRO] Nao foi possivel encontrar o arquivo JSON: " << filename << endl;
        cerr << "Dica: Certifique-se de que o arquivo existe na mesma pasta." << endl;
        return 1;
    }

    try {
        json jsonConfig;
        file >> jsonConfig;

        IptablesCompiler compiler(jsonConfig);
        string bashScript = compiler.compile();

        // Imprime o texto limpo direto na tela para cópia
        cout << bashScript << endl;

    } catch (const exception& e) {
        cerr << "[ERRO] Falha ao processar o JSON: " << e.what() << endl;
        return 1;
    }

    return 0;
}