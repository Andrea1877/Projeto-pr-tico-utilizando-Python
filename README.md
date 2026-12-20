# Projeto-pratico-utilizando-Python
Texto documentando em detalhes meus estudos, reflexões e aprendizados. 

Estudo Prático sobre Ransomware e Keyloggers: Como Detectar e Defender com Python

1. Introdução
   
Para proteger um sistema de verdade, não basta apenas instalar um antivírus; é preciso entender como os ataques funcionam na prática. Neste trabalho, desenvolvido para o desafio de cibersegurança da DIO, analisei duas ameaças muito comuns: o Ransomware e o Keylogger.
Em vez de criar códigos maliciosos, foquei o estudo na visão de defesa (Blue Team). O objetivo foi entender o comportamento dessas ameaças no computador e desenvolver scripts simples em Python capazes de identificar sinais de ataque antes que causem danos maiores.

2. Como as Ameaças Funcionam
   
Ransomware: O Sequestro de Dados

O ransomware age bloqueando o acesso aos arquivos da vítima para cobrar um resgate. Na prática, ele segue um roteiro bem definido:
• Entrada: Geralmente chega por um e-mail falso (phishing) ou falhas em acessos remotos desprotegidos.
• Busca: O programa varre as pastas do computador e da rede procurando arquivos importantes, como documentos, planilhas e fotos.
• Bloqueio (Criptografia): Ele embaralha os dados usando criptografia rápida e tranca a chave de recuperação, exigindo pagamento para liberá-la.
• Sabotagem: Antes de mostrar o aviso de resgate, apaga os pontos de restauração do sistema para impedir que o usuário recupere tudo sozinho.

Keylogger: O Espião Silencioso

Enquanto o ransomware faz barulho para cobrar resgate, o keylogger tenta passar despercebido. O foco dele é roubar senhas e informações pessoais:
• Captura: Ele se conecta às funções do sistema operacional para gravar tudo o que é digitado no teclado.
• Disfarce: Roda escondido em segundo plano, geralmente dentro de pastas temporárias do sistema, sem abrir nenhuma janela.
• Envio: De tempos em tempos, pega o arquivo de texto com as teclas gravadas e envia para o invasor pela internet, muitas vezes usando serviços comuns de e-mail para não levantar suspeitas.

3. Usando Python para Detectar Ataques
Antivírus antigos procuram apenas por arquivos já conhecidos. Hoje, a defesa precisa observar o comportamento do sistema. Abaixo estão duas soluções práticas que desenvolvi em Python para detectar atividades suspeitas.

3.1. Detectando Ransomware pela Aleatoriedade (Entropia)

Arquivos normais de texto têm padrões previsíveis. Quando um ransomware criptografa um arquivo, os dados ficam totalmente embaralhados. Na computação, medimos esse nível de "bagunça" usando a Entropia de Shannon (que vai de 0 a 8). Se um arquivo comum salta de repente para uma entropia acima de 7.5, há grande chance de estar sendo criptografado.

python
import math
import os
import time
from collections import Counter

def calcular_entropia(caminho):
    try:
        with open(caminho, "rb") as f:
            dados = f.read()
        if not dados:
            return 0.0
        
        contagem = Counter(dados)
        total = len(dados)
        entropia = sum(-(qtd / total) * math.log2(qtd / total) for qtd in contagem.values())
        return round(entropia, 2)
    except OSError:
        return None

def vigiar_pasta(pasta):
    print(f"Vigiando a pasta: {pasta}...")
    historico = {}

    while True:
        for raiz, _, arquivos in os.walk(pasta):
            for nome in arquivos:
                caminho = os.path.join(raiz, nome)
                entropia_atual = calcular_entropia(caminho)
                
                if entropia_atual is None:
                    continue

                anterior = historico.get(caminho)
                # Alerta se o arquivo ficou muito aleatório de repente
                if anterior is not None and entropia_atual >= 7.5 and anterior < 7.5:
                    print(f"[ALERTA] Possível criptografia detectada em: {caminho}")
                    print(f"Entropia subiu de {anterior} para {entropia_atual}\n")

                historico[caminho] = entropia_atual
        time.sleep(3)

if __name__ == "__main__":
    if os.path.exists("./teste_seguranca"):
        vigiar_pasta("./teste_seguranca")
    else:
        print("Crie a pasta 'teste_seguranca' para rodar o monitor.")
        

       3.2. Procurando Keyloggers na Rede e nas Pastas
Como muitos keyloggers simples rodam em pastas temporárias e enviam dados por e-mail (protocolo SMTP), podemos criar um script que verifica processos estranhos rodando nesses locais e conexões abertas nas portas de e-mail.

python
import psutil

PORTAS_EMAIL = {25, 465, 587, 2525}
PASTAS_TEMPORARIAS = ["temp", "tmp", "downloads"]

def verificar_sistema():
    print("Verificando conexões e processos...\n")
    
    # 1. Checa conexões de envio de e-mail ativas
    for conn in psutil.net_connections(kind="inet"):
        if conn.status == "ESTABLISHED" and conn.raddr:
            if conn.raddr.port in PORTAS_EMAIL:
                try:
                    nome = psutil.Process(conn.pid).name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    nome = "Desconhecido"
                print(f"[REDE] Envio de e-mail detectado: {nome} -> {conn.raddr.ip}:{conn.raddr.port}")

    # 2. Checa programas rodando em pastas temporárias
    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            caminho = proc.info.get("exe")
            if caminho and any(p in caminho.lower() for p in PASTAS_TEMPORARIAS):
                print(f"[PROCESSO] Programa rodando em pasta temporária: {proc.info['name']} ({caminho})")
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

if __name__ == "__main__":
    verificar_sistema()

    4. Como se Proteger na Prática
Durante os estudos, ficou claro que nenhuma ferramenta resolve tudo sozinha. A proteção real depende de um conjunto de hábitos e configurações:

• Autenticação em Dois Fatores (MFA): Mesmo que um keylogger roube sua senha, o invasor não entra na conta sem o código do seu celular.
• Backups Isolados (Regra 3-2-1): Ter cópias dos arquivos fora da rede principal (como em um HD externo desconectado ou nuvem imutável) torna o ransomware inútil, pois você não precisa pagar resgate para recuperar seus dados.
• Menos Permissões: Usar o computador no dia a dia sem privilégios de administrador limita o estrago que qualquer vírus consegue fazer.
• Bloqueio de Saída no Firewall: Impedir que computadores comuns enviem e-mails diretos pela rede trava o envio automático de dados roubados.
• Atenção Redobrada: Como a maioria dos ataques começa com um clique em um link falso, desconfiar de anexos e mensagens urgentes continua sendo a melhor defesa.

5. Conclusão
   
   Estudar ransomware e keyloggers na prática mostra que a segurança digital vai muito além de bloquear arquivos conhecidos. Usar o Python para vigiar o comportamento do sistema — observando mudanças bruscas nos arquivos e conexões fora do padrão — ajuda a entender como as ferramentas modernas de defesa protegem nossos dados no dia a dia.

   6. Referências

      • MITRE ATT&CK: Base de conhecimento sobre táticas e técnicas de ataques cibernéticos (attack.mitre.org).
      • CISA (StopRansomware): Guia oficial de prevenção e resposta contra sequestro de dados (cisa.gov/stopransomware).
