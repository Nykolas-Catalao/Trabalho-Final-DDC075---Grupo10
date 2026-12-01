# Grupo 10 - Ataques a Modos de Operação de Cifras de Bloco
**Integrantes:**
* Nykolas Catalão Oliveira
## 1. Introdução
Esse projeto foi desenvolvido como trabalho final da disciplina de Segurança em Sistemas de Computação e tem como tema os ataques a modos de operação de cifras de bloco.

O objetivo é implementar serviços criptográficos vulneráveis, explorar suas vulnerabilidades na prática e analisar mecanismos de proteção.

Foram implementados três ataques diferentes: **CBC Bit-Flipping**, **CBC Padding Oracle** e **ECB Recuperação Byte a Byte**. Também foi implementado um serviço **AES-GCM** para demonstrar a importância da criptografia autenticada na proteção da integridade e autenticidade das mensagens.

## 2. Objetivos
* Compreender o funcionamento dos modos de operação de cifras de bloco.
* Implementar serviços vulneráveis utilizando AES.
* Realizar ataques aos serviços, explorando suas vulnerabilidades.
* Demonstar os riscos da ausência de autenticação e integridade.
* Comparar os modos vulneráveis com AES-GCM, que oferece criptografia autenticada.

## 3. Tecnologias utilizadas
* Python
* PyCryptodome
* Pytest
* Git e GitHub

## 4. Ataques implementados
### 4.1 CBC Bit-Flipping
O ataque de CBC Bit-Flipping demonstra como a ausência de autenticação e integridade permite modificar partes da mensagem original por meio da alteração controlada da mensagem cifrada.

A exploração utiliza a operação XOR presente no modo CBC para modificar bytes específicos da mensagem descriptografada sem conhecer a chave AES.

**Objetivo experimental:** demonstrar a alteração de uma informação de permissão de usuário, modificando o conteúdo de um token criptografado.

### 4.2 CBC Padding Oracle
O ataque CBC Padding Oracle explora um serviço que revela se o padding PKCS#7 de uma mensagem descriptografada é válido ou não.

Por meio de consultas repetidas ao serviço, o atacante consegue recuperar o conteúdo original da mensagem sem conhecer a chave criptográfica.

**Objetivo experimental:** demonstrar a recuperação byte a byte de uma mensagem utilizando somente as respostas do serviço vulnerável.

### 4.3 ECB Recuperação Byte a Byte
O ataque ECB Byte a Byte explora a propriedade do modo ECB de produzir blocos iguais para blocos de mensagens iguais, quando utilizado a mesma chave.

Quando o serviço permite controlar parte da entrada e acrescenta um segredo desconhecido antes da cifragem, é possível recuperar esse segredo gradualmente.
**Objetivo experimental:** demonstrar a recuperação de um segredo desconhecido, um byte por vez, sem acesso à chave AES.

## 5. Mitigação utilizando AES-GCM
O proojeto também implementa um serviço segura utilizando AES-GCM, um modo de criptografia autenticada.

Diferentemente da utilização isolada do CBC OU ECB, o GCM oferece confidencialidade, integridade e autenticidade dos dados.

Os experimentos verificam o funcionamento da criptografia e descriptografia, além da rejeição de mensagens que sofrem adulteração.

A comparação permite demonstrar a importância da autenticação dos dados e da utilização de modos criptográficos adequados.

## 6. Boas práticas de segurança
* Evitar a utilização do modo ECB para proteger informações sensíveis.
* Não utilizar AES-CBC sem mecanismos adicionais de autenticação e integridade.
* Evitar a exposição de informações sobre a validade do padding.
* Preferir modos de criptografia autenticada, como AES-GCM.
* Nunca reutilizar um nonce com a mesma chave AES-GCM.
* Proteger adequadamente as chaves criptográficas.
* Validar os dados recebidos pelos serviços.

## 8. Estrutura do projeto
```
grupo10/
├── src/
│   ├── attacks/
│   ├── secure/
│   ├── vulnerable/
│   └── aes.py
├── tests/
├── results/
│   ├── logs/
│   └── screenshots/
├── docs/
├── README.md
└── requirements.txt
```

## 9. Instalação e execução
### 9.1. Clonar o repositório
```bash
git clone https://github.com/Nykolas-Catalao/Trabalho-Final-DDC075---Grupo10.git
```
### 9.2. Acessar a pasta do projeto
```bash
cd Trabalho-Final-DDC075---Grupo10
```
### 9.3. Criar o ambiente virtual
```bash
python -m venv venv
```
### 9.4. Ativar o ambiente virtual
Windows - Git Bash:
```bash
source venv/Scripts/activate
```
Linux/macOS:
```bash
source venv/bin/activate
```
### 9.5. Instalar as dependências
```bash
pip install -r requirements.txt
```
## 10. Execução dos testes
Para executar todos os testes automatizados:
```bash
python -m pytest tests/ -v
```
Para visualizar os prints do teste, adicione a flag `-s`:
```bash
python -m pytest tests/ -v -s
```
Para executar os testes individualmente:
```bash
python -m pytest tests/test_cbc.py -v
python -m pytest tests/test_cbc_service.py -v
python -m pytest tests/test_ecb.py -v
python -m pytest tests/test_ecb_service.py -v
python -m pytest tests/test_gcm.py -v
python -m pytest tests/test_secure_gcm.py -v
python -m pytest tests/test_ataque_bitflip.py -v
python -m pytest tests/test_ataque_ecb_byte_a_byte.py -v
python -m pytest tests/test_ataque_padding_oracle.py -v
```
Os testes verificam as operações criptográficas, o funcionamento dos serviços vulneráveis, a exploração dos ataques e a rejeição de mensagens adulteradas pelo AES-GCM.

## 10. Finalidade
Esse projeto tem finalidade exclusivamente educacional. Os serviços vulneráveis e os ataques foram desenvolvidos para demonstrar, em ambiente controlado, os riscos à utilização inadequada dos modos de operação de cifras de bloco.
