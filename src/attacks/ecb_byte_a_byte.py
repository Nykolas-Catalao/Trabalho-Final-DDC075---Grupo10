def descobrir_tamanho_bloco(servico) -> int:
    """
    Descobre o tamanho do bloco utilizado pelo serviço.
    
    Envia mensagens de tamanhos crescente e observa quando o 
    tamanho da mensagem cifrada aumenta.
    """

    # Obtem o tamanho da mensagem cifrada sem enviar nenhum conteúdo
    tamanho_inicial = len(servico.cifrar(b""))

    # Testa diferentes entradas com tamanhos crescentes de 1 
    # até 255 bytes
    for tamanho_entrada in range(1, 256):
        entrada = b"A" * tamanho_entrada

        tamanho_cifrado = len(servico.cifrar(entrada))

        # Enquanto a mensagem cifrada cresce, calculamos a diferença.
        # Como o bloco do AES é 16 bytes, testamos esse calcula até
        # encontrar o resultado 16
        if tamanho_cifrado > tamanho_inicial:
            return tamanho_cifrado - tamanho_inicial

    raise ValueError("Não foi possível descobrir o tamanho do bloco.")

def descobrir_modo_ecb(servico, tamanho_bloco: int) -> bool:
    """
    Descobre se o serviço utiliza modo ECB procurando por blocos cifrados
    repetidos em uma entrada controlada.
    """

    # Envia uma entrada de 3 blocos idênticos. Identifica se serviço produz
    # blocos cifrados repetidos
    entrada = b"A" * (tamanho_bloco * 3)

    mensagem_cifrada = servico.cifrar(entrada)

    # Divide mensagem cifrada em blocos de 16 bytes
    blocos = [
        mensagem_cifrada[i: i + tamanho_bloco]
        for i in range(0, len(mensagem_cifrada), tamanho_bloco)
    ]

    # Transforma os blocos em conjuntos, eliminando blocos repetidos.
    # Se o número de conjuntos for diferente do que o número total de 
    # blocos, então existem blocos repetidos, comprovando a utilização
    # do modo ECB
    return len(blocos) != len(set(blocos))

def descobrir_tamanho_segredo(servico, tamanho_bloco: int) -> int:
    """
    Descobre o tamanho do segredo acrescentado.
    
    Envia mensagens de tamanhos crescente e compara o tamanho delas
    com o tamanho da mensagem cifrada vazia.

    Ao aumentar o texto cifrado, calcula a diferença para encontrar
    o tamanho do segredo.
    """

    # Obtem o tamanho da mensagem cifrada sem enviar nenhum conteúdo
    tamanho_inicial = len(servico.cifrar(b""))

    # Aumenta a entrada até gerar um bloco novo
    for tamanho_entrada in range(1, tamanho_bloco + 1):
        entrada = b"A" * tamanho_entrada

        tamanho_cifrado = len(servico.cifrar(entrada))

        # O aumento indica que ultrapassou a capacidade disponível
        # nos blocos anteriores
        if tamanho_cifrado > tamanho_inicial:
            # Calcula o tamanho original do segredo
            return tamanho_inicial - tamanho_entrada

    raise ValueError("Não foi possível descobrir o tamanho do segredo.")

def recuperar_primeiro_byte(servico, tamanho_bloco: int) -> int:
    """
    Recupera o primeiro byte do segredo.

    Envia uma entrada que posiciona o primeiro byte do segredo na última
    posição do primeiro bloco.

    Depois testa todos os valores possíveis de um byte e compara os blocos
    cifrados para identificar o valor correto.
    """

    # Preenche o primeiro bloco com caracteres A
    entrada = b"A" * (tamanho_bloco - 1)

    # Obtém o primeiro bloco cifrado contendo o primeiro byte do segredo
    primeiro_bloco_cifrado = servico.cifrar(entrada)[:tamanho_bloco]

    # Testa todas as possibilidades de um byte (0 a 255)
    for teste in range(256):
        # Monta uma entrada com 15 caracteres "A" e o byte de teste
        entrada_teste = entrada + bytes([teste])

        # Obtêm o primeiro bloco de teste cifrado
        primeiro_bloco_teste = servico.cifrar(entrada_teste)[:tamanho_bloco]

        # Se os blocos forem iguais, encontramos o primeiro byte do segredo
        if primeiro_bloco_teste == primeiro_bloco_cifrado:
            return teste

    raise  ValueError("Não foi possível recuperar o primeiro byte.")

def recuperar_segredo(servico, tamanho_bloco: int, tamanho_segredo: int) -> bytes:
    """
    Recupera o segredo completo. A cada iteração, utiliza os bytes já recuperados
    para testar as possibilidades do próximo byte desconhecido.
    """

    # Guarda os bytes do segredo recuperados
    segredo_recuperado = bytearray()

    # Recupera um byte por vez, até atingir o tamanho do segredo
    for indice in range(tamanho_segredo):
        # Calcula quantos caracteres "A" são necessários para posicionar
        # o próximo byte desconhecido para o final do bloco
        tamanho_entrada = tamanho_bloco - 1 - (indice % tamanho_bloco)

        entrada = b"A" * tamanho_entrada

        # Identifica em qual bloco está o próximo byte do segredo
        # indice do segredo : 0 -> bloco pertecente: 0 // 16 = 0 (Primeiro bloco)
        # indice do segredo : 15 -> bloco pertecente: 15 // 16 = 0 (Primeiro bloco)
        # indice do segredo : 18 -> bloco pertecente: 18 // 16 = 1 (Segundo bloco)
        indice_bloco = indice // tamanho_bloco 

        # Obtém o bloco cifrado
        mensagem_cifrada = servico.cifrar(entrada)

        bloco_cifrado = mensagem_cifrada[indice_bloco * tamanho_bloco : (indice_bloco * tamanho_bloco) + tamanho_bloco]

        encontrado = False

        # Testa todas as possibilidades de um byte
        for teste in range(256):
            # Constrói uma entrada com a entrada inicial, os bytes já recuperados e o byte de teste
            entrada_teste = (entrada + bytes(segredo_recuperado) + bytes([teste]))

            mensagem_teste_cifrada = servico.cifrar(entrada_teste)

            bloco_teste = mensagem_teste_cifrada[indice_bloco * tamanho_bloco : (indice_bloco * tamanho_bloco) + tamanho_bloco]

            # Se os blocos forem iguais, encontramos o byte
            if bloco_teste == bloco_cifrado:
                segredo_recuperado.append(teste)
                encontrado = True
                break

        if not encontrado:
            raise ValueError(f"Não foi possível recuperar o byte na posição {indice}.")

    return bytes(segredo_recuperado)