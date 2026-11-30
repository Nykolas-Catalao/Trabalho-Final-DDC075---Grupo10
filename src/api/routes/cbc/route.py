import base64

from flask import Blueprint, request, jsonify, current_app
from src.vulnerable.cbc_service import CBCService

cbc_bp = Blueprint("cbc", __name__, url_prefix="/cbc")

@cbc_bp.route("/encrypt", methods=["POST"])
def encrypt_cbc():
    """
    Criptografa uma mensagem utilizando AES-CBC
    ---
    tags:
        - CBC
    consumes:
        - application/json
    parameters:
        - in: body
          name: body
          required: true
          schema:
            type: object
            required:
                - message
            properties:
                message:
                type: string
                example: Minha mensagem secreta
    responses:
        200:
            description: Mensagem criptografada com sucesso.
        400:
            description: Dados inválidos.
    """

    dados = request.get_json(silent=True)

    if not isinstance(dados, dict):
        return jsonify({
            "error": "JSON inválido."
        }), 400

    mensagem = dados.get("message")

    if not isinstance(mensagem, str) or not mensagem:
        return jsonify({
            "error": "Informe uma mensagem válida."
        }), 400

    servico = current_app.config["CBC_SERVICE"]

    iv, mensagem_cifrada = servico.criar_token(mensagem.encode("utf-8"))
