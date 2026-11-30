from flask import Blueprint, jsonify

health_bp = Blueprint("health", __name__)

@health_bp.route("/health", methods=["GET"])
def health():
    """
    Verifica se a API está funcionando.
    ---
    tags:
        - Monitoramento
    responses:
        200:
            description: API funcionando corretamente.
            schema:
                type: object
                properties:
                    status:
                        type: string
                        example: ok
                    message:
                        type: string
                        example: API do projeto de criptografia funcionando.
    """
    return jsonify({
        "status": "ok",
        "message": "API do projeto de criptografia funcionando"
}), 200